//! aya object loading, ABI validation, and map publication.
//!
//! Only the object embedded by `build.rs` is ever loaded. Every map name,
//! type, key/value size, entry count, and flag is checked against
//! `xudao_ebpf::abi` before the loader publishes any rule generation.

use std::io;
use std::mem::size_of;
use std::os::fd::AsFd;

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, ArrayOfMaps, IterableMap as _, Map, MapData, MapType, PerCpuArray};
use aya::programs::{ProgramError, ProgramType, SchedClassifier, SocketFilter};
use aya::{Ebpf, EbpfError as AyaEbpfError, EbpfLoader};
use object::{Object as _, ObjectSection as _};
use xudao_ebpf::abi::{
    ABI_SECTION, ABI_VERSION, AddrV4, AddrV6, FastPathState, LPM_KEY_V4_SIZE, LPM_KEY_V6_SIZE,
    MAP_RULES_V4, MAP_RULES_V6, MAP_STATE, MAP_STATS, MAX_RULES_HARD, RULE_SLOTS, RuleValue,
    STATE_MAX_ENTRIES, STATS_MAX_ENTRIES, tcp_socket as tcp, udp_socket as udp,
};

use crate::ebpf::error::{EbpfError, abi_mismatch, map_update};

/// The ELF program name inside the embedded object.
pub(crate) const PROGRAM_NAME: &str = "xudao_classify";
/// The generic Linux object's on-demand LOCAL_OUT admission program.
pub(crate) const LOCAL_TCP_PROGRAM_NAME: &str = "xudao_local_tcp";
/// The kernel rejects LPM tries without `BPF_F_NO_PREALLOC`.
const BPF_F_NO_PREALLOC: u32 = 1;
/// Bound for verifier and load diagnostics kept in an error.
const MAX_DIAGNOSTIC: usize = 4096;

/// Inner IPv4 LPM map.
pub(crate) type InnerV4 = LpmTrie<MapData, AddrV4, RuleValue>;
/// Inner IPv6 LPM map.
pub(crate) type InnerV6 = LpmTrie<MapData, AddrV6, RuleValue>;
/// Outer IPv4 generation array.
pub(crate) type RulesV4Map = ArrayOfMaps<MapData, InnerV4>;
/// Outer IPv6 generation array.
pub(crate) type RulesV6Map = ArrayOfMaps<MapData, InnerV6>;

/// Map handles owned by the server after loading.
pub(crate) struct Maps {
    pub(crate) state: Array<MapData, FastPathState>,
    pub(crate) stats: PerCpuArray<MapData, u64>,
    pub(crate) rules_v4: RulesV4Map,
    pub(crate) rules_v6: RulesV6Map,
}

/// Load and validate the embedded object, then take ownership of its maps.
pub(crate) fn load(object: &[u8]) -> Result<(Ebpf, Maps), EbpfError> {
    verify_object(object)?;
    let mut bpf = EbpfLoader::new()
        .load(object)
        .map_err(classify_load_error)?;
    verify_program(&bpf)?;
    verify_maps(&bpf)?;
    let maps = take_maps(&mut bpf)?;
    Ok((bpf, maps))
}

/// Aya creates every map in a supplied ELF. Each socket consumer selects and
/// validates only its own nested object, independently of the other protocol.
pub(super) struct SocketAbi {
    object_section: &'static str,
    abi_section: &'static str,
    version: u32,
    capacity: u32,
    pub(super) program: &'static str,
    pub(super) map: &'static str,
    pub(super) v4: u32,
    pub(super) v6: u32,
}

pub(super) const UDP: SocketAbi = SocketAbi {
    object_section: udp::OBJECT_SECTION,
    abi_section: udp::ABI_SECTION,
    version: udp::ABI_VERSION,
    capacity: udp::SLOTS,
    program: udp::PROGRAM_NAME,
    map: udp::MAP_NAME,
    v4: udp::V4,
    v6: udp::V6,
};

pub(super) const TCP: SocketAbi = SocketAbi {
    object_section: tcp::OBJECT_SECTION,
    abi_section: tcp::ABI_SECTION,
    version: tcp::ABI_VERSION,
    capacity: tcp::SLOTS,
    program: tcp::PROGRAM_NAME,
    map: tcp::MAP_NAME,
    v4: tcp::V4,
    v6: tcp::V6,
};

pub(super) fn load_socket(abi: &SocketAbi) -> Result<Ebpf, EbpfError> {
    let bytes = socket_object(super::embed::object(), abi)?;
    let bpf = EbpfLoader::new().load(bytes).map_err(classify_load_error)?;
    verify_map(&bpf, abi.map, MapKind::SockMap, 4, 4, abi.capacity)?;
    Ok(bpf)
}

/// Load the classifier into the kernel exactly once.
pub(crate) fn load_program(bpf: &mut Ebpf) -> Result<(), EbpfError> {
    let program = program_mut(bpf)?;
    program.load().map_err(classify_program_error)
}

/// Borrow the classifier after verifying it is a TC program.
pub(crate) fn program_mut(bpf: &mut Ebpf) -> Result<&mut SchedClassifier, EbpfError> {
    let program: &mut SchedClassifier = bpf
        .program_mut(PROGRAM_NAME)
        .ok_or_else(|| abi_mismatch(format!("missing program `{PROGRAM_NAME}`")))?
        .try_into()
        .map_err(|_| abi_mismatch(format!("program `{PROGRAM_NAME}` is not a TC classifier")))?;
    Ok(program)
}

/// Load and type-check the generic object's local-output socket filter, then
/// return its verified descriptor.
///
/// Forwarded-only operation never calls this function, so the optional local
/// program is not loaded unless a caller needs the output admission. The
/// program comes from the same embedded object and shares the already loaded
/// state and rule maps.
#[allow(dead_code)] // Loaded on demand by the local-output admission consumer.
pub(crate) fn load_local_tcp(
    bpf: &mut aya::Ebpf,
) -> Result<std::os::fd::BorrowedFd<'_>, EbpfError> {
    verify_local_tcp_program(bpf)?;
    {
        let program = local_tcp_program_mut(bpf)?;
        match program.fd() {
            Ok(_) => {}
            Err(ProgramError::NotLoaded) => {
                program.load().map_err(classify_program_error)?;
            }
            Err(error) => {
                return Err(EbpfError::LoadVerifier {
                    message: bounded(format!(
                        "program `{LOCAL_TCP_PROGRAM_NAME}` has no descriptor: {error}"
                    )),
                });
            }
        }
    }

    let program: &SocketFilter = bpf
        .program(LOCAL_TCP_PROGRAM_NAME)
        .ok_or_else(|| abi_mismatch(format!("missing program `{LOCAL_TCP_PROGRAM_NAME}`")))?
        .try_into()
        .map_err(|_| {
            abi_mismatch(format!(
                "program `{LOCAL_TCP_PROGRAM_NAME}` is not a socket filter"
            ))
        })?;
    let fd = program.fd().map_err(|error| EbpfError::LoadVerifier {
        message: bounded(format!(
            "program `{LOCAL_TCP_PROGRAM_NAME}` was not loaded: {error}"
        )),
    })?;
    Ok(fd.as_fd())
}

fn verify_local_tcp_program(bpf: &Ebpf) -> Result<(), EbpfError> {
    match bpf.program(LOCAL_TCP_PROGRAM_NAME) {
        Some(program) if program.prog_type() == ProgramType::SocketFilter => Ok(()),
        Some(program) => Err(abi_mismatch(format!(
            "program `{LOCAL_TCP_PROGRAM_NAME}` has type {:?}, expected a socket filter",
            program.prog_type()
        ))),
        None => Err(abi_mismatch(format!(
            "missing program `{LOCAL_TCP_PROGRAM_NAME}`"
        ))),
    }
}

fn local_tcp_program_mut(bpf: &mut Ebpf) -> Result<&mut SocketFilter, EbpfError> {
    bpf.program_mut(LOCAL_TCP_PROGRAM_NAME)
        .ok_or_else(|| abi_mismatch(format!("missing program `{LOCAL_TCP_PROGRAM_NAME}`")))?
        .try_into()
        .map_err(|_| {
            abi_mismatch(format!(
                "program `{LOCAL_TCP_PROGRAM_NAME}` is not a socket filter"
            ))
        })
}

fn verify_program(bpf: &Ebpf) -> Result<(), EbpfError> {
    match bpf.program(PROGRAM_NAME) {
        Some(program) if program.prog_type() == ProgramType::SchedClassifier => Ok(()),
        Some(program) => Err(abi_mismatch(format!(
            "program `{PROGRAM_NAME}` has type {:?}, expected a TC classifier",
            program.prog_type()
        ))),
        None => Err(abi_mismatch(format!("missing program `{PROGRAM_NAME}`"))),
    }
}

fn section<'a>(file: &object::File<'a>, name: &str) -> Result<&'a [u8], EbpfError> {
    let mut sections = file.sections().filter(|s| s.name().ok() == Some(name));
    let section = sections
        .next()
        .ok_or_else(|| abi_mismatch(format!("missing embedded section `{name}`")))?;
    if sections.next().is_some() {
        return Err(abi_mismatch(format!("duplicate embedded section `{name}`")));
    }
    section
        .data()
        .map_err(|error| abi_mismatch(error.to_string()))
}

fn parse_object<'a>(
    bytes: &'a [u8],
    abi_section: &str,
    version: u32,
) -> Result<(object::File<'a>, aya_obj::Object), EbpfError> {
    let file = object::File::parse(bytes).map_err(|error| abi_mismatch(error.to_string()))?;
    if file.architecture() != object::Architecture::Bpf
        || !file.is_64()
        || !file.is_little_endian()
        || file.kind() != object::ObjectKind::Relocatable
    {
        return Err(abi_mismatch("expected a relocatable bpfel object"));
    }
    if section(&file, abi_section)? != version.to_le_bytes() {
        return Err(abi_mismatch(format!(
            "`{abi_section}` must declare ABI {version}"
        )));
    }
    // aya-obj parses the BTF tables without checking the magic or version.
    if !section(&file, ".BTF")?.starts_with(b"\x9f\xeb\x01") {
        return Err(abi_mismatch("expected little-endian BTF version 1"));
    }
    let object = aya_obj::Object::parse(bytes).map_err(|error| abi_mismatch(error.to_string()))?;
    if object.btf.is_none() {
        return Err(abi_mismatch("missing embedded BTF"));
    }
    Ok((file, object))
}

fn verify_object(bytes: &[u8]) -> Result<object::File<'_>, EbpfError> {
    if bytes.is_empty() {
        return Err(EbpfError::UnavailableObject);
    }
    let (file, object) = parse_object(bytes, ABI_SECTION, ABI_VERSION)?;
    if object.maps.len() != 4
        || [&UDP, &TCP].iter().any(|abi| {
            object.programs.contains_key(abi.program)
                || file.section_by_name(abi.abi_section).is_some()
        })
    {
        return Err(abi_mismatch(
            "expected only the four classification maps and no inline socket assignment program",
        ));
    }
    for (name, map_type, value_size, capacity, inner_key_size) in [
        (MAP_STATE, MapType::Array, 4, STATE_MAX_ENTRIES, None),
        (MAP_STATS, MapType::PerCpuArray, 8, STATS_MAX_ENTRIES, None),
        (
            MAP_RULES_V4,
            MapType::ArrayOfMaps,
            4,
            RULE_SLOTS,
            Some(LPM_KEY_V4_SIZE),
        ),
        (
            MAP_RULES_V6,
            MapType::ArrayOfMaps,
            4,
            RULE_SLOTS,
            Some(LPM_KEY_V6_SIZE),
        ),
    ] {
        let map = object
            .maps
            .get(name)
            .ok_or_else(|| abi_mismatch(format!("missing map `{name}`")))?;
        verify_layout(map, name, (map_type as u32, 4, value_size, capacity, 0))?;
        match (map.inner(), inner_key_size) {
            (None, None) => {}
            (Some(inner), Some(key_size)) => verify_layout(
                &inner,
                &format!("{name} inner template"),
                (
                    MapType::LpmTrie as u32,
                    key_size as u32,
                    size_of::<RuleValue>() as u32,
                    MAX_RULES_HARD,
                    BPF_F_NO_PREALLOC,
                ),
            )?,
            _ => {
                return Err(abi_mismatch(format!(
                    "unexpected inner template for `{name}`"
                )));
            }
        }
    }
    Ok(file)
}

fn socket_object<'a>(bytes: &'a [u8], abi: &SocketAbi) -> Result<&'a [u8], EbpfError> {
    let file = verify_object(bytes)?;
    let nested = section(&file, abi.object_section)?;
    let (file, object) = parse_object(nested, abi.abi_section, abi.version)?;
    if [ABI_SECTION, udp::ABI_SECTION, tcp::ABI_SECTION]
        .iter()
        .any(|&name| name != abi.abi_section && file.section_by_name(name).is_some())
    {
        return Err(abi_mismatch("unexpected second ABI in socket object"));
    }
    verify_socket_abi(&object, abi)?;
    Ok(nested)
}

fn verify_socket_abi(object: &aya_obj::Object, abi: &SocketAbi) -> Result<(), EbpfError> {
    if object.maps.len() != 1 || object.programs.len() != 1 {
        return Err(abi_mismatch("expected one socket map and classifier"));
    }
    if !matches!(
        object.programs.get(abi.program).map(|p| &p.section),
        Some(aya_obj::ProgramSection::SchedClassifier)
    ) {
        return Err(abi_mismatch(format!(
            "missing TC classifier `{}`",
            abi.program
        )));
    }
    let map = object
        .maps
        .get(abi.map)
        .ok_or_else(|| abi_mismatch(format!("missing socket map `{}`", abi.map)))?;
    if map.inner().is_some() {
        return Err(abi_mismatch("unexpected socket map inner template"));
    }
    verify_layout(
        map,
        abi.map,
        (MapType::SockMap as u32, 4, 4, abi.capacity, 0),
    )
}

fn verify_layout(
    map: &aya_obj::Map,
    name: &str,
    expected: (u32, u32, u32, u32, u32),
) -> Result<(), EbpfError> {
    let actual = (
        map.map_type(),
        map.key_size(),
        map.value_size(),
        map.max_entries(),
        map.map_flags(),
    );
    if !matches!(map, aya_obj::Map::Btf(_))
        || actual != expected
        || map.map_extra() != 0
        || map.pinning() != aya_obj::maps::PinningType::None
    {
        return Err(abi_mismatch(format!(
            "invalid layout for `{name}`: {actual:?}, expected {expected:?}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum MapKind {
    Array,
    PerCpuArray,
    ArrayOfMaps,
    SockMap,
}

fn verify_maps(bpf: &Ebpf) -> Result<(), EbpfError> {
    let state_value = u32::try_from(size_of::<FastPathState>())
        .map_err(|_| abi_mismatch("state value is too large"))?;
    verify_map(
        bpf,
        MAP_STATE,
        MapKind::Array,
        u32::try_from(size_of::<u32>()).map_err(|_| abi_mismatch("key is too large"))?,
        state_value,
        STATE_MAX_ENTRIES,
    )?;
    verify_map(
        bpf,
        MAP_STATS,
        MapKind::PerCpuArray,
        u32::try_from(size_of::<u32>()).map_err(|_| abi_mismatch("key is too large"))?,
        u32::try_from(size_of::<u64>()).map_err(|_| abi_mismatch("counter is too large"))?,
        STATS_MAX_ENTRIES,
    )?;
    verify_map(
        bpf,
        MAP_RULES_V4,
        MapKind::ArrayOfMaps,
        u32::try_from(size_of::<u32>()).map_err(|_| abi_mismatch("key is too large"))?,
        u32::try_from(size_of::<u32>()).map_err(|_| abi_mismatch("value is too large"))?,
        RULE_SLOTS,
    )?;
    verify_map(
        bpf,
        MAP_RULES_V6,
        MapKind::ArrayOfMaps,
        u32::try_from(size_of::<u32>()).map_err(|_| abi_mismatch("key is too large"))?,
        u32::try_from(size_of::<u32>()).map_err(|_| abi_mismatch("value is too large"))?,
        RULE_SLOTS,
    )?;
    Ok(())
}

fn verify_map(
    bpf: &Ebpf,
    name: &str,
    kind: MapKind,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> Result<(), EbpfError> {
    let map = bpf
        .map(name)
        .ok_or_else(|| abi_mismatch(format!("missing map `{name}`")))?;
    let data = match (kind, map) {
        (MapKind::Array, Map::Array(data))
        | (MapKind::PerCpuArray, Map::PerCpuArray(data))
        | (MapKind::ArrayOfMaps, Map::ArrayOfMaps(data))
        | (MapKind::SockMap, Map::SockMap(data)) => data,
        _ => {
            return Err(abi_mismatch(format!(
                "map `{name}` has an unexpected map type"
            )));
        }
    };
    let expected_type = match kind {
        MapKind::Array => MapType::Array,
        MapKind::PerCpuArray => MapType::PerCpuArray,
        MapKind::ArrayOfMaps => MapType::ArrayOfMaps,
        MapKind::SockMap => MapType::SockMap,
    };
    verify_kernel_layout(
        data,
        name,
        expected_type,
        key_size,
        value_size,
        max_entries,
        0,
    )
}

fn verify_kernel_layout(
    data: &MapData,
    name: &str,
    expected_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
) -> Result<(), EbpfError> {
    let info = data
        .info()
        .map_err(|error| abi_mismatch(format!("cannot inspect map `{name}`: {error}")))?;
    let actual_type = info
        .map_type()
        .map_err(|error| abi_mismatch(format!("cannot read map type of `{name}`: {error}")))?;
    if actual_type != expected_type {
        return Err(abi_mismatch(format!(
            "map `{name}` has type {actual_type:?}, expected {expected_type:?}"
        )));
    }
    if info.key_size() != key_size {
        return Err(abi_mismatch(format!(
            "map `{name}` key size is {}, expected {key_size}",
            info.key_size()
        )));
    }
    if info.value_size() != value_size {
        return Err(abi_mismatch(format!(
            "map `{name}` value size is {}, expected {value_size}",
            info.value_size()
        )));
    }
    if info.max_entries() != max_entries {
        return Err(abi_mismatch(format!(
            "map `{name}` has {} entries, expected {max_entries}",
            info.max_entries()
        )));
    }
    if info.map_flags() != flags {
        return Err(abi_mismatch(format!(
            "map `{name}` has flags {:#x}, expected {flags:#x}",
            info.map_flags()
        )));
    }
    Ok(())
}

fn take_maps(bpf: &mut Ebpf) -> Result<Maps, EbpfError> {
    let state = take(bpf, MAP_STATE)?;
    let state = Array::<MapData, FastPathState>::try_from(state)
        .map_err(|error| abi_mismatch(format!("map `{MAP_STATE}`: {error}")))?;
    let stats = take(bpf, MAP_STATS)?;
    let stats = PerCpuArray::<MapData, u64>::try_from(stats)
        .map_err(|error| abi_mismatch(format!("map `{MAP_STATS}`: {error}")))?;
    let rules_v4 = take(bpf, MAP_RULES_V4)?;
    let rules_v4 = RulesV4Map::try_from(rules_v4)
        .map_err(|error| abi_mismatch(format!("map `{MAP_RULES_V4}`: {error}")))?;
    let rules_v6 = take(bpf, MAP_RULES_V6)?;
    let rules_v6 = RulesV6Map::try_from(rules_v6)
        .map_err(|error| abi_mismatch(format!("map `{MAP_RULES_V6}`: {error}")))?;

    Ok(Maps {
        state,
        stats,
        rules_v4,
        rules_v6,
    })
}

fn take(bpf: &mut Ebpf, name: &str) -> Result<Map, EbpfError> {
    bpf.take_map(name)
        .ok_or_else(|| abi_mismatch(format!("missing map `{name}`")))
}

/// Create and populate one complete IPv4 inner map.
pub(crate) fn build_inner_v4(entries: &[(Key<AddrV4>, RuleValue)]) -> Result<InnerV4, EbpfError> {
    let mut trie = InnerV4::create(MAX_RULES_HARD, BPF_F_NO_PREALLOC)
        .map_err(|error| map_update("cannot create the IPv4 rule map", error))?;
    verify_inner(trie.map(), MAP_RULES_V4, LPM_KEY_V4_SIZE)?;
    for (key, value) in entries {
        trie.insert(key, value, 0)
            .map_err(|error| map_update("cannot insert an IPv4 rule", error))?;
    }
    Ok(trie)
}

/// Create and populate one complete IPv6 inner map.
pub(crate) fn build_inner_v6(entries: &[(Key<AddrV6>, RuleValue)]) -> Result<InnerV6, EbpfError> {
    let mut trie = InnerV6::create(MAX_RULES_HARD, BPF_F_NO_PREALLOC)
        .map_err(|error| map_update("cannot create the IPv6 rule map", error))?;
    verify_inner(trie.map(), MAP_RULES_V6, LPM_KEY_V6_SIZE)?;
    for (key, value) in entries {
        trie.insert(key, value, 0)
            .map_err(|error| map_update("cannot insert an IPv6 rule", error))?;
    }
    Ok(trie)
}

fn verify_inner(data: &MapData, name: &str, key_size: usize) -> Result<(), EbpfError> {
    verify_kernel_layout(
        data,
        name,
        MapType::LpmTrie,
        key_size as u32,
        size_of::<RuleValue>() as u32,
        MAX_RULES_HARD,
        BPF_F_NO_PREALLOC,
    )
}

/// Publish a complete generation into one inactive outer slot.
pub(crate) fn publish(
    maps: &mut Maps,
    slot: u32,
    v4: &InnerV4,
    v6: &InnerV6,
) -> Result<(), EbpfError> {
    maps.rules_v4
        .set(slot, v4, 0)
        .map_err(|error| map_update("cannot publish the IPv4 rule generation", error))?;
    maps.rules_v6
        .set(slot, v6, 0)
        .map_err(|error| map_update("cannot publish the IPv6 rule generation", error))?;
    Ok(())
}

/// Write the single state value.
pub(crate) fn write_state(maps: &mut Maps, generation: u32) -> Result<(), EbpfError> {
    maps.state
        .set(0, &generation, 0)
        .map_err(|error| map_update("cannot write the fast-path publication word", error))
}

fn classify_load_error(error: AyaEbpfError) -> EbpfError {
    match error {
        AyaEbpfError::BtfSourceError(_) | AyaEbpfError::BtfError(_) | AyaEbpfError::NoBTF => {
            EbpfError::UnavailableBtf
        }
        AyaEbpfError::MapError(error) => map_update("cannot create eBPF maps", error),
        other => EbpfError::LoadVerifier {
            message: bounded(other.to_string()),
        },
    }
}

pub(super) fn classify_program_error(error: ProgramError) -> EbpfError {
    match &error {
        ProgramError::LoadError {
            io_error,
            verifier_log,
        } => {
            let verifier = verifier_log.to_string();
            if verifier.trim().is_empty() {
                if is_permission_denied(io_error) {
                    EbpfError::UnavailableCap
                } else {
                    EbpfError::LoadVerifier {
                        message: bounded(format!("{io_error}")),
                    }
                }
            } else {
                EbpfError::LoadVerifier {
                    message: bounded_tail(format!("{verifier}\n(load error: {io_error})")),
                }
            }
        }
        ProgramError::SyscallError(syscall) if is_permission_denied(&syscall.io_error) => {
            EbpfError::UnavailableCap
        }
        _ => EbpfError::LoadVerifier {
            message: bounded(error.to_string()),
        },
    }
}

fn is_permission_denied(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
}

fn bounded(message: String) -> String {
    if message.len() <= MAX_DIAGNOSTIC {
        return message;
    }
    let end = message
        .char_indices()
        .take_while(|(index, _)| *index < MAX_DIAGNOSTIC)
        .last()
        .map_or(0, |(index, character)| index + character.len_utf8());
    let mut message = message;
    message.truncate(end);
    message.push_str(" ... (truncated)");
    message
}

fn bounded_tail(message: String) -> String {
    if message.len() <= MAX_DIAGNOSTIC {
        return message;
    }
    let mut start = message.len() - MAX_DIAGNOSTIC;
    while !message.is_char_boundary(start) {
        start += 1;
    }
    let mut output = String::with_capacity(MAX_DIAGNOSTIC + "... (truncated) ".len());
    output.push_str("... (truncated) ");
    output.push_str(&message[start..]);
    output
}

// The userspace LPM key and aya key layouts are part of the ABI contract.
const _: () = {
    assert!(size_of::<Key<AddrV4>>() == LPM_KEY_V4_SIZE);
    assert!(size_of::<Key<AddrV6>>() == LPM_KEY_V6_SIZE);
};

#[cfg(test)]
mod tests {
    use std::io;

    use aya::maps::MapError;
    use aya_obj::VerifierLog;

    use super::*;

    #[test]
    fn lpm_key_layouts_match_the_abi() {
        assert_eq!(size_of::<Key<AddrV4>>(), LPM_KEY_V4_SIZE);
        assert_eq!(size_of::<Key<AddrV6>>(), LPM_KEY_V6_SIZE);
        assert_eq!(size_of::<FastPathState>(), 4);
        assert_eq!(size_of::<RuleValue>(), 16);
    }

    fn aya_object(bytes: &[u8]) -> aya_obj::Object {
        let mut parsed = aya_obj::Object::parse(bytes).expect("embedded aya object");
        assert!(
            parsed
                .fixup_and_sanitize_btf(|| Some(|_| true))
                .expect("BTF fixups")
                .is_some()
        );
        parsed
    }

    fn section_offset(bytes: &[u8], name: &str) -> usize {
        object::File::parse(bytes)
            .expect("ELF")
            .section_by_name(name)
            .expect("section")
            .file_range()
            .expect("section data")
            .0 as usize
    }

    #[test]
    fn embedded_elf_metadata_is_valid_without_kernel_access() {
        assert_eq!(
            verify_object(b"invalid ELF").unwrap_err().code(),
            "ebpf.abi.mismatch"
        );
        let bytes = crate::ebpf::embed::object();
        if bytes.is_empty() {
            return;
        }
        verify_object(bytes).expect("embedded object's ABI");
        let parsed = aya_object(bytes);
        assert_eq!(ABI_VERSION, 3);
        assert_eq!(parsed.maps.len(), 4);
        for abi in [&UDP, &TCP] {
            assert!(!parsed.maps.contains_key(abi.map));
            assert!(!parsed.programs.contains_key(abi.program));
        }
        assert!(matches!(
            parsed.programs[PROGRAM_NAME].section,
            aya_obj::ProgramSection::SchedClassifier
        ));
        if let Some(program) = parsed.programs.get(LOCAL_TCP_PROGRAM_NAME) {
            assert!(matches!(
                program.section,
                aya_obj::ProgramSection::SocketFilter
            ));
        }
        for name in [ABI_SECTION, ".BTF"] {
            let mut wrong = bytes.to_vec();
            wrong[section_offset(bytes, name)] ^= 1;
            assert_eq!(
                verify_object(&wrong).unwrap_err().code(),
                "ebpf.abi.mismatch"
            );
            for abi in [&UDP, &TCP] {
                assert_eq!(
                    socket_object(&wrong, abi).unwrap_err().code(),
                    "ebpf.abi.mismatch"
                );
            }
        }
    }

    #[test]
    fn socket_elfs_are_optional_and_validated_independently() {
        assert_eq!(udp::ASSIGNED_MARK, crate::MARK);
        assert_eq!(udp::REQUEST_MARK, 0x21);
        assert_eq!(tcp::ASSIGNED_MARK, crate::MARK);
        assert_eq!(tcp::REQUEST_MARK, 0x41);
        assert_eq!(tcp::CONNTRACK_MARK, 0x40);
        check_socket_elf(&UDP, &TCP);
        check_socket_elf(&TCP, &UDP);
    }

    fn check_socket_elf(abi: &SocketAbi, other: &SocketAbi) {
        let bytes = crate::ebpf::embed::object();
        if bytes.is_empty() {
            assert_eq!(
                socket_object(bytes, abi).unwrap_err().code(),
                "ebpf.unavailable.object"
            );
            return;
        }
        let file = verify_object(bytes).expect("classification ABI");
        if file.section_by_name(abi.object_section).is_none() {
            // GKI and legacy Linux objects can lack one or both sections.
            assert_eq!(
                socket_object(bytes, abi).unwrap_err().code(),
                "ebpf.abi.mismatch"
            );
            return;
        }
        let nested = socket_object(bytes, abi).expect("embedded socket ELF");
        let offset = section_offset(bytes, abi.object_section);
        assert_eq!(nested.as_ptr(), bytes[offset..].as_ptr());
        assert_eq!(nested.as_ptr() as usize % 8, 0);
        let parsed = aya_object(nested);
        assert_eq!(parsed.maps.len(), 1);
        assert_eq!(parsed.programs.len(), 1);
        assert_eq!(parsed.maps[abi.map].max_entries(), 2);
        assert!(verify_socket_abi(&parsed, other).is_err());
        for index in [
            0,
            section_offset(nested, abi.abi_section),
            section_offset(nested, ".BTF"),
        ] {
            let mut wrong = bytes.to_vec();
            wrong[offset + index] ^= 1;
            verify_object(&wrong).expect("classification is independent of socket ELFs");
            assert_eq!(
                socket_object(&wrong, abi).unwrap_err().code(),
                "ebpf.abi.mismatch"
            );
            if file.section_by_name(other.object_section).is_some() {
                socket_object(&wrong, other).expect("unrelated socket ELF remains available");
            }
        }
    }

    #[test]
    fn socket_abi_rejects_partial_or_incompatible_layouts() {
        for abi in [&UDP, &TCP] {
            check_incompatible_layouts(abi);
        }
    }

    fn check_incompatible_layouts(abi: &SocketAbi) {
        let bytes = crate::ebpf::embed::object();
        if bytes.is_empty()
            || verify_object(bytes)
                .expect("classification ABI")
                .section_by_name(abi.object_section)
                .is_none()
        {
            return;
        }
        let mut parsed = aya_object(socket_object(bytes, abi).expect("socket ABI"));
        let classifier = aya_object(bytes);
        parsed
            .maps
            .insert(MAP_STATE.into(), classifier.maps[MAP_STATE].clone());
        assert!(verify_socket_abi(&parsed, abi).is_err());
        parsed.maps.remove(MAP_STATE);
        parsed.programs.insert(
            PROGRAM_NAME.into(),
            classifier.programs[PROGRAM_NAME].clone(),
        );
        assert!(verify_socket_abi(&parsed, abi).is_err());
        parsed.programs.remove(PROGRAM_NAME);
        for (capacity, size) in [(1, 4), (3, 4), (2, 8)] {
            let map = parsed.maps.get_mut(abi.map).expect("socket map");
            map.set_max_entries(capacity);
            map.set_value_size(size);
            assert_eq!(
                verify_socket_abi(&parsed, abi).unwrap_err().code(),
                "ebpf.abi.mismatch"
            );
        }
        parsed.maps.remove(abi.map);
        assert!(verify_socket_abi(&parsed, abi).is_err());
    }

    #[test]
    fn local_tcp_program_name_fits_the_kernel_limit() {
        assert!(
            LOCAL_TCP_PROGRAM_NAME.len() <= 15,
            "BPF program names are limited to 15 bytes"
        );
    }

    #[test]
    #[ignore = "requires CAP_BPF/CAP_NET_ADMIN and a built embedded object; run in a disposable netns"]
    fn local_tcp_program_loads_and_classifies_in_the_kernel() {
        use std::os::fd::AsRawFd;

        use aya::programs::{SocketFilter, TestRun, TestRunOptions};
        use xudao_ebpf::abi::{ACTION_DIRECT, ACTION_PUNT, generation_slot};

        let bytes = crate::ebpf::embed::object();
        assert!(!bytes.is_empty(), "build the eBPF object first");

        let generation = 7;
        let direct_v4 = [203, 0, 113, 2];
        let punt_v4 = [203, 0, 113, 3];
        let direct_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let punt_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
        let direct = RuleValue {
            action: ACTION_DIRECT,
            rule_id: 1,
            generation,
            condition: 0,
        };
        let punt = RuleValue {
            action: ACTION_PUNT,
            rule_id: 2,
            generation,
            condition: 0,
        };

        let (mut bpf, mut maps) = load(bytes).expect("load the embedded object");
        let v4 = build_inner_v4(&[
            (Key::new(32, direct_v4), direct),
            (Key::new(32, punt_v4), punt),
        ])
        .expect("build the IPv4 generation");
        let v6 = build_inner_v6(&[(Key::new(128, direct_v6), direct)])
            .expect("build the IPv6 generation");
        publish(&mut maps, generation_slot(generation), &v4, &v6).expect("publish the generation");
        write_state(&mut maps, generation).expect("enable the generation");

        let fd = load_local_tcp(&mut bpf).expect("load the local-output socket filter");
        assert!(fd.as_raw_fd() >= 0);
        let program: &SocketFilter = bpf
            .program(LOCAL_TCP_PROGRAM_NAME)
            .expect("local TCP program")
            .try_into()
            .expect("socket-filter type");

        let run = |packet: &[u8]| {
            program
                .test_run(TestRunOptions {
                    data_in: Some(packet),
                    ..Default::default()
                })
                .expect("BPF_PROG_TEST_RUN")
                .return_value
        };

        assert_eq!(run(&smoke_ipv4_syn(direct_v4)), 1);
        assert_eq!(run(&smoke_ipv4_syn(punt_v4)), 0);
        assert_eq!(run(&smoke_ipv6_syn(direct_v6)), 1);
        assert_eq!(run(&smoke_ipv6_syn(punt_v6)), 0);

        write_state(&mut maps, 0).expect("suspend the generation");
        assert_eq!(run(&smoke_ipv4_syn(direct_v4)), 0);
        assert_eq!(run(&smoke_ipv6_syn(direct_v6)), 0);
    }

    fn smoke_ipv4_syn(destination: AddrV4) -> Vec<u8> {
        let mut packet = [0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&destination);
        smoke_tcp(&mut packet[20..40]);
        smoke_frame(0x0800, &packet)
    }

    fn smoke_ipv6_syn(destination: AddrV6) -> Vec<u8> {
        let mut packet = [0u8; 60];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&20u16.to_be_bytes());
        packet[6] = 6;
        packet[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&destination);
        smoke_tcp(&mut packet[40..60]);
        smoke_frame(0x86dd, &packet)
    }

    /// `BPF_PROG_TEST_RUN` for socket filters supplies an L2 frame; the
    /// kernel strips this header before running the program, matching the
    /// L3 starting point of the `xt_bpf` LOCAL_OUT hook.
    fn smoke_frame(ether_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + payload.len()];
        frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
        frame[14..].copy_from_slice(payload);
        frame
    }

    fn smoke_tcp(segment: &mut [u8]) {
        segment[0..2].copy_from_slice(&12_345u16.to_be_bytes());
        segment[2..4].copy_from_slice(&19_000u16.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = 0x02;
    }

    #[test]
    fn empty_objects_are_rejected() {
        match load(&[]) {
            Err(error) => assert_eq!(error.code(), "ebpf.unavailable.object"),
            Ok(_) => panic!("an empty object must not load"),
        }
    }

    #[test]
    fn map_creation_failures_use_the_map_update_code() {
        let error = classify_load_error(AyaEbpfError::MapError(MapError::CreateError {
            name: "XUDAO_STATE".to_owned(),
            io_error: io::Error::from_raw_os_error(libc::EINVAL),
        }));
        assert_eq!(error.code(), "ebpf.map.update");
    }

    #[test]
    fn missing_btf_uses_the_btf_code() {
        let error = classify_load_error(AyaEbpfError::NoBTF);
        assert_eq!(error.code(), "ebpf.unavailable.btf");
    }

    #[test]
    fn permission_failures_use_the_capability_code() {
        assert!(is_permission_denied(&io::Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(is_permission_denied(&io::Error::from_raw_os_error(
            libc::EACCES
        )));
        assert!(!is_permission_denied(&io::Error::from_raw_os_error(
            libc::EINVAL
        )));
    }

    #[test]
    fn verifier_logs_are_bounded_on_character_boundaries() {
        let message = "é".repeat(MAX_DIAGNOSTIC);
        let bounded = bounded(message);
        assert!(bounded.ends_with(" ... (truncated)"));
        assert!(bounded.len() <= MAX_DIAGNOSTIC + " ... (truncated)".len());
    }

    #[test]
    fn short_diagnostics_are_unchanged() {
        assert_eq!(bounded("short".to_owned()), "short");
    }

    #[test]
    fn short_verifier_tails_are_unchanged() {
        assert_eq!(bounded_tail("short".to_owned()), "short");
    }

    #[test]
    fn verifier_rejection_keeps_tail_for_eacces() {
        let error = classify_program_error(ProgramError::LoadError {
            io_error: io::Error::from_raw_os_error(libc::EACCES),
            verifier_log: VerifierLog::new(
                "R5 tried to add from different maps, paths or scalars; processed 27 insns"
                    .to_owned(),
            ),
        });
        assert_eq!(error.code(), "ebpf.load.verifier");
        assert!(error.to_string().contains("R5 tried to add"));
    }

    #[test]
    fn permission_without_verifier_log_is_capability_failure() {
        let error = classify_program_error(ProgramError::LoadError {
            io_error: io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: VerifierLog::new(String::new()),
        });
        assert_eq!(error.code(), "ebpf.unavailable.cap");
    }

    #[test]
    fn verifier_tail_is_bounded_and_preserved() {
        let tail = "R5 tried to add from different maps, paths or scalars";
        let message = format!("{}{}", "x".repeat(MAX_DIAGNOSTIC * 2), tail);
        let bounded = bounded_tail(message);
        assert!(bounded.starts_with("... (truncated) "));
        assert!(bounded.ends_with(tail));
        assert!(bounded.len() <= MAX_DIAGNOSTIC + "... (truncated) ".len());
    }

    #[test]
    fn verifier_tail_respects_character_boundaries() {
        let message = format!("{}{}", "é".repeat(MAX_DIAGNOSTIC), "tail");
        let bounded = bounded_tail(message);
        assert!(bounded.ends_with("tail"));
        assert!(bounded.len() <= MAX_DIAGNOSTIC + "... (truncated) ".len());
    }
}
