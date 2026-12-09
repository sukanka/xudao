//! aya object loading, ABI validation, and map publication.
//!
//! Only the object embedded by `build.rs` is ever loaded. Every map name,
//! type, key/value size, entry count, and flag is checked against
//! `xudao_ebpf::abi` before the loader publishes any rule generation.

use std::io;
use std::mem::size_of;

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, ArrayOfMaps, IterableMap as _, Map, MapData, MapType, PerCpuArray};
use aya::programs::{ProgramError, ProgramType, SchedClassifier};
use aya::{Ebpf, EbpfError as AyaEbpfError, EbpfLoader};
use object::{Object as _, ObjectSection as _};
use xudao_ebpf::abi::{
    ABI_SECTION, ABI_VERSION, AddrV4, AddrV6, FastPathState, LPM_KEY_V4_SIZE, LPM_KEY_V6_SIZE,
    MAP_RULES_V4, MAP_RULES_V6, MAP_STATE, MAP_STATS, MAX_RULES_HARD, RULE_SLOTS, RuleValue,
    STATE_MAX_ENTRIES, STATS_MAX_ENTRIES,
};

use crate::ebpf::error::{EbpfError, abi_mismatch, map_update};

/// The ELF program name inside the embedded object.
pub(crate) const PROGRAM_NAME: &str = "xudao_classify";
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
    if object.is_empty() {
        return Err(EbpfError::UnavailableObject);
    }

    verify_object(object)?;
    let mut bpf = EbpfLoader::new()
        .load(object)
        .map_err(classify_load_error)?;
    verify_program(&bpf)?;
    verify_maps(&bpf)?;
    let maps = take_maps(&mut bpf)?;
    Ok((bpf, maps))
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

fn verify_object(bytes: &[u8]) -> Result<(), EbpfError> {
    let file = object::File::parse(bytes).map_err(|error| abi_mismatch(error.to_string()))?;
    let version = file
        .section_by_name(ABI_SECTION)
        .and_then(|section| section.data().ok());
    if version != Some(&ABI_VERSION.to_le_bytes()) {
        return Err(abi_mismatch(format!(
            "embedded object must declare ABI {ABI_VERSION}"
        )));
    }
    let object = aya_obj::Object::parse(bytes).map_err(|error| abi_mismatch(error.to_string()))?;
    if object.btf.is_none() || object.maps.len() != 4 {
        return Err(abi_mismatch("expected BTF and exactly four ABI maps"));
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
    Ok(())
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
        | (MapKind::ArrayOfMaps, Map::ArrayOfMaps(data)) => data,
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

fn classify_program_error(error: ProgramError) -> EbpfError {
    match &error {
        ProgramError::LoadError {
            io_error,
            verifier_log,
        } => {
            if is_permission_denied(io_error) {
                EbpfError::UnavailableCap
            } else {
                EbpfError::LoadVerifier {
                    message: bounded(format!("{io_error}: {verifier_log}")),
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

// The userspace LPM key and aya key layouts are part of the ABI contract.
const _: () = {
    assert!(size_of::<Key<AddrV4>>() == LPM_KEY_V4_SIZE);
    assert!(size_of::<Key<AddrV6>>() == LPM_KEY_V6_SIZE);
};

#[cfg(test)]
mod tests {
    use std::io;

    use aya::maps::MapError;

    use super::*;

    #[test]
    fn lpm_key_layouts_match_the_abi() {
        assert_eq!(size_of::<Key<AddrV4>>(), LPM_KEY_V4_SIZE);
        assert_eq!(size_of::<Key<AddrV6>>(), LPM_KEY_V6_SIZE);
        assert_eq!(size_of::<FastPathState>(), 4);
        assert_eq!(size_of::<RuleValue>(), 16);
    }

    #[test]
    fn embedded_elf_metadata_is_valid_without_kernel_access() {
        let bytes = crate::ebpf::embed::object();
        if !bytes.is_empty() {
            verify_object(bytes).expect("embedded object's ABI");
            let mut wrong = bytes.to_vec();
            let file = object::File::parse(bytes).expect("embedded file");
            let (offset, _) = file
                .section_by_name(ABI_SECTION)
                .expect("ABI section")
                .file_range()
                .expect("ABI data");
            wrong[offset as usize] = 2;
            assert_eq!(
                verify_object(&wrong).unwrap_err().code(),
                "ebpf.abi.mismatch"
            );
        }
        assert_eq!(
            verify_object(b"invalid ELF").unwrap_err().code(),
            "ebpf.abi.mismatch"
        );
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
}
