//! Bounded decoder for the mihomo MRS v1 binary rule-set format.
//!
//! Layout (documented from public mihomo docs and observed wire fixtures):
//! one Zstandard frame containing `MRS` + version 1, a behavior byte (0
//! domain, 1 ipcidr), a big-endian i64 declared source entry count, a
//! big-endian i64 reserved-extra length plus its bytes, then a versioned
//! payload:
//!
//! - domain: version 1, i64 word count and big-endian u64 words for the
//!   terminal-node bitmap, i64 word count and big-endian u64 words for the
//!   label bitmap, i64 label count and label bytes. The label bitmap is a
//!   succinct trie over reversed, lower-case domain patterns.
//! - ipcidr: version 1, i64 range count, then big-endian 16-byte address
//!   pairs (inclusive from/to) for each range; IPv4 uses the IPv4-mapped form.
//!
//! Every allocation and traversal is bounded by the limits below; malformed
//! graphs, padding, duplicate branches, unreachable nodes and marker misuse are
//! rejected. This module never executes or interprets input as code.

use std::io::Read;

use ipnet::IpNet;

/// Maximum decompressed payload accepted for one rule set.
const MAX_DECODED_BYTES: u64 = 32 * 1024 * 1024;
/// Zstandard history window accepted while decoding.
const MAX_WINDOW_LOG: u32 = 23;
/// Reserved-extra bytes accepted for forward compatibility.
const MAX_EXTRA_BYTES: i64 = 4096;
/// Maximum pattern width, matching provider limits.
const MAX_PATTERN_BYTES: usize = super::MAX_ENTRY_BYTES;
/// Maximum total bytes of exported patterns, bounding enumeration copies.
const MAX_PATTERN_BUDGET: usize = 64 * 1024 * 1024;
/// Maximum address prefixes produced by range expansion.
const MAX_PREFIXES: usize = super::MAX_PROVIDER_ENTRIES;
/// Maximum trie nodes (labels plus root), bounding traversal and select tables.
const MAX_DOMAIN_NODES: usize = 2_000_000;
/// Maximum transient decoder scratch beyond the decompressed payload.
const MAX_SCRATCH_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub(crate) enum MrsData {
    Domain {
        declared: usize,
        patterns: Vec<String>,
    },
    IpCidr {
        declared: usize,
        prefixes: Vec<IpNet>,
    },
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum MrsError {
    #[error("invalid MRS magic or version")]
    Magic,
    #[error("unsupported MRS behavior {0}")]
    Behavior(u8),
    #[error("MRS is not a single complete Zstandard frame")]
    Frame,
    #[error("MRS decompressed payload exceeds {MAX_DECODED_BYTES} bytes")]
    DecodedSize,
    #[error("MRS declared entry count is out of bounds")]
    DeclaredCount,
    #[error("MRS reserved extra data is out of bounds")]
    Extra,
    #[error("MRS payload is truncated or inconsistent")]
    Truncated,
    #[error("MRS domain strategy version {0} is unsupported")]
    DomainVersion(u8),
    #[error("MRS ipcidr strategy version {0} is unsupported")]
    IpCidrVersion(u8),
    #[error("MRS trie bitmap is inconsistent")]
    Bitmap,
    #[error("MRS trie graph is incomplete or unreachable")]
    Graph,
    #[error("MRS trie has a duplicate sibling label")]
    DuplicateLabel,
    #[error("MRS trie depth or pattern width is out of bounds")]
    PatternBounds,
    #[error("MRS entry limit exceeded")]
    EntryLimit,
    #[error("MRS rule set is empty")]
    Empty,
    #[error("MRS address range is invalid")]
    AddressRange,
    #[error("MRS reserved extra data is not supported")]
    UnsupportedExtra,
    #[error("MRS payload has trailing bytes")]
    Trailing,
    #[error("MRS scratch memory limit exceeded")]
    Scratch,
}

pub(crate) fn decode(bytes: &[u8]) -> Result<MrsData, MrsError> {
    // A valid MRS file is exactly one frame; anything after it is rejected
    // instead of being ignored silently.
    let frame_len =
        zstd::zstd_safe::find_frame_compressed_size(bytes).map_err(|_| MrsError::Frame)?;
    if frame_len != bytes.len() {
        return Err(MrsError::Frame);
    }

    let mut decoder = zstd::stream::read::Decoder::new(bytes)
        .map_err(|_| MrsError::Frame)?
        .single_frame();
    decoder
        .window_log_max(MAX_WINDOW_LOG)
        .map_err(|_| MrsError::Frame)?;
    let output = read_bounded(&mut decoder)?;

    let mut reader = Reader::new(&output);
    if reader.take(4)? != b"MRS\x01" {
        return Err(MrsError::Magic);
    }
    let behavior = reader.u8()?;
    let declared = reader.i64_be()?;
    if !(1..=super::MAX_PROVIDER_ENTRIES as i64).contains(&declared) {
        return Err(MrsError::DeclaredCount);
    }
    let declared = usize::try_from(declared).map_err(|_| MrsError::DeclaredCount)?;
    let extra = reader.i64_be()?;
    if !(0..=MAX_EXTRA_BYTES).contains(&extra) {
        return Err(MrsError::Extra);
    }
    if extra != 0 {
        return Err(MrsError::UnsupportedExtra);
    }

    let data = match behavior {
        0 => {
            let version = reader.u8()?;
            if version != 1 {
                return Err(MrsError::DomainVersion(version));
            }
            decode_domain(&mut reader, declared)?
        }
        1 => {
            let version = reader.u8()?;
            if version != 1 {
                return Err(MrsError::IpCidrVersion(version));
            }
            decode_ipcidr(&mut reader, declared)?
        }
        other => return Err(MrsError::Behavior(other)),
    };
    reader.finish()?;
    Ok(data)
}

fn read_bounded(decoder: &mut impl Read) -> Result<Vec<u8>, MrsError> {
    let mut output = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let read = decoder.read(&mut chunk).map_err(|_| MrsError::Frame)?;
        if read == 0 {
            return Ok(output);
        }
        let next = output.len() as u64 + read as u64;
        if next > MAX_DECODED_BYTES {
            return Err(MrsError::DecodedSize);
        }
        output.extend_from_slice(&chunk[..read]);
    }
}

fn decode_domain(reader: &mut Reader<'_>, declared: usize) -> Result<MrsData, MrsError> {
    let leaves_len = reader.i64_be()?;
    let leaves = reader.words(leaves_len)?;
    let bitmap_len = reader.i64_be()?;
    let bitmap = reader.words(bitmap_len)?;
    let labels_len = reader.i64_be()?;
    let labels = reader.bytes(labels_len)?;

    let domain = DomainSet {
        leaves,
        bitmap,
        labels: labels.to_vec(),
    };
    let patterns = domain.patterns()?;
    Ok(MrsData::Domain { declared, patterns })
}

fn decode_ipcidr(reader: &mut Reader<'_>, declared: usize) -> Result<MrsData, MrsError> {
    let range_count = reader.i64_be()?;
    if !(1..=super::MAX_PROVIDER_ENTRIES as i64).contains(&range_count) {
        return Err(MrsError::EntryLimit);
    }
    let range_count = usize::try_from(range_count).map_err(|_| MrsError::EntryLimit)?;
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for _ in 0..range_count {
        let from = reader.address()?;
        let to = reader.address()?;
        if from > to {
            return Err(MrsError::AddressRange);
        }
        match (ipv4_value(from), ipv4_value(to)) {
            (Some(from), Some(to)) => ipv4.push((from as u128, to as u128)),
            (None, None) => ipv6.push((from, to)),
            _ => return Err(MrsError::AddressRange),
        }
    }
    let mut prefixes = Vec::new();
    for (start, end) in merge_ranges(ipv4) {
        expand_blocks(start, end, 32, &mut prefixes)?;
    }
    for (start, end) in merge_ranges(ipv6) {
        expand_blocks(start, end, 128, &mut prefixes)?;
    }
    if prefixes.is_empty() {
        return Err(MrsError::Empty);
    }
    Ok(MrsData::IpCidr { declared, prefixes })
}

/// Sort and merge overlapping or adjacent ranges so expansion emits ordered,
/// disjoint CIDR blocks and the compiled matcher keeps its indexed lookup.
fn merge_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort_unstable_by_key(|range| range.0);
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => {
                last.1 = last.1.max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Split `[start, end]` into aligned blocks inside a family of `bits` width.
fn expand_blocks(
    mut start: u128,
    end: u128,
    bits: u32,
    prefixes: &mut Vec<IpNet>,
) -> Result<(), MrsError> {
    let limit = if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    if end > limit || start > end {
        return Err(MrsError::AddressRange);
    }
    while start <= end {
        let mut size = start.trailing_zeros().min(bits);
        loop {
            let block_end = if size == bits {
                limit
            } else {
                start + ((1u128 << size) - 1)
            };
            if block_end <= end {
                break;
            }
            if size == 0 {
                return Err(MrsError::AddressRange);
            }
            size -= 1;
        }
        // A full-width block is already aligned to zero; shifting by the
        // family width would overflow (for example `::/0` with size 128).
        let block = if size == 0 || size == bits {
            start
        } else {
            (start >> size) << size
        };
        let block_end = if size == bits {
            limit
        } else {
            block + ((1u128 << size) - 1)
        };
        let prefix = (bits - size) as u8;
        let network = if bits == 32 {
            let octets = (block as u32).to_be_bytes();
            IpNet::new(std::net::Ipv4Addr::from(octets).into(), prefix)
        } else {
            IpNet::new(std::net::Ipv6Addr::from(block.to_be_bytes()).into(), prefix)
        }
        .map_err(|_| MrsError::AddressRange)?;
        prefixes.push(network);
        if prefixes.len() > MAX_PREFIXES {
            return Err(MrsError::EntryLimit);
        }
        if block_end >= end {
            return Ok(());
        }
        start = block_end + 1;
    }
    Ok(())
}

fn ipv4_value(value: u128) -> Option<u32> {
    (value >> 32 == 0xffff).then_some(value as u32)
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], MrsError> {
        let end = self.offset.checked_add(count).ok_or(MrsError::Truncated)?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(MrsError::Truncated)?;
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, MrsError> {
        Ok(self.take(1)?[0])
    }

    fn i64_be(&mut self) -> Result<i64, MrsError> {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(self.take(8)?);
        Ok(i64::from_be_bytes(raw))
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn words(&mut self, count: i64) -> Result<Vec<u64>, MrsError> {
        if count < 1 {
            return Err(MrsError::Truncated);
        }
        let count = usize::try_from(count).map_err(|_| MrsError::Truncated)?;
        let bytes = count.checked_mul(8).ok_or(MrsError::Truncated)?;
        if bytes as u64 > MAX_DECODED_BYTES || self.remaining() < bytes {
            return Err(MrsError::Truncated);
        }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(self.take(8)?);
            values.push(u64::from_be_bytes(raw));
        }
        Ok(values)
    }

    fn bytes(&mut self, count: i64) -> Result<&'a [u8], MrsError> {
        if count < 1 {
            return Err(MrsError::Truncated);
        }
        let count = usize::try_from(count).map_err(|_| MrsError::Truncated)?;
        if count as u64 > MAX_DECODED_BYTES || self.remaining() < count {
            return Err(MrsError::Truncated);
        }
        self.take(count)
    }

    fn address(&mut self) -> Result<u128, MrsError> {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(self.take(16)?);
        Ok(u128::from_be_bytes(raw))
    }

    fn finish(&self) -> Result<(), MrsError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(MrsError::Trailing)
        }
    }
}

struct Frame {
    node: usize,
    position: usize,
    entered: bool,
    key_len: usize,
    has_children: bool,
    sibling_labels: [u64; 4],
}

struct DomainSet {
    leaves: Vec<u64>,
    bitmap: Vec<u64>,
    labels: Vec<u8>,
}

impl DomainSet {
    fn bit(bitmap: &[u64], index: usize) -> Result<bool, MrsError> {
        let word = bitmap.get(index / 64).ok_or(MrsError::Bitmap)?;
        Ok(word & (1u64 << (index % 64)) != 0)
    }

    fn leaf(&self, node: usize) -> Result<bool, MrsError> {
        Self::bit(&self.leaves, node)
    }

    fn patterns(&self) -> Result<Vec<String>, MrsError> {
        let nodes = self
            .labels
            .len()
            .checked_add(1)
            .ok_or(MrsError::PatternBounds)?;
        if nodes > MAX_DOMAIN_NODES {
            return Err(MrsError::Scratch);
        }
        let end = self.bitmap_end()?;
        if end == 0 || end > self.bitmap.len() * 64 {
            return Err(MrsError::Bitmap);
        }
        let zeros = self.count_zeros(end)?;
        if zeros != self.labels.len() || end != zeros * 2 + 1 {
            return Err(MrsError::Bitmap);
        }
        // Trailing zero words beyond the last boundary are padding; reject them
        // instead of letting the parser ignore hidden bytes.
        if self.bitmap.len() * 64 >= end + 64 {
            return Err(MrsError::Bitmap);
        }
        let leaf_bits = self.leaves.len().checked_mul(64).ok_or(MrsError::Bitmap)?;
        if leaf_bits < nodes || leaf_bits - nodes >= 64 {
            return Err(MrsError::Bitmap);
        }
        self.check_leaf_padding(nodes)?;

        let select_bytes = nodes.checked_mul(4).ok_or(MrsError::Scratch)?;
        let scratch = self
            .leaves
            .len()
            .checked_mul(8)
            .and_then(|value| value.checked_add(self.bitmap.len() * 8))
            .and_then(|value| value.checked_add(self.labels.len()))
            .and_then(|value| value.checked_add(select_bytes))
            .ok_or(MrsError::Scratch)?;
        if scratch > MAX_SCRATCH_BYTES {
            return Err(MrsError::Scratch);
        }
        let mut selects = Vec::with_capacity(nodes);
        for index in 0..end {
            if Self::bit(&self.bitmap, index)? {
                selects.push(u32::try_from(index).map_err(|_| MrsError::Scratch)?);
            }
        }
        if selects.len() != nodes {
            return Err(MrsError::Bitmap);
        }

        let mut patterns = Vec::new();
        let mut key = Vec::new();
        let mut budget = 0usize;
        let mut visited_nodes = 0usize;
        let mut edges_seen = 0usize;
        let mut stack = vec![Frame {
            node: 0,
            position: 0,
            entered: false,
            key_len: 0,
            has_children: false,
            sibling_labels: [0; 4],
        }];
        while let Some(frame) = stack.last_mut() {
            if !frame.entered {
                frame.entered = true;
                visited_nodes += 1;
                if self.leaf(frame.node)? {
                    let pattern = normalize_key(&key)?;
                    budget = budget
                        .checked_add(pattern.len())
                        .ok_or(MrsError::PatternBounds)?;
                    if budget > MAX_PATTERN_BUDGET {
                        return Err(MrsError::PatternBounds);
                    }
                    patterns.push(pattern);
                    if patterns.len() > super::MAX_PROVIDER_ENTRIES {
                        return Err(MrsError::EntryLimit);
                    }
                }
            }
            if frame.position >= end {
                return Err(MrsError::Bitmap);
            }
            let position = frame.position;
            frame.position += 1;
            if Self::bit(&self.bitmap, position)? {
                if !frame.has_children && !self.leaf(frame.node)? {
                    return Err(MrsError::Graph);
                }
                let finished = stack.pop().ok_or(MrsError::Bitmap)?;
                key.truncate(finished.key_len);
                if stack.is_empty() {
                    break;
                }
                continue;
            }
            let node = frame.node;
            let child_id = position
                .checked_sub(node)
                .and_then(|value| value.checked_add(1))
                .ok_or(MrsError::Bitmap)?;
            if child_id == 0 || child_id >= nodes {
                return Err(MrsError::Bitmap);
            }
            let label = *self.labels.get(child_id - 1).ok_or(MrsError::Bitmap)?;
            let bit = 1u64 << (label as usize % 64);
            let slot = &mut frame.sibling_labels[label as usize / 64];
            if *slot & bit != 0 {
                return Err(MrsError::DuplicateLabel);
            }
            *slot |= bit;
            frame.has_children = true;
            edges_seen += 1;
            let child_start = selects
                .get(child_id - 1)
                .map(|position| *position as usize + 1)
                .ok_or(MrsError::Bitmap)?;
            let key_len = key.len();
            key.push(label);
            if key.len() > MAX_PATTERN_BYTES {
                return Err(MrsError::PatternBounds);
            }
            stack.push(Frame {
                node: child_id,
                position: child_start,
                entered: false,
                key_len,
                has_children: false,
                sibling_labels: [0; 4],
            });
        }
        if visited_nodes != nodes || edges_seen != zeros {
            return Err(MrsError::Graph);
        }
        if patterns.is_empty() {
            return Err(MrsError::Empty);
        }
        Ok(patterns)
    }

    fn bitmap_end(&self) -> Result<usize, MrsError> {
        for (word_index, word) in self.bitmap.iter().enumerate().rev() {
            if *word != 0 {
                return Ok(word_index * 64 + (64 - word.leading_zeros() as usize));
            }
        }
        Err(MrsError::Bitmap)
    }

    fn count_zeros(&self, end: usize) -> Result<usize, MrsError> {
        let mut zeros = 0usize;
        for index in 0..end {
            if !Self::bit(&self.bitmap, index)? {
                zeros += 1;
            }
        }
        Ok(zeros)
    }

    fn check_leaf_padding(&self, nodes: usize) -> Result<(), MrsError> {
        let bits = self.leaves.len() * 64;
        for index in nodes..bits {
            if Self::bit(&self.leaves, index)? {
                return Err(MrsError::Bitmap);
            }
        }
        Ok(())
    }
}

/// Convert the internal reversed key into the documented provider pattern:
/// a bare exact name, a leading-dot descendants-only pattern, or a leading
/// whole-label wildcard. An internal trailing `+` marks the suffix wildcard
/// node; any other `+`, a partial `*`, an empty label or a control byte is
/// rejected instead of being passed through.
fn normalize_key(key: &[u8]) -> Result<String, MrsError> {
    let mut internal = key;
    if internal.last() == Some(&b'+') {
        // The suffix marker is a whole label added after the leading dot, so
        // the reversed key always ends with ".+". A bare trailing '+' would
        // otherwise silently turn a malformed key into an exact pattern.
        if internal.len() < 3 || internal[internal.len() - 2] != b'.' {
            return Err(MrsError::PatternBounds);
        }
        internal = &internal[..internal.len() - 1];
    }
    if internal.is_empty() || internal.iter().any(|byte| !(b'!'..=b'~').contains(byte)) {
        return Err(MrsError::PatternBounds);
    }
    let mut reversed = internal.to_vec();
    reversed.reverse();
    let pattern = String::from_utf8(reversed).map_err(|_| MrsError::PatternBounds)?;
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(MrsError::PatternBounds);
    }
    let rest = pattern
        .strip_prefix("*.")
        .or_else(|| pattern.strip_prefix('.'));
    let labels = rest.unwrap_or(&pattern);
    if labels.is_empty() {
        return Err(MrsError::PatternBounds);
    }
    for label in labels.split('.') {
        if label.is_empty() {
            return Err(MrsError::PatternBounds);
        }
        if label == "*" {
            continue;
        }
        if label.contains('*') {
            return Err(MrsError::PatternBounds);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(MrsError::PatternBounds);
        }
    }
    Ok(pattern)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    // Synthetic fixtures produced by `mihomo convert-ruleset`.
    const DOMAIN_FIXTURE: &str = "28b52ffd0400ed0100b4024d5253010002016000010001ad555555555418676d726f6f632e2e65656c6c70706d6d6161787865652e2b06003333d249b872a326011672c99c164ebc7719";
    const DOMAIN_FORMS_FIXTURE: &str = "28b52ffd04009d020014044d525301000701000000420cd0000255c556aaaaaaa8aa1aad00266d6f632e6465786c6c69697066776d662e61752a7873652e2e2b2b61622e2e70616565642e2a06002b03cf1c4827b19a0458c825735ad8466107";
    const IP_FIXTURE: &str = "28b52ffd040055010064014d52530101000200000000ffffc63364ffcb007100ff0700a023c06f2609431186e64415cc181c1c9551d31d";
    const IP_MIXED_FIXTURE: &str = "28b52ffd040035020044024d52530101000400000000ffff0affff0affffffffffc00002ffcb007100ff20010db8ff0e00381310c0e70060d0a023c037b305a2a206b0800041119ae64415cc181c1c85826f58";

    fn fixture(hex: &str) -> Vec<u8> {
        hex::decode(hex).expect("fixture hex")
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        zstd::encode_all(payload, 0).expect("encode frame")
    }

    fn header(behavior: u8, declared: i64, strategy: &[u8]) -> Vec<u8> {
        let mut payload = b"MRS\x01".to_vec();
        payload.push(behavior);
        payload.extend_from_slice(&declared.to_be_bytes());
        payload.extend_from_slice(&0i64.to_be_bytes());
        payload.extend_from_slice(strategy);
        payload
    }

    fn domain_payload(
        declared: i64,
        leaves: i64,
        leaves_words: &[u64],
        bitmap_words: &[u64],
        labels: &[u8],
    ) -> Vec<u8> {
        let mut payload = header(0, declared, &[1]);
        payload.extend_from_slice(&leaves.to_be_bytes());
        for word in leaves_words {
            payload.extend_from_slice(&word.to_be_bytes());
        }
        payload.extend_from_slice(&(bitmap_words.len() as i64).to_be_bytes());
        for word in bitmap_words {
            payload.extend_from_slice(&word.to_be_bytes());
        }
        payload.extend_from_slice(&(labels.len() as i64).to_be_bytes());
        payload.extend_from_slice(labels);
        payload
    }

    fn domain_patterns(data: &MrsData) -> Vec<String> {
        let MrsData::Domain { patterns, .. } = data else {
            panic!("expected domain data");
        };
        let mut patterns = patterns.clone();
        patterns.sort();
        patterns
    }

    fn ip_prefixes(data: &MrsData) -> Vec<IpNet> {
        let MrsData::IpCidr { prefixes, .. } = data else {
            panic!("expected ipcidr data");
        };
        prefixes.clone()
    }

    #[test]
    fn decodes_domain_exact_and_suffix_entries() {
        let patterns = domain_patterns(&decode(&fixture(DOMAIN_FIXTURE)).expect("decode fixture"));
        assert_eq!(patterns, [".example.com", "example.com", "example.org"]);
        let MrsData::Domain { declared, .. } = decode(&fixture(DOMAIN_FIXTURE)).unwrap() else {
            panic!()
        };
        assert_eq!(declared, 2);
    }

    #[test]
    fn decodes_domain_wildcard_and_forms() {
        let patterns =
            domain_patterns(&decode(&fixture(DOMAIN_FORMS_FIXTURE)).expect("decode forms"));
        assert_eq!(
            patterns,
            [
                "*.deep.a.example.com",
                "*.wild.com",
                ".example.com",
                ".suffix.com",
                "a.b.example.com",
                "example.com",
                "suffix.com",
            ]
        );
    }

    #[test]
    fn decodes_ipcidr_prefixes() {
        let prefixes = ip_prefixes(&decode(&fixture(IP_FIXTURE)).expect("decode ip"));
        let expected: Vec<IpNet> = ["198.51.100.0/24", "203.0.113.0/24"]
            .iter()
            .map(|text| text.parse().expect("prefix"))
            .collect();
        assert_eq!(prefixes, expected);
    }

    #[test]
    fn decodes_mixed_family_ranges() {
        let prefixes = ip_prefixes(&decode(&fixture(IP_MIXED_FIXTURE)).expect("decode mixed ip"));
        let expected: Vec<IpNet> = [
            "10.0.0.0/8",
            "192.0.2.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
        ]
        .iter()
        .map(|text| text.parse().expect("prefix"))
        .collect();
        assert_eq!(prefixes, expected);
    }

    #[test]
    fn rejects_bad_frames_and_headers() {
        assert!(matches!(decode(b"not a frame"), Err(MrsError::Frame)));
        assert!(matches!(
            decode(&frame(b"XYZ\x01")),
            Err(MrsError::Frame | MrsError::Magic)
        ));
        let truncated = fixture(DOMAIN_FIXTURE);
        let truncated = &truncated[..truncated.len() - 6];
        assert!(decode(truncated).is_err());
        let mut trailing = fixture(DOMAIN_FIXTURE);
        trailing.extend(frame(b"extra"));
        assert!(matches!(decode(&trailing), Err(MrsError::Frame)));
    }

    #[test]
    fn rejects_out_of_bounds_claims_before_allocating() {
        let huge_labels = {
            let mut payload = header(0, 2, &[1]);
            payload.extend_from_slice(&1i64.to_be_bytes());
            payload.extend_from_slice(&0u64.to_be_bytes());
            payload.extend_from_slice(&1i64.to_be_bytes());
            payload.extend_from_slice(&1u64.to_be_bytes());
            payload.extend_from_slice(&0x7fff_ffffi64.to_be_bytes());
            payload
        };
        assert!(matches!(
            decode(&frame(&huge_labels)),
            Err(MrsError::Truncated)
        ));
        let huge_count = header(0, 1_000_000, &[1]);
        assert!(matches!(
            decode(&frame(&huge_count)),
            Err(MrsError::DeclaredCount)
        ));
        let zero_count = header(0, 0, &[1]);
        assert!(matches!(
            decode(&frame(&zero_count)),
            Err(MrsError::DeclaredCount)
        ));
        let negative_extra = b"MRS\x01\x00"
            .iter()
            .chain(2i64.to_be_bytes().iter())
            .chain((-1i64).to_be_bytes().iter())
            .copied()
            .collect::<Vec<u8>>();
        assert!(matches!(
            decode(&frame(&negative_extra)),
            Err(MrsError::Extra)
        ));
    }

    #[test]
    fn rejects_unsupported_versions_and_behaviors() {
        assert!(matches!(
            decode(&frame(&header(2, 1, &[1]))),
            Err(MrsError::Behavior(2))
        ));
        assert!(matches!(
            decode(&frame(&header(0, 1, &[2]))),
            Err(MrsError::DomainVersion(2))
        ));
        assert!(matches!(
            decode(&frame(&header(1, 1, &[2]))),
            Err(MrsError::IpCidrVersion(2))
        ));
    }

    #[test]
    fn rejects_duplicate_sibling_labels() {
        // Root has two children with the same label; each child is a terminal.
        let payload = domain_payload(1, 1, &[0b110], &[0b11100], b"aa");
        assert!(matches!(
            decode(&frame(&payload)),
            Err(MrsError::DuplicateLabel)
        ));
    }

    #[test]
    fn rejects_terminal_branch_without_leaf() {
        // Root has one child, but neither the root nor the child is terminal.
        let payload = domain_payload(1, 1, &[0], &[0b110], b"a");
        assert!(matches!(decode(&frame(&payload)), Err(MrsError::Graph)));
    }

    #[test]
    fn rejects_unreachable_edges() {
        // Two label edges but only one is reachable from the root.
        let payload = domain_payload(1, 1, &[0b110], &[0b10110], b"ab");
        assert!(matches!(decode(&frame(&payload)), Err(MrsError::Graph)));
    }

    #[test]
    fn rejects_leaf_padding_and_extra_bitmap_words() {
        let padding = domain_payload(1, 1, &[0b100], &[0b110], b"a");
        assert!(matches!(decode(&frame(&padding)), Err(MrsError::Bitmap)));
        let extra_word = domain_payload(1, 2, &[0b10, 0], &[0b110, 0], b"a");
        assert!(matches!(decode(&frame(&extra_word)), Err(MrsError::Bitmap)));
    }

    #[test]
    fn rejects_invalid_suffix_and_wildcard_markers() {
        assert!(normalize_key(b"moc.xif+fus.+").is_err());
        assert!(normalize_key(b"moc.xi*ffus").is_err());
        assert!(normalize_key(b"moc.xiffus.+").is_ok());
        assert!(normalize_key(b"moc.xiffus.*").is_ok());
        assert!(normalize_key(b"moc.xiffus").is_ok());
        // A suffix marker without its label delimiter must not degrade to an
        // exact pattern.
        assert!(normalize_key(b"moc.xiffus+").is_err());
        assert!(normalize_key(b"moc.xiffus.++").is_err());
        assert!(normalize_key(b"+").is_err());
    }

    #[test]
    fn ipv4_zero_prefix_stays_zero_prefix() {
        let mut payload = header(1, 1, &[1]);
        payload.extend_from_slice(&1i64.to_be_bytes());
        payload.extend_from_slice(
            &0x00_00_00_00_00_00_00_00_00_00_ff_ff_00_00_00_00u128.to_be_bytes(),
        );
        payload.extend_from_slice(
            &0x00_00_00_00_00_00_00_00_00_00_ff_ff_ff_ff_ff_ffu128.to_be_bytes(),
        );
        let prefixes = ip_prefixes(&decode(&frame(&payload)).expect("ipv4 /0"));
        assert_eq!(prefixes, ["0.0.0.0/0".parse::<IpNet>().expect("prefix")]);
    }

    #[test]
    fn ipv6_full_range_stays_zero_prefix() {
        let mut payload = header(1, 1, &[1]);
        payload.extend_from_slice(&1i64.to_be_bytes());
        payload.extend_from_slice(&0u128.to_be_bytes());
        payload.extend_from_slice(&u128::MAX.to_be_bytes());
        let prefixes = ip_prefixes(&decode(&frame(&payload)).expect("ipv6 /0"));
        assert_eq!(prefixes, ["::/0".parse::<IpNet>().expect("prefix")]);
    }

    #[test]
    fn normalizes_unordered_and_overlapping_ranges() {
        let mut payload = header(1, 3, &[1]);
        payload.extend_from_slice(&3i64.to_be_bytes());
        let mapped = |address: u32| 0x0000_0000_0000_0000_0000_ffff_0000_0000u128 | address as u128;
        for (from, to) in [(203, 255), (0, 127), (100, 200)] {
            payload.extend_from_slice(&mapped(from).to_be_bytes());
            payload.extend_from_slice(&mapped(to).to_be_bytes());
        }
        let prefixes = ip_prefixes(&decode(&frame(&payload)).expect("normalized ranges"));
        let contains = |address: &str| {
            let address: std::net::IpAddr = address.parse().expect("address");
            prefixes.iter().any(|prefix| prefix.contains(&address))
        };
        assert!(contains("0.0.0.0"));
        assert!(contains("0.0.0.127"));
        assert!(contains("0.0.0.100"));
        assert!(contains("0.0.0.200"));
        assert!(contains("0.0.0.203"));
        assert!(contains("0.0.0.255"));
        assert!(!contains("0.0.0.201"));
        assert!(!contains("0.0.0.202"));
        assert!(
            prefixes
                .windows(2)
                .all(|pair| pair[0].broadcast() < pair[1].network())
        );
    }

    #[test]
    fn rejects_oversized_node_tables() {
        let payload = domain_payload(1, 1, &[0], &[0b1], &vec![b'a'; MAX_DOMAIN_NODES + 1]);
        assert!(matches!(decode(&frame(&payload)), Err(MrsError::Scratch)));
    }

    #[test]
    fn never_panics_on_truncated_or_mutated_input() {
        let base = fixture(DOMAIN_FIXTURE);
        for end in 0..base.len() {
            let _ = decode(&base[..end]);
        }
        for index in 0..base.len().min(32) {
            let mut mutated = base.clone();
            mutated[index] ^= 0xff;
            let _ = decode(&mutated);
        }
        let ip = fixture(IP_FIXTURE);
        for end in 0..ip.len() {
            let _ = decode(&ip[..end]);
        }
    }

    #[test]
    fn rejects_missing_strategy_payload() {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 0).expect("encoder");
        encoder.write_all(&header(0, 1, &[])).expect("write");
        let bytes = encoder.finish().expect("finish");
        assert!(decode(&bytes).is_err());
    }
}
