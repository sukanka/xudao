//! Bounded mihomo YAML loading with merge-key expansion.
//!
//! Ordinary documents use the existing serde frontend unchanged. Documents that
//! contain a genuine `<<` merge are parsed to a shared anchor DAG, checked
//! against hard budgets, expanded, and re-emitted with their original scalar
//! spelling before typed validation. Quoted `"<<"` and `!!str <<` remain
//! ordinary keys.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use saphyr_parser::{Event, ParseOptions, Parser, ScalarStyle, StrInput, Tag};
use serde::de::DeserializeOwned;

use crate::ConfigError;

const MAX_INPUT_BYTES: usize = crate::MAX_CONFIG_BYTES as usize;
const MAX_EVENTS: usize = 2_000_000;
const MAX_NODES: usize = 500_000;
const MAX_UNIQUE_SCALAR_BYTES: usize = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 128;
const MAX_ANCHORS: usize = 100_000;
const MAX_MERGE_DEPTH: usize = 32;
const MAX_MERGE_SOURCES: usize = 64;
const MAX_MERGE_INSERTS: usize = 200_000;
const MAX_MERGE_OPS: usize = 2_000_000;
const MAX_EXPANDED_NODES: usize = 1_000_000;
const MAX_EXPANDED_SCALAR_BYTES: usize = 32 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug)]
pub(crate) enum YamlError {
    Serde(serde_yaml_ng::Error),
    Invalid {
        reason: &'static str,
        location: Option<(usize, usize)>,
    },
}

impl YamlError {
    fn invalid(reason: &'static str) -> Self {
        Self::Invalid {
            reason,
            location: None,
        }
    }

    fn at(reason: &'static str, location: (usize, usize)) -> Self {
        Self::Invalid {
            reason,
            location: Some(location),
        }
    }

    fn location(&self) -> String {
        let location = match self {
            Self::Serde(error) => error.location().map(|loc| (loc.line(), loc.column())),
            Self::Invalid { location, .. } => *location,
        };
        location.map_or_else(String::new, |(line, column)| {
            format!(" at line {line}, column {column}")
        })
    }

    pub(crate) fn into_config_error(self) -> ConfigError {
        match self {
            Self::Serde(error) => ConfigError::Yaml(error),
            invalid => ConfigError::Invalid(format!("{invalid} [config-parse]")),
        }
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serde(_) => write!(f, "failed to parse YAML config{}", self.location()),
            Self::Invalid { reason, .. } => write!(f, "{reason}{}", self.location()),
        }
    }
}

impl std::error::Error for YamlError {}

impl From<YamlError> for ConfigError {
    fn from(error: YamlError) -> Self {
        error.into_config_error()
    }
}

#[derive(Clone)]
struct Scalar {
    value: String,
    style: ScalarStyle,
    tag: Option<Tag>,
}

struct NodeData {
    kind: NodeKind,
    height: usize,
    has_merge: bool,
}

struct Entry {
    key: Node,
    value: Node,
    key_alias: bool,
}

enum NodeKind {
    Scalar(Scalar),
    Seq(Vec<Node>),
    Map(Vec<Entry>),
}

type Node = Rc<NodeData>;

#[derive(Clone)]
struct Limits {
    max_events: usize,
    max_nodes: usize,
    max_unique_scalar_bytes: usize,
    max_depth: usize,
    max_anchors: usize,
    max_merge_depth: usize,
    max_merge_sources: usize,
    max_merge_inserts: usize,
    max_merge_ops: usize,
    max_expanded_nodes: usize,
    max_expanded_scalar_bytes: usize,
    max_output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_events: MAX_EVENTS,
            max_nodes: MAX_NODES,
            max_unique_scalar_bytes: MAX_UNIQUE_SCALAR_BYTES,
            max_depth: MAX_DEPTH,
            max_anchors: MAX_ANCHORS,
            max_merge_depth: MAX_MERGE_DEPTH,
            max_merge_sources: MAX_MERGE_SOURCES,
            max_merge_inserts: MAX_MERGE_INSERTS,
            max_merge_ops: MAX_MERGE_OPS,
            max_expanded_nodes: MAX_EXPANDED_NODES,
            max_expanded_scalar_bytes: MAX_EXPANDED_SCALAR_BYTES,
            max_output_bytes: MAX_OUTPUT_BYTES,
        }
    }
}

struct ParseState<'i> {
    parser: Parser<'i, StrInput<'i>>,
    anchors: HashMap<usize, Node>,
    limits: Limits,
    events: usize,
    nodes: usize,
    unique_scalar_bytes: usize,
}

fn fail<T>(error: YamlError) -> Result<T, YamlError> {
    Err(error)
}

const VALID_CORE_TAGS: &[&str] = &[
    "str",
    "int",
    "float",
    "bool",
    "null",
    "map",
    "seq",
    "merge",
    "binary",
    "timestamp",
    "omap",
    "pairs",
    "set",
];

fn is_core_tag(tag: &Tag) -> bool {
    tag.handle == "tag:yaml.org,2002:" || tag.handle == "!!"
}

fn is_valid_core_tag(tag: &Tag) -> bool {
    is_core_tag(tag) && VALID_CORE_TAGS.contains(&tag.suffix.as_str())
}

fn tag_is_merge(tag: Option<&Tag>) -> bool {
    tag.is_some_and(|tag| is_core_tag(tag) && tag.suffix == "merge")
}

fn is_core(tag: &Tag, suffix: &str) -> bool {
    is_core_tag(tag) && tag.suffix == suffix
}

fn scalar(node: &Node) -> Option<&Scalar> {
    match &node.kind {
        NodeKind::Scalar(scalar) => Some(scalar),
        _ => None,
    }
}

fn is_merge_key(node: &Node) -> bool {
    let Some(scalar) = scalar(node) else {
        return false;
    };
    if scalar.value != "<<" {
        return false;
    }
    match scalar.tag.as_ref() {
        None => scalar.style == ScalarStyle::Plain,
        Some(tag) if tag_is_merge(Some(tag)) => matches!(
            scalar.style,
            ScalarStyle::Plain | ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted
        ),
        Some(_) => false,
    }
}

fn entry_is_merge(entry: &Entry) -> bool {
    !entry.key_alias && is_merge_key(&entry.key)
}

fn child_height(node: &Node) -> usize {
    node.height
}

fn finish_node(
    kind: NodeKind,
    height: usize,
    has_merge: bool,
    limits: &Limits,
) -> Result<Node, YamlError> {
    if height > limits.max_depth {
        return fail(YamlError::invalid("YAML structure depth limit exceeded"));
    }
    Ok(Rc::new(NodeData {
        kind,
        height,
        has_merge,
    }))
}

impl<'i> ParseState<'i> {
    fn next(&mut self) -> Result<Event<'i>, YamlError> {
        match self.parser.next_event() {
            Some(Ok((event, _span))) => {
                self.events = self.events.saturating_add(1);
                if self.events > self.limits.max_events {
                    return fail(YamlError::invalid("YAML event limit exceeded"));
                }
                Ok(event)
            }
            Some(Err(error)) => {
                let marker = error.marker();
                fail(YamlError::at(
                    "YAML syntax error",
                    (marker.line(), marker.col().saturating_add(1)),
                ))
            }
            None => fail(YamlError::invalid("unexpected end of YAML stream")),
        }
    }

    fn parse_node(&mut self, event: Event<'i>, depth: usize) -> Result<Node, YamlError> {
        if depth > self.limits.max_depth {
            return fail(YamlError::invalid("YAML nesting depth limit exceeded"));
        }
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.limits.max_nodes {
            return fail(YamlError::invalid("YAML node limit exceeded"));
        }

        match event {
            Event::Scalar(value, style, anchor, tag) => {
                if tag.as_deref().is_some_and(|tag| !is_valid_core_tag(tag)) {
                    return fail(YamlError::invalid("unsupported YAML tag"));
                }
                let value = value.into_owned();
                self.unique_scalar_bytes = self.unique_scalar_bytes.saturating_add(value.len());
                if self.unique_scalar_bytes > self.limits.max_unique_scalar_bytes {
                    return fail(YamlError::invalid("YAML scalar byte limit exceeded"));
                }
                let node = finish_node(
                    NodeKind::Scalar(Scalar {
                        value,
                        style,
                        tag: tag.map(|tag| tag.into_owned()),
                    }),
                    1,
                    false,
                    &self.limits,
                )?;
                self.register_anchor(anchor, &node)?;
                Ok(node)
            }
            Event::Alias(anchor) => self
                .anchors
                .get(&anchor)
                .cloned()
                .ok_or_else(|| YamlError::invalid("unknown YAML anchor")),
            Event::SequenceStart(anchor, tag) => {
                if tag.as_deref().is_some_and(|tag| !is_core(tag, "seq")) {
                    return fail(YamlError::invalid("unsupported YAML collection tag"));
                }
                let mut items = Vec::new();
                let mut has_merge = false;
                let mut height = 1;
                loop {
                    let event = self.next()?;
                    if matches!(event, Event::SequenceEnd) {
                        break;
                    }
                    let item = self.parse_node(event, depth.saturating_add(1))?;
                    has_merge |= item.has_merge;
                    height = height.max(child_height(&item).saturating_add(1));
                    items.push(item);
                }
                let node = finish_node(NodeKind::Seq(items), height, has_merge, &self.limits)?;
                self.register_anchor(anchor, &node)?;
                Ok(node)
            }
            Event::MappingStart(anchor, tag) => {
                if tag.as_deref().is_some_and(|tag| !is_core(tag, "map")) {
                    return fail(YamlError::invalid("unsupported YAML collection tag"));
                }
                let mut entries = Vec::new();
                let mut has_merge = false;
                let mut height = 1;
                loop {
                    let key_event = self.next()?;
                    if matches!(key_event, Event::MappingEnd) {
                        break;
                    }
                    let key_alias = matches!(&key_event, Event::Alias(_));
                    let key = self.parse_node(key_event, depth.saturating_add(1))?;
                    let value_event = self.next()?;
                    let value = self.parse_node(value_event, depth.saturating_add(1))?;
                    let entry = Entry {
                        key,
                        value,
                        key_alias,
                    };
                    has_merge |=
                        entry_is_merge(&entry) || entry.key.has_merge || entry.value.has_merge;
                    height = height
                        .max(child_height(&entry.key).saturating_add(1))
                        .max(child_height(&entry.value).saturating_add(1));
                    entries.push(entry);
                }
                let node = finish_node(NodeKind::Map(entries), height, has_merge, &self.limits)?;
                self.register_anchor(anchor, &node)?;
                Ok(node)
            }
            Event::Nothing => {
                let event = self.next()?;
                self.parse_node(event, depth)
            }
            _ => fail(YamlError::invalid("unexpected YAML event")),
        }
    }

    fn register_anchor(&mut self, anchor: usize, node: &Node) -> Result<(), YamlError> {
        if anchor != 0 {
            if self.anchors.len() >= self.limits.max_anchors {
                return fail(YamlError::invalid("YAML anchor limit exceeded"));
            }
            self.anchors.insert(anchor, node.clone());
        }
        Ok(())
    }
}

fn parse(text: &str, limits: &Limits) -> Result<Node, YamlError> {
    if text.len() > MAX_INPUT_BYTES {
        return fail(YamlError::invalid("YAML input size limit exceeded"));
    }
    let options = ParseOptions::default().max_block_depth(limits.max_depth);
    let mut state = ParseState {
        parser: Parser::new_from_str_with_options(text, options),
        anchors: HashMap::new(),
        limits: limits.clone(),
        events: 0,
        nodes: 0,
        unique_scalar_bytes: 0,
    };
    if !matches!(state.next()?, Event::StreamStart) {
        return fail(YamlError::invalid("unexpected YAML start"));
    }
    if !matches!(state.next()?, Event::DocumentStart(_)) {
        return fail(YamlError::invalid("unexpected YAML document start"));
    }
    let event = state.next()?;
    let root = state.parse_node(event, 0)?;
    if !matches!(state.next()?, Event::DocumentEnd) {
        return fail(YamlError::invalid(
            "multiple YAML documents are not supported",
        ));
    }
    if !matches!(state.next()?, Event::StreamEnd) {
        return fail(YamlError::invalid("trailing YAML content is not supported"));
    }
    Ok(root)
}

struct VisitBudget {
    nodes: usize,
    bytes: usize,
}

fn measure(
    node: &Node,
    depth: usize,
    budget: &mut VisitBudget,
    limits: &Limits,
) -> Result<(), YamlError> {
    if depth > limits.max_depth || node.height > limits.max_depth {
        return fail(YamlError::invalid("expanded YAML depth limit exceeded"));
    }
    budget.nodes = budget.nodes.saturating_add(1);
    if budget.nodes > limits.max_expanded_nodes {
        return fail(YamlError::invalid("expanded YAML node limit exceeded"));
    }
    match &node.kind {
        NodeKind::Scalar(scalar) => {
            budget.bytes = budget.bytes.saturating_add(scalar.value.len());
            if budget.bytes > limits.max_expanded_scalar_bytes {
                return fail(YamlError::invalid(
                    "expanded YAML scalar byte limit exceeded",
                ));
            }
        }
        NodeKind::Seq(items) => {
            for item in items {
                measure(item, depth.saturating_add(1), budget, limits)?;
            }
        }
        NodeKind::Map(entries) => {
            let mut seen = HashSet::new();
            for entry in entries {
                measure(&entry.key, depth.saturating_add(1), budget, limits)?;
                if let Some(key) = scalar(&entry.key)
                    && !seen.insert(key.value.as_str())
                {
                    return fail(YamlError::invalid("duplicate YAML mapping key"));
                }
                measure(&entry.value, depth.saturating_add(1), budget, limits)?;
            }
        }
    }
    Ok(())
}

struct MergeBudget {
    nodes: usize,
    bytes: usize,
    inserts: usize,
    ops: usize,
}

fn charge_node(budget: &mut MergeBudget, limits: &Limits) -> Result<(), YamlError> {
    budget.nodes = budget.nodes.saturating_add(1);
    if budget.nodes > limits.max_expanded_nodes {
        return fail(YamlError::invalid("expanded YAML node limit exceeded"));
    }
    Ok(())
}

fn charge_bytes(budget: &mut MergeBudget, bytes: usize, limits: &Limits) -> Result<(), YamlError> {
    budget.bytes = budget.bytes.saturating_add(bytes);
    if budget.bytes > limits.max_expanded_scalar_bytes {
        return fail(YamlError::invalid(
            "expanded YAML scalar byte limit exceeded",
        ));
    }
    Ok(())
}

fn charge_op(budget: &mut MergeBudget, limits: &Limits) -> Result<(), YamlError> {
    budget.ops = budget.ops.saturating_add(1);
    if budget.ops > limits.max_merge_ops {
        return fail(YamlError::invalid("YAML merge operation limit exceeded"));
    }
    Ok(())
}

fn key_hash(value: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn already_inserted(
    out: &[Entry],
    inserted: &std::collections::HashMap<u64, Vec<usize>>,
    hash: u64,
    value: &str,
) -> bool {
    let Some(indices) = inserted.get(&hash) else {
        return false;
    };
    indices
        .iter()
        .any(|index| scalar(&out[*index].key).is_some_and(|key| key.value == value))
}

fn insert_source(
    out: &mut Vec<Entry>,
    explicit: &HashSet<&str>,
    inserted: &mut std::collections::HashMap<u64, Vec<usize>>,
    source: &[Entry],
    budget: &mut MergeBudget,
    limits: &Limits,
) -> Result<(), YamlError> {
    for entry in source {
        charge_op(budget, limits)?;
        charge_node(budget, limits)?;
        let Some(key_scalar) = scalar(&entry.key) else {
            return fail(YamlError::invalid("non-scalar YAML merge key"));
        };
        charge_bytes(budget, key_scalar.value.len(), limits)?;
        let hash = key_hash(&key_scalar.value);
        if explicit.contains(key_scalar.value.as_str())
            || already_inserted(out, inserted, hash, &key_scalar.value)
        {
            continue;
        }
        budget.inserts = budget.inserts.saturating_add(1);
        if budget.inserts > limits.max_merge_inserts {
            return fail(YamlError::invalid("YAML merge insert limit exceeded"));
        }
        out.push(Entry {
            key: entry.key.clone(),
            value: entry.value.clone(),
            key_alias: entry.key_alias,
        });
        inserted
            .entry(hash)
            .or_default()
            .push(out.len().saturating_sub(1));
    }
    Ok(())
}

fn expand(
    node: Node,
    merge_depth: usize,
    budget: &mut MergeBudget,
    limits: &Limits,
) -> Result<Node, YamlError> {
    if merge_depth > limits.max_merge_depth {
        return fail(YamlError::invalid("YAML merge depth limit exceeded"));
    }
    charge_node(budget, limits)?;
    match &node.kind {
        NodeKind::Scalar(scalar) => {
            charge_bytes(budget, scalar.value.len(), limits)?;
            Ok(node.clone())
        }
        NodeKind::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            let mut height = 1;
            for item in items {
                let item = expand(item.clone(), merge_depth, budget, limits)?;
                height = height.max(child_height(&item).saturating_add(1));
                out.push(item);
            }
            finish_node(NodeKind::Seq(out), height, false, limits)
        }
        NodeKind::Map(entries) => {
            let mut explicit = HashSet::new();
            for entry in entries {
                if entry_is_merge(entry) {
                    continue;
                }
                if let Some(key) = scalar(&entry.key) {
                    explicit.insert(key.value.as_str());
                }
            }
            let mut out = Vec::with_capacity(entries.len());
            let mut inserted = std::collections::HashMap::new();
            let mut height = 1;
            for entry in entries {
                if entry_is_merge(entry) {
                    let source = expand(
                        entry.value.clone(),
                        merge_depth.saturating_add(1),
                        budget,
                        limits,
                    )?;
                    match &source.kind {
                        NodeKind::Map(source_entries) => {
                            insert_source(
                                &mut out,
                                &explicit,
                                &mut inserted,
                                source_entries,
                                budget,
                                limits,
                            )?;
                        }
                        NodeKind::Seq(items) => {
                            if items.len() > limits.max_merge_sources {
                                return fail(YamlError::invalid(
                                    "YAML merge source limit exceeded",
                                ));
                            }
                            for item in items {
                                let NodeKind::Map(source_entries) = &item.kind else {
                                    return fail(YamlError::invalid(
                                        "YAML merge requires a map or sequence of maps",
                                    ));
                                };
                                insert_source(
                                    &mut out,
                                    &explicit,
                                    &mut inserted,
                                    source_entries,
                                    budget,
                                    limits,
                                )?;
                            }
                        }
                        _ => {
                            return fail(YamlError::invalid(
                                "YAML merge requires a map or sequence of maps",
                            ));
                        }
                    }
                    continue;
                }
                charge_node(budget, limits)?;
                if let Some(key_scalar) = scalar(&entry.key) {
                    charge_bytes(budget, key_scalar.value.len(), limits)?;
                }
                let value = expand(entry.value.clone(), merge_depth, budget, limits)?;
                height = height.max(child_height(&entry.key).saturating_add(1));
                height = height.max(child_height(&value).saturating_add(1));
                out.push(Entry {
                    key: entry.key.clone(),
                    value,
                    key_alias: entry.key_alias,
                });
            }
            for entry in &out {
                height = height.max(child_height(&entry.key).saturating_add(1));
                height = height.max(child_height(&entry.value).saturating_add(1));
            }
            finish_node(NodeKind::Map(out), height, false, limits)
        }
    }
}

fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn plain_safe(value: &str) -> bool {
    if value.is_empty() || value.contains(['\n', '\r', '\t']) || value.ends_with(':') {
        return false;
    }
    if value.starts_with([
        ' ', ':', '#', ',', '[', ']', '{', '}', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`',
    ]) {
        return false;
    }
    if let Some(rest) = value.strip_prefix('-').or_else(|| value.strip_prefix('?'))
        && !rest.chars().next().is_some_and(|ch| ch.is_ascii_digit())
    {
        return false;
    }
    !value.contains(": ") && !value.contains(" #")
}

fn tag_text(tag: &Tag) -> String {
    format!("!!{}", tag.suffix)
}

fn scalar_text(scalar: &Scalar) -> String {
    if scalar.style == ScalarStyle::Plain && scalar.value.is_empty() && scalar.tag.is_none() {
        return String::new();
    }
    let mut out = String::new();
    if let Some(tag) = &scalar.tag {
        out.push_str(&tag_text(tag));
        out.push(' ');
    }
    if scalar.style == ScalarStyle::Plain && plain_safe(&scalar.value) {
        out.push_str(&scalar.value);
    } else {
        out.push_str(&quote(&scalar.value));
    }
    out
}

fn inline(node: &Node) -> Option<String> {
    match &node.kind {
        NodeKind::Scalar(scalar) => Some(scalar_text(scalar)),
        NodeKind::Seq(items) if items.is_empty() => Some("[]".to_owned()),
        NodeKind::Map(entries) if entries.is_empty() => Some("{}".to_owned()),
        _ => None,
    }
}

fn emit(node: &Node, indent: usize, out: &mut String, limit: usize) -> Result<(), YamlError> {
    if out.len() > limit {
        return fail(YamlError::invalid("YAML output limit exceeded"));
    }
    let pad = " ".repeat(indent);
    match &node.kind {
        NodeKind::Scalar(scalar) => out.push_str(&scalar_text(scalar)),
        NodeKind::Seq(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            for item in items {
                out.push_str(&pad);
                out.push('-');
                match inline(item) {
                    Some(value) if value.is_empty() => out.push('\n'),
                    Some(value) => {
                        out.push(' ');
                        out.push_str(&value);
                        out.push('\n');
                    }
                    None => {
                        out.push('\n');
                        emit(item, indent.saturating_add(2), out, limit)?;
                    }
                }
                if out.len() > limit {
                    return fail(YamlError::invalid("YAML output limit exceeded"));
                }
            }
        }
        NodeKind::Map(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            for entry in entries {
                let Some(key) = scalar(&entry.key) else {
                    return fail(YamlError::invalid("non-scalar YAML mapping key"));
                };
                let key_text = scalar_text(key);
                if key_text.is_empty() {
                    return fail(YamlError::invalid("empty YAML mapping key"));
                }
                out.push_str(&pad);
                out.push_str(&key_text);
                out.push(':');
                match inline(&entry.value) {
                    Some(value) if value.is_empty() => out.push('\n'),
                    Some(value) => {
                        out.push(' ');
                        out.push_str(&value);
                        out.push('\n');
                    }
                    None => {
                        out.push('\n');
                        emit(&entry.value, indent.saturating_add(2), out, limit)?;
                    }
                }
                if out.len() > limit {
                    return fail(YamlError::invalid("YAML output limit exceeded"));
                }
            }
        }
    }
    Ok(())
}

fn needs_preflight(text: &str) -> bool {
    text.contains("<<")
        || text.contains("!!merge")
        || text.contains("tag:yaml.org,2002:merge")
        || text.contains('&')
        || text.contains('*')
}

/// Parse a YAML document, applying bounded merge keys only when a genuine merge
/// exists. No-merge input takes the existing serde path unchanged.
pub(crate) fn load<T: DeserializeOwned>(text: &str) -> Result<T, YamlError> {
    load_with_limits(text, &Limits::default())
}

fn load_with_limits<T: DeserializeOwned>(text: &str, limits: &Limits) -> Result<T, YamlError> {
    if !needs_preflight(text) {
        return serde_yaml_ng::from_str(text).map_err(YamlError::Serde);
    }
    let root = parse(text, limits)?;
    let mut raw = VisitBudget { nodes: 0, bytes: 0 };
    measure(&root, 0, &mut raw, limits)?;
    if !root.has_merge {
        return serde_yaml_ng::from_str(text).map_err(YamlError::Serde);
    }
    let mut budget = MergeBudget {
        nodes: 0,
        bytes: 0,
        inserts: 0,
        ops: 0,
    };
    let expanded = expand(root, 0, &mut budget, limits)?;
    let mut final_budget = VisitBudget { nodes: 0, bytes: 0 };
    measure(&expanded, 0, &mut final_budget, limits)?;
    let mut output = String::new();
    emit(&expanded, 0, &mut output, limits.max_output_bytes)?;
    serde_yaml_ng::from_str(&output).map_err(YamlError::Serde)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Debug, Deserialize)]
    struct GroupDoc {
        #[serde(default)]
        groups: Vec<Group>,
    }

    #[derive(Debug, Deserialize)]
    struct Group {
        name: String,
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        members: Vec<String>,
        #[serde(default)]
        hidden: Option<bool>,
        #[serde(default)]
        url: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct OptDoc {
        #[serde(default)]
        values: BTreeMap<String, Option<String>>,
    }

    #[derive(Debug, Deserialize)]
    struct ValueDoc {
        #[serde(default)]
        values: BTreeMap<String, String>,
        #[serde(rename = "mixed-port", default)]
        mixed_port: Option<u16>,
        #[serde(default)]
        authentication: Option<Vec<String>>,
    }

    fn parse_groups(text: &str) -> Result<GroupDoc, YamlError> {
        load(text)
    }

    fn parse_yaml(text: &str) -> Result<crate::Config, crate::ConfigError> {
        crate::parse_mihomo(text).map(|loaded| loaded.config)
    }

    #[test]
    fn fast_path_preserves_plain_scalars() {
        let doc: ValueDoc = load("values: {pw: 12345678901234567890}\n").expect("fast path");
        assert_eq!(doc.values["pw"], "12345678901234567890");
    }

    #[test]
    fn preflight_is_conservative_for_merge_tags_and_anchors() {
        assert!(!needs_preflight("values: {pw: 12345678901234567890}\n"));
        assert!(needs_preflight("? <<\n: *defaults\n"));
        assert!(needs_preflight("\u{feff}<<: *a\n"));
        assert!(needs_preflight("groups: [{!!merge \"<<\": *a}]\n"));
        assert!(needs_preflight("values: {a: &x 1, b: *x}\n"));
        assert!(needs_preflight("url: http://127.0.0.1/?a=1&b=2\n"));
    }

    #[test]
    fn conservative_preflight_keeps_ordinary_ampersand_configs() {
        let doc: ValueDoc =
            load("values: {url: 'https://x.invalid/?a=1&b=2'}\n").expect("ordinary ampersand text");
        assert_eq!(doc.values["url"], "https://x.invalid/?a=1&b=2");
    }

    #[test]
    fn plain_values_ending_in_colon_are_quoted() {
        assert!(!plain_safe("value:"));
        assert!(plain_safe("value:part"));
    }

    #[test]
    fn explicit_key_and_bom_merges_are_applied() {
        let explicit = parse_groups(
            "defaults: &d\n  type: select\n  members: [x]\n\
             groups:\n  - ? <<\n    : *d\n    name: g\n",
        )
        .expect("explicit merge key");
        assert_eq!(explicit.groups[0].kind, "select");
        assert_eq!(explicit.groups[0].members, ["x"]);
        let bom: ValueDoc = load("\u{feff}<<: {mixed-port: 17893}\n").expect("BOM merge");
        assert_eq!(bom.mixed_port, Some(17893));
    }

    #[test]
    fn tagged_quoted_merge_key_requires_literal_marker() {
        let doc = parse_groups(
            "base: &b {type: select, members: [x]}\n\
             groups: [{!!merge \"<<\": *b, name: g}]\n",
        )
        .expect("tagged quoted merge");
        assert_eq!(doc.groups[0].members, ["x"]);
    }

    #[test]
    fn invalid_core_tag_suffixes_are_rejected() {
        let text = "base: &b {type: select}\n\
                    groups: [{<<: *b, name: g, value: !!bogus 1}]\n";
        assert!(parse_groups(text).is_err());
    }

    #[test]
    fn alias_heavy_no_merge_documents_are_measured_before_serde() {
        let big = "S".repeat(1024);
        let text = format!("no_merge: &big \"{big}\"\nvalues: {{a: *big, b: *big}}\n");
        let limits = Limits {
            max_expanded_scalar_bytes: 1500,
            ..Limits::default()
        };
        assert!(load_with_limits::<ValueDoc>(&text, &limits).is_err());
    }

    #[test]
    fn empty_plain_stays_null_while_quoted_and_block_stay_empty() {
        let doc: OptDoc =
            load("<<: {mixed-port: 17893}\nvalues:\n  empty:\n  quoted: \"\"\n  block: |\n")
                .expect("empty forms");
        assert_eq!(doc.values["empty"], None);
        assert_eq!(doc.values["quoted"], Some(String::new()));
        assert_eq!(doc.values["block"], Some(String::new()));
    }

    #[test]
    fn empty_proxy_name_is_not_turned_into_null_string() {
        let merged = "mixed-port: 7890\n\
                      proxies:\n  - &p {name: ok, type: socks5, server: 127.0.0.1, port: 1}\n\
                      - {<<: *p, name: }\n\
                      rules: ['MATCH,DIRECT']\n";
        assert!(parse_yaml(merged).is_err());
        let plain = "mixed-port: 7890\n\
                     proxies:\n  - {name: , type: socks5, server: 127.0.0.1, port: 1}\n\
                     rules: ['MATCH,DIRECT']\n";
        assert!(parse_yaml(plain).is_err());
    }

    #[test]
    fn empty_rule_provider_entry_is_rejected_after_merge() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("rules.yaml"),
            "<<: {flag: true}\npayload:\n  -\n",
        )
        .expect("write rules");
        std::fs::write(
            directory.path().join("config.yaml"),
            "mixed-port: 7890\nrule-providers:\n  qa: {type: file, behavior: domain, path: rules.yaml}\nrules:\n  - RULE-SET,qa,DIRECT\n  - MATCH,DIRECT\n",
        )
        .expect("write config");
        assert!(crate::load_from_path(&directory.path().join("config.yaml")).is_err());
    }

    #[test]
    fn alias_as_merge_key_stays_inert() {
        let config = parse_yaml(
            "mixed-port: 7890\n\
             defaults: &d {allow-lan: true}\n\
             k: &mk <<\n\
             *mk : *d\n\
             rules: ['MATCH,DIRECT']\n",
        )
        .expect("alias key");
        assert!(!config.allow_lan);
        let direct = parse_yaml(
            "mixed-port: 7890\n\
             <<: {allow-lan: true}\n\
             rules: ['MATCH,DIRECT']\n",
        )
        .expect("direct merge");
        assert!(direct.allow_lan);
    }

    #[test]
    fn nested_precedence_and_hidden() {
        let doc = parse_groups(
            r#"
base1: &a {name: one, type: select, members: [a], hidden: true}
base2: &b {name: two, type: select, members: [b], hidden: false}
groups:
  - <<: [*a, *b]
    name: seq
  - <<: [*a, *b]
    name: explicit
    members: [c]
    hidden: false
"#,
        )
        .expect("merge");
        assert_eq!(doc.groups[0].name, "seq");
        assert_eq!(doc.groups[0].members, ["a"]);
        assert_eq!(doc.groups[0].hidden, Some(true));
        assert_eq!(doc.groups[1].members, ["c"]);
        assert_eq!(doc.groups[1].hidden, Some(false));
    }

    #[test]
    fn nested_merge_chain_and_tagged_merge_resolve() {
        let doc = parse_groups(
            "base0: &a {type: select, members: [x]}\n\
             base1: &b {<<: *a, hidden: true}\n\
             groups: [{!!merge <<: *b, name: g}]\n",
        )
        .expect("nested tagged merge");
        assert_eq!(doc.groups[0].kind, "select");
        assert_eq!(doc.groups[0].members, ["x"]);
        assert_eq!(doc.groups[0].hidden, Some(true));
    }

    #[test]
    fn top_level_merge_is_applied() {
        let config = parse_yaml(
            "defaults: &d {mixed-port: 7890}\n<<: *d\n\
             proxies: [{name: a, type: socks5, server: 127.0.0.1, port: 1080}]\n\
             proxy-groups: [{name: g, type: select, proxies: [a]}]\n\
             rules: ['MATCH,DIRECT']\n",
        )
        .expect("top-level merge");
        assert_eq!(config.inbounds[0].listen.port(), 7890);
    }

    #[test]
    fn quoted_and_string_tagged_merge_keys_are_inert() {
        let quoted = parse_groups(
            "base: &b {type: url-test, proxies: [a], url: 'http://127.0.0.1:9/'}\n\
             proxies: [{name: a, type: socks5, server: 127.0.0.1, port: 1080}]\n\
             groups: [{\"<<\": *b, name: quoted, type: select, proxies: [a]}]\n",
        )
        .expect("quoted key");
        assert_eq!(quoted.groups[0].url, None);
        let tagged = parse_groups(
            "base: &b {type: url-test, proxies: [a], url: 'http://127.0.0.1:9/'}\n\
             proxies: [{name: a, type: socks5, server: 127.0.0.1, port: 1080}]\n\
             groups: [{!!str <<: *b, name: tagged, type: select, proxies: [a]}]\n\
             extras: [{<<: {x: 1}, name: e}]\n",
        )
        .expect("tagged string key");
        assert_eq!(tagged.groups[0].url, None);
    }

    #[test]
    fn quoted_key_cannot_inject_auth_even_with_a_real_merge() {
        let doc: ValueDoc = load(
            "auth: &a {authentication: ['user:pass']}\n\
             \"<<\": *a\n\
             items: [{<<: {x: 1}, name: g}]\n",
        )
        .expect("quoted key with a real merge elsewhere");
        assert!(doc.authentication.is_none());
    }

    #[test]
    fn numeric_and_empty_plain_scalars_survive() {
        let doc: ValueDoc = load(
            r#"
<<: {mixed-port: 17893, authentication: ['u:p']}
values:
  pw: +12345678901234567890
  hex: 0x1234abcd
  under: 123_456_789
  big: 1234567890123456789012345678901234567890
"#,
        )
        .expect("scalar spellings");
        assert_eq!(doc.values["pw"], "+12345678901234567890");
        assert_eq!(doc.values["hex"], "0x1234abcd");
        assert_eq!(doc.values["under"], "123_456_789");
        assert_eq!(
            doc.values["big"],
            "1234567890123456789012345678901234567890"
        );
        assert_eq!(doc.mixed_port, Some(17893));
    }

    #[test]
    fn invalid_merge_values_and_custom_tags_fail() {
        for source in ["a: &s nope\n", "a: &s\n"] {
            let text = format!("{source}groups: [{{<<: *s, name: g, type: select}}]\n");
            assert!(parse_groups(&text).is_err(), "{source:?}");
        }
        let custom = "base: &b {type: select}\n\
                      groups: [{<<: *b, name: g, value: !custom 1}]\n";
        assert!(parse_groups(custom).is_err());
        let malformed = "base: &b {type: select}\n\
                         groups: [{<<: *b, name: g, value: !<broken}]\n";
        assert!(parse_groups(malformed).is_err());
    }

    #[test]
    fn duplicate_keys_in_parent_and_merge_source_fail() {
        assert!(
            parse_groups(
                "base: &b {type: select}\n\
                 groups: [{<<: *b, name: g, type: select, type: select}]\n"
            )
            .is_err()
        );
        assert!(
            parse_groups(
                "base: &b {type: select, type: select}\n\
                 groups: [{<<: *b, name: g}]\n"
            )
            .is_err()
        );
    }

    #[test]
    fn alias_chain_height_is_bounded_at_creation() {
        let mut text = String::from("a0: &a0 {v: 1}\n");
        for index in 1..200 {
            text.push_str(&format!("a{index}: &a{index} {{v: *a{}}}\n", index - 1));
        }
        text.push_str("<<: *a0\n");
        assert!(load::<ValueDoc>(&text).is_err());
    }

    #[test]
    fn raw_alias_expansion_is_gated_before_expansion() {
        let big = "S".repeat(1024 * 1024);
        let mut aliases = String::new();
        for _ in 0..40 {
            aliases.push_str(" *big,");
        }
        let text = format!("<<: {{values: {{a: &big \"{big}\", b: [{aliases}]}}}}\n");
        let err = load::<ValueDoc>(&text).expect_err("byte gate");
        assert!(err.to_string().contains("byte limit"), "{err}");
    }

    #[test]
    fn node_budget_covers_repeated_alias_children() {
        let limits = Limits {
            max_expanded_nodes: 8,
            ..Limits::default()
        };
        let text = "base: &b [x, x, x, x, x, x]\n\
                    <<: {values: {a: *b, c: *b}}\n";
        assert!(load_with_limits::<serde_yaml_ng::Value>(text, &limits).is_err());
    }

    #[test]
    fn merged_profile_matches_expanded_profile() {
        let merged = r#"
mixed-port: 7890
proxies:
  - &p {name: a, type: socks5, server: 127.0.0.1, port: 1080}
  - {<<: *p, name: b}
proxy-groups:
  - &g
    name: base
    type: url-test
    proxies: [b]
    url: http://127.0.0.1:9/
    interval: 3600
    tolerance: 50
    lazy: true
  - {<<: *g, name: copy}
rules: ['MATCH,DIRECT']
"#;
        let expanded = r#"
mixed-port: 7890
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: b, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: base, type: url-test, proxies: [b], url: 'http://127.0.0.1:9/', interval: 3600, tolerance: 50, lazy: true}
  - {name: copy, type: url-test, proxies: [b], url: 'http://127.0.0.1:9/', interval: 3600, tolerance: 50, lazy: true}
rules: ['MATCH,DIRECT']
"#;
        let merged = parse_yaml(merged).expect("merged profile");
        let expanded = parse_yaml(expanded).expect("expanded profile");
        assert_eq!(merged.outbounds["a"], expanded.outbounds["a"]);
        assert_eq!(merged.outbounds["b"], expanded.outbounds["b"]);
        assert_eq!(merged.groups["base"], expanded.groups["base"]);
        assert_eq!(merged.groups["copy"], expanded.groups["copy"]);
    }

    #[test]
    fn provider_payload_merge_is_applied() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("nodes.yaml"),
            "proxies:\n  - &p {name: a, type: socks5, server: 127.0.0.1, port: 1080}\n  - {<<: *p, name: b}\n",
        )
        .expect("write provider");
        std::fs::write(
            directory.path().join("config.yaml"),
            "mixed-port: 7890\nproxy-providers:\n  qa: {type: file, path: nodes.yaml}\nproxy-groups: [{name: pick, type: select, use: [qa]}]\nrules: ['MATCH,DIRECT']\n",
        )
        .expect("write config");
        let loaded = crate::load_from_path(&directory.path().join("config.yaml")).expect("load");
        assert_eq!(loaded.config.proxy_providers["qa"].nodes, ["a", "b"]);
    }

    #[test]
    fn rule_provider_payload_merge_is_applied() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("rules.yaml"),
            "base: &b\n  payload: ['DOMAIN-SUFFIX,qa.example.invalid', 'DOMAIN,qa.example.org']\n<<: *b\n",
        )
        .expect("write rules");
        std::fs::write(
            directory.path().join("config.yaml"),
            "mixed-port: 7890\nrule-providers:\n  qa: {type: file, behavior: classical, path: rules.yaml}\nrules:\n  - RULE-SET,qa,DIRECT\n  - MATCH,DIRECT\n",
        )
        .expect("write config");
        let loaded = crate::load_from_path(&directory.path().join("config.yaml")).expect("load");
        assert_eq!(loaded.config.rule_providers["qa"].rule_count, 2);
    }

    #[test]
    fn provider_reparse_uses_the_merge_loader() {
        let directory = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            directory.path().join("peer.yaml"),
            "proxies:\n  - {name: old, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("provider");
        std::fs::write(
            directory.path().join("config.yaml"),
            r#"
defaults: &d
  proxy-providers:
    peer: {type: file, path: peer.yaml}
<<: *d
mixed-port: 7890
proxy-groups: [{name: peer-group, type: select, use: [peer]}]
rules: ['MATCH,DIRECT']
"#,
        )
        .expect("config");
        let config = crate::load_from_path(&directory.path().join("config.yaml"))
            .expect("initial merge load")
            .config;
        assert_eq!(config.groups["peer-group"].members, ["old"]);
        std::fs::write(
            directory.path().join("peer.yaml"),
            "proxies:\n  - {name: new, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .expect("updated provider");
        let next = config
            .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "peer", None)
            .expect("provider update")
            .config
            .expect("changed provider");
        assert_eq!(next.groups["peer-group"].members, ["new"]);
        std::fs::write(
            directory.path().join("peer.yaml"),
            "base: &p {type: socks5, server: 127.0.0.1, port: 1}\nproxies:\n  - {<<: *p, name: }\n",
        )
        .expect("empty-name provider");
        assert!(
            config
                .prepare_provider_update(&config.rules, crate::ProviderSource::Proxy, "peer", None,)
                .is_err()
        );
    }
}
