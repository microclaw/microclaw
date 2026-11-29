//! Comment-preserving persistence for the YAML config file.
//!
//! A save is expressed as the difference between two `Config` values. The
//! difference is turned into a list of path operations (set / delete) and
//! applied to the *text* of the file by a small block-YAML editor, so comments,
//! key order and formatting of everything that did not change survive.
//!
//! The editor is deliberately conservative: after patching, the result is
//! parsed again and compared with the value the file is supposed to hold. If
//! the two differ (flow-style parents, anchors, exotic layouts), the file is
//! rewritten from the expected value instead — correct, at the cost of the
//! comments inside the body.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;
use serde_yaml::{Mapping, Value};

use crate::engine::config::Config;
use crate::protocol::error::MicroClawError;

#[derive(Debug, Clone)]
enum ChangeKind {
    Set(Value),
    Delete,
}

#[derive(Debug, Clone)]
struct YamlChange {
    path: Vec<String>,
    kind: ChangeKind,
}

/// Persist the difference between `before` and `after` into the config file at
/// `path`, keeping comments and unrelated formatting.
pub fn save_config_delta_preserving_comments(
    path: &Path,
    before: &Config,
    after: &Config,
) -> Result<(), MicroClawError> {
    save_config_delta_with_removals(path, before, after, &[])
}

/// Like [`save_config_delta_preserving_comments`], and additionally removes
/// the keys named by `removals` (each a path of mapping keys from the document
/// root) from the file. A removal wins over any change at or below its path.
pub fn save_config_delta_with_removals(
    path: &Path,
    before: &Config,
    after: &Config,
    removals: &[Vec<String>],
) -> Result<(), MicroClawError> {
    if !path.exists() {
        return after.save_yaml(&path.to_string_lossy());
    }

    let raw = std::fs::read_to_string(path).map_err(|e| {
        MicroClawError::Config(format!(
            "Failed to read config file {}: {e}",
            path.display()
        ))
    })?;

    let before_yaml = serde_yaml::to_value(before)
        .map_err(|e| MicroClawError::Config(format!("Failed to serialize previous config: {e}")))?;
    let after_yaml = serde_yaml::to_value(after)
        .map_err(|e| MicroClawError::Config(format!("Failed to serialize updated config: {e}")))?;

    let Some(rendered) = patch_config_yaml(&raw, &before_yaml, &after_yaml, removals)? else {
        return Ok(());
    };

    std::fs::write(path, rendered).map_err(|e| {
        MicroClawError::Config(format!(
            "Failed to write config file {}: {e}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Deserialize a list of numeric IDs (Discord snowflakes and the like) from
/// either integers or decimal strings. Snowflakes exceed 2^53, so JSON clients
/// have to send them as strings; YAML files usually hold plain integers.
pub fn deserialize_u64_id_list<'de, D>(deserializer: D) -> Result<Vec<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum IdRepr {
        Number(u64),
        Text(String),
    }

    let items = Option::<Vec<IdRepr>>::deserialize(deserializer)?.unwrap_or_default();
    items
        .into_iter()
        .map(|item| match item {
            IdRepr::Number(value) => Ok(value),
            IdRepr::Text(text) => text.trim().parse::<u64>().map_err(|_| {
                serde::de::Error::custom(format!(
                    "invalid id '{text}': expected an unsigned integer or a string of digits"
                ))
            }),
        })
        .collect()
}

/// Compute the new file text, or `None` when the file already holds every
/// requested value.
fn patch_config_yaml(
    raw: &str,
    before: &Value,
    after: &Value,
    removals: &[Vec<String>],
) -> Result<Option<String>, MicroClawError> {
    let current = parse_document(raw)
        .map_err(|e| MicroClawError::Config(format!("Failed to parse YAML config: {e}")))?;

    let ops = plan_changes(&current, before, after, removals);
    if ops.is_empty() {
        return Ok(None);
    }

    let mut expected = current;
    for op in &ops {
        match &op.kind {
            ChangeKind::Set(value) => set_value_at(&mut expected, &op.path, value.clone()),
            ChangeKind::Delete => remove_value_at(&mut expected, &op.path),
        }
    }
    apply_changes(raw, &expected, &ops).map(Some)
}

/// Rewrite the text of a config file so that it parses to `after`, keeping
/// comments, key order and the formatting of everything that did not change
/// (the same editor a save uses). Used by `microclaw upgrade --migrate` to
/// move keys.
pub fn rewrite_config_text(raw: &str, after: &Value) -> Result<String, MicroClawError> {
    let current = parse_document(raw)
        .map_err(|e| MicroClawError::Config(format!("Failed to parse YAML config: {e}")))?;
    let mut ops = collect_changes(&current, after);
    if ops.is_empty() {
        return Ok(raw.to_string());
    }
    ops.sort_by_key(|op| (matches!(op.kind, ChangeKind::Set(_)), op.path.len()));
    apply_changes(raw, after, &ops)
}

/// Apply `ops` to the text; `expected` is what the result must parse to.
fn apply_changes(
    raw: &str,
    expected: &Value,
    ops: &[YamlChange],
) -> Result<String, MicroClawError> {
    let mut text = YamlText::parse(raw);
    let patched = ops
        .iter()
        .try_for_each(|op| text.apply(op, expected))
        .map(|()| text.render());
    if let Some(patched) = patched {
        if parse_document(&patched).is_ok_and(|value| &value == expected) {
            return Ok(patched);
        }
    }

    tracing::warn!(
        "config file layout could not be patched in place; rewriting it without inline comments"
    );
    let body = serde_yaml::to_string(expected)
        .map_err(|e| MicroClawError::Config(format!("Failed to serialize updated config: {e}")))?;
    Ok(restore_leading_comments(raw, &body))
}

fn parse_document(raw: &str) -> Result<Value, String> {
    let value = if raw.trim().is_empty() {
        Value::Null
    } else {
        serde_yaml::from_str::<Value>(raw).map_err(|e| e.to_string())?
    };
    match value {
        Value::Null => Ok(Value::Mapping(Mapping::new())),
        Value::Mapping(_) => Ok(value),
        _ => Err("top-level YAML node is not a mapping".to_string()),
    }
}

/// Turn the config difference into operations against what the file holds.
fn plan_changes(
    current: &Value,
    before: &Value,
    after: &Value,
    removals: &[Vec<String>],
) -> Vec<YamlChange> {
    let mut changes = collect_changes(before, after);

    // `channels` is synthesized in memory from the legacy flat keys while the
    // file has no channels of its own. Writing only the changed channel would
    // switch that synthesis off and silently drop the others, so materialize
    // the whole map the first time one of its entries is written.
    let file_has_channels = value_at(current, &["channels".to_string()])
        .and_then(Value::as_mapping)
        .is_some_and(|map| !map.is_empty());
    let is_channel_entry =
        |change: &YamlChange| change.path.len() > 1 && change.path[0] == "channels";
    let sets_channel_entry = changes
        .iter()
        .any(|change| is_channel_entry(change) && matches!(change.kind, ChangeKind::Set(_)));
    if !file_has_channels && sets_channel_entry {
        changes.retain(|change| !is_channel_entry(change));
        if let Some(channels) = value_at(after, &["channels".to_string()]) {
            changes.push(YamlChange {
                path: vec!["channels".to_string()],
                kind: ChangeKind::Set(channels.clone()),
            });
        }
    }

    let mut ops: Vec<YamlChange> = removals
        .iter()
        .filter(|path| !path.is_empty())
        .map(|path| YamlChange {
            path: path.clone(),
            kind: ChangeKind::Delete,
        })
        .collect();

    for change in changes {
        if removals
            .iter()
            .any(|removed| !removed.is_empty() && change.path.starts_with(removed))
        {
            continue;
        }
        if is_derived_provider_profile(current, after, &change.path) {
            continue;
        }
        let kind = match change.kind {
            ChangeKind::Delete => ChangeKind::Delete,
            ChangeKind::Set(mut value) => {
                if is_provider_profile_path(&change.path) {
                    prune_nulls(&mut value);
                }
                if value.is_null() && !keeps_literal_null(&change.path) {
                    // `key: null` and a missing key load identically for the
                    // optional settings this covers; dropping the key keeps
                    // the file free of null noise.
                    ChangeKind::Delete
                } else {
                    ChangeKind::Set(value)
                }
            }
        };
        ops.push(YamlChange {
            path: change.path,
            kind,
        });
    }

    // Drop everything the file already satisfies, so that repeating a save is
    // a no-op and never reformats the file.
    ops.retain(|op| match &op.kind {
        ChangeKind::Delete => value_at(current, &op.path).is_some(),
        ChangeKind::Set(value) => value_at(current, &op.path) != Some(value),
    });
    ops.sort_by_key(|op| (matches!(op.kind, ChangeKind::Set(_)), op.path.len()));
    ops
}

fn is_provider_profile_path(path: &[String]) -> bool {
    matches!(
        path.first().map(String::as_str),
        Some("provider_presets" | "llm_providers")
    )
}

/// `post_deserialize` copies every `provider_presets` entry into the in-memory
/// `llm_providers` map. That copy is derived state: persisting it would
/// duplicate the preset and later shadow edits to it.
fn is_derived_provider_profile(current: &Value, after: &Value, path: &[String]) -> bool {
    if path.len() < 2 || path[0] != "llm_providers" {
        return false;
    }
    let in_file = value_at(current, &path[..2]).is_some();
    let preset_path = ["provider_presets".to_string(), path[1].clone()];
    !in_file && value_at(after, &preset_path).is_some()
}

/// In request-body overrides a `null` is an instruction ("unset this
/// parameter"), not an absent value, so it has to be written out.
fn keeps_literal_null(path: &[String]) -> bool {
    path.first()
        .is_some_and(|key| key.starts_with("openai_compat_body_overrides"))
}

fn prune_nulls(value: &mut Value) {
    if let Value::Mapping(map) = value {
        map.retain(|_, child| !child.is_null());
        for (_, child) in map.iter_mut() {
            prune_nulls(child);
        }
    }
}

fn collect_changes(before: &Value, after: &Value) -> Vec<YamlChange> {
    let mut out = Vec::new();
    collect_changes_rec(&mut out, Vec::new(), Some(before), Some(after));
    out.sort_by_key(|item| item.path.len());
    out
}

fn collect_changes_rec(
    out: &mut Vec<YamlChange>,
    path: Vec<String>,
    before: Option<&Value>,
    after: Option<&Value>,
) {
    match (before, after) {
        (Some(Value::Mapping(before_map)), Some(Value::Mapping(after_map))) => {
            let mut keys = BTreeSet::new();
            for key in before_map.keys() {
                keys.insert(yaml_key_to_string(key));
            }
            for key in after_map.keys() {
                keys.insert(yaml_key_to_string(key));
            }
            for key in keys {
                let mut next_path = path.clone();
                next_path.push(key.clone());
                let before_value = mapping_get(before_map, &key);
                let after_value = mapping_get(after_map, &key);
                collect_changes_rec(out, next_path, before_value, after_value);
            }
        }
        (Some(before_value), Some(after_value)) => {
            if before_value != after_value {
                out.push(YamlChange {
                    path,
                    kind: ChangeKind::Set(after_value.clone()),
                });
            }
        }
        (None, Some(after_value)) => out.push(YamlChange {
            path,
            kind: ChangeKind::Set(after_value.clone()),
        }),
        (Some(_), None) => out.push(YamlChange {
            path,
            kind: ChangeKind::Delete,
        }),
        (None, None) => {}
    }
}

fn mapping_get<'a>(map: &'a Mapping, key: &str) -> Option<&'a Value> {
    map.iter()
        .find_map(|(k, v)| (yaml_key_to_string(k) == key).then_some(v))
}

fn yaml_key_to_string(key: &Value) -> String {
    match key {
        Value::String(v) => v.clone(),
        _ => serde_yaml::to_string(key)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

fn value_at<'a>(root: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter()
        .try_fold(root, |node, key| mapping_get(node.as_mapping()?, key))
}

fn existing_key(map: &Mapping, key: &str) -> Value {
    map.keys()
        .find(|candidate| yaml_key_to_string(candidate) == key)
        .cloned()
        .unwrap_or_else(|| Value::String(key.to_string()))
}

fn set_value_at(root: &mut Value, path: &[String], value: Value) {
    let Some((first, rest)) = path.split_first() else {
        *root = value;
        return;
    };
    if !root.is_mapping() {
        *root = Value::Mapping(Mapping::new());
    }
    if let Value::Mapping(map) = root {
        let key = existing_key(map, first);
        let entry = map.entry(key).or_insert(Value::Null);
        set_value_at(entry, rest, value);
    }
}

fn remove_value_at(root: &mut Value, path: &[String]) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    let Value::Mapping(map) = root else {
        return;
    };
    let key = existing_key(map, first);
    if rest.is_empty() {
        map.shift_remove(&key);
    } else if let Some(child) = map.get_mut(&key) {
        remove_value_at(child, rest);
    }
}

// ---------------------------------------------------------------------------
// Text editor for block-style YAML
// ---------------------------------------------------------------------------

/// The children of one block mapping: the lines `start..end`, whose keys sit
/// at column `indent`. `parent` is the line of the key that owns the mapping
/// (`None` for the document root).
#[derive(Debug, Clone, Copy)]
struct Region {
    start: usize,
    end: usize,
    indent: usize,
    parent: Option<usize>,
}

/// One `key: value` entry: the key line and every line of its value.
#[derive(Debug, Clone, Copy)]
struct Entry {
    line: usize,
    indent: usize,
    /// Byte offset in the key line just past the `:`.
    value_start: usize,
    /// Exclusive end line of the entry.
    end: usize,
}

struct YamlText {
    lines: Vec<String>,
    /// Indentation width used by the file for nested mappings.
    step: usize,
    crlf: bool,
}

impl YamlText {
    fn parse(raw: &str) -> Self {
        let crlf = raw.contains("\r\n");
        let normalized = if crlf {
            raw.replace("\r\n", "\n")
        } else {
            raw.to_string()
        };
        let lines: Vec<String> = normalized.split('\n').map(str::to_string).collect();
        let step = detect_indent_step(&lines);
        Self { lines, step, crlf }
    }

    fn render(&self) -> String {
        let mut out = self.lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if self.crlf {
            out = out.replace('\n', "\r\n");
        }
        out
    }

    /// Apply one operation. `None` means the layout is beyond this editor and
    /// the caller has to fall back to a full rewrite.
    fn apply(&mut self, op: &YamlChange, expected: &Value) -> Option<()> {
        let mut region = self.root_region();
        for (depth, segment) in op.path.iter().enumerate() {
            let Some(entry) = self.find_key(&region, segment) else {
                if let ChangeKind::Set(value) = &op.kind {
                    let nested = nest_value(&op.path[depth + 1..], value.clone());
                    let head = format!("{}{}:", " ".repeat(region.indent), render_key(segment));
                    let lines =
                        render_node(head, &nested, region.indent + self.step, self.step, "");
                    self.insert_into(&region, lines);
                }
                return Some(());
            };
            if depth + 1 == op.path.len() {
                match &op.kind {
                    ChangeKind::Set(value) => self.replace_entry(&entry, value),
                    ChangeKind::Delete => self.remove_entry(&region, &entry),
                }
                return Some(());
            }
            match self.child_region(&entry) {
                Some(child) => region = child,
                None => {
                    // The parent is not a block mapping (flow style, scalar,
                    // sequence): re-render that whole subtree as it should be.
                    let subtree = value_at(expected, &op.path[..=depth])?;
                    self.replace_entry(&entry, subtree);
                    return Some(());
                }
            }
        }
        Some(())
    }

    fn root_region(&self) -> Region {
        let indent = self
            .lines
            .iter()
            .find(|line| is_content(line))
            .map(|line| indent_of(line))
            .unwrap_or(0);
        Region {
            start: 0,
            end: self.lines.len(),
            indent,
            parent: None,
        }
    }

    fn find_key(&self, region: &Region, key: &str) -> Option<Entry> {
        for index in region.start..region.end.min(self.lines.len()) {
            let line = &self.lines[index];
            if !is_content(line) || indent_of(line) != region.indent {
                continue;
            }
            let Some((name, after_colon)) = parse_key(&line[region.indent..]) else {
                continue;
            };
            if name != key {
                continue;
            }
            let value_start = region.indent + after_colon;
            let inline_empty = split_value_comment(&line[value_start..]).0.is_empty();
            return Some(Entry {
                line: index,
                indent: region.indent,
                value_start,
                end: self.entry_end(index, region.indent, region.end, inline_empty),
            });
        }
        None
    }

    /// Exclusive end of the entry whose key is on `line`. Trailing blank and
    /// comment lines are left out: they belong to whatever follows.
    fn entry_end(&self, line: usize, indent: usize, limit: usize, inline_empty: bool) -> usize {
        let mut last = line;
        for index in line + 1..limit.min(self.lines.len()) {
            let candidate = &self.lines[index];
            if !is_content(candidate) {
                continue;
            }
            let candidate_indent = indent_of(candidate);
            // A sequence may sit at the same column as the key that owns it.
            let same_column_sequence =
                inline_empty && candidate_indent == indent && is_sequence_item(candidate);
            if candidate_indent > indent || same_column_sequence {
                last = index;
            } else {
                break;
            }
        }
        last + 1
    }

    fn first_child(&self, entry: &Entry) -> Option<usize> {
        (entry.line + 1..entry.end).find(|&index| is_content(&self.lines[index]))
    }

    fn child_region(&self, entry: &Entry) -> Option<Region> {
        let line = &self.lines[entry.line];
        let (inline, _, closed) = split_value_comment(&line[entry.value_start..]);
        if !closed {
            return None;
        }
        let empty_region = Region {
            start: entry.line + 1,
            end: entry.line + 1,
            indent: entry.indent + self.step,
            parent: Some(entry.line),
        };
        if inline.is_empty() {
            let Some(first) = self.first_child(entry) else {
                return Some(empty_region);
            };
            let first_line = &self.lines[first];
            let indent = indent_of(first_line);
            if is_sequence_item(first_line) || indent <= entry.indent {
                return None;
            }
            return Some(Region {
                start: entry.line + 1,
                end: entry.end,
                indent,
                parent: Some(entry.line),
            });
        }
        if is_empty_placeholder(inline) && entry.end == entry.line + 1 {
            return Some(empty_region);
        }
        None
    }

    fn insert_into(&mut self, region: &Region, new_lines: Vec<String>) {
        if let Some(parent) = region.parent {
            // `parent: {}` / `parent: null` becomes a block mapping.
            self.rewrite_inline(parent, |inline| is_empty_placeholder(inline).then_some(""));
        }
        let end = region.end.min(self.lines.len());
        let at = match (region.start..end)
            .rev()
            .find(|&index| is_content(&self.lines[index]))
        {
            Some(last_content) => last_content + 1,
            None if region.parent.is_some() => region.start,
            None => self
                .lines
                .iter()
                .rposition(|line| !line.trim().is_empty())
                .map(|index| index + 1)
                .unwrap_or(0),
        };
        self.lines.splice(at..at, new_lines);
    }

    fn remove_entry(&mut self, region: &Region, entry: &Entry) {
        self.lines.drain(entry.line..entry.end);
        let removed = entry.end - entry.line;
        let Some(parent) = region.parent else {
            return;
        };
        let end = region.end.saturating_sub(removed).min(self.lines.len());
        let has_children = (region.start..end).any(|index| is_content(&self.lines[index]));
        if !has_children {
            // An emptied mapping must stay a mapping, not turn into null.
            self.rewrite_inline(parent, |inline| inline.is_empty().then_some("{}"));
        }
    }

    /// Replace the inline value of the key on `line` (keeping its trailing
    /// comment) when `decide` returns a replacement for the current value.
    fn rewrite_inline(&mut self, line: usize, decide: impl Fn(&str) -> Option<&'static str>) {
        let text = self.lines[line].clone();
        let indent = indent_of(&text);
        let Some((_, after_colon)) = parse_key(&text[indent..]) else {
            return;
        };
        let value_start = indent + after_colon;
        let (inline, tail, closed) = split_value_comment(&text[value_start..]);
        if !closed {
            return;
        }
        let Some(replacement) = decide(inline) else {
            return;
        };
        let comment = tail.trim();
        let mut rebuilt = text[..value_start].to_string();
        if !replacement.is_empty() {
            rebuilt.push(' ');
            rebuilt.push_str(replacement);
        }
        if !comment.is_empty() {
            rebuilt.push(' ');
            rebuilt.push_str(comment);
        }
        self.lines[line] = rebuilt;
    }

    fn replace_entry(&mut self, entry: &Entry, value: &Value) {
        let line = self.lines[entry.line].clone();
        let head = line[..entry.value_start].to_string();
        let (old, tail, closed) = split_value_comment(&line[entry.value_start..]);
        let single_line = closed && entry.end == entry.line + 1;
        let comment = tail.trim();

        let new_lines = if is_inline(value) {
            // Keep the original spacing in front of a trailing comment.
            let tail = if comment.is_empty() {
                String::new()
            } else if old.is_empty() || !single_line {
                format!(" {comment}")
            } else {
                tail.trim_end().to_string()
            };
            match requote_like(old, value).filter(|_| single_line) {
                Some(quoted) => vec![format!("{head} {quoted}{tail}")],
                None => render_node(head, value, 0, self.step, &tail),
            }
        } else if let Some(flow) = (single_line && old.starts_with('['))
            .then(|| render_flow_sequence(value))
            .flatten()
        {
            vec![format!("{head} {flow}{}", tail.trim_end())]
        } else {
            let existing_sequence_indent = self
                .first_child(entry)
                .map(|index| &self.lines[index])
                .filter(|child| is_sequence_item(child))
                .map(|child| indent_of(child));
            let child_indent = match (untagged(value), existing_sequence_indent) {
                (Value::Sequence(_), Some(indent)) => indent,
                _ => entry.indent + self.step,
            };
            let tail = if comment.is_empty() {
                String::new()
            } else {
                format!(" {comment}")
            };
            render_node(head, value, child_indent, self.step, &tail)
        };
        self.lines.splice(entry.line..entry.end, new_lines);
    }
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// A line that carries YAML content (not blank, a comment, a document marker
/// or a directive).
fn is_content(line: &str) -> bool {
    let trimmed = line.trim();
    !(trimmed.is_empty()
        || trimmed.starts_with('#')
        || line.starts_with('%')
        || trimmed == "---"
        || trimmed == "...")
}

fn is_sequence_item(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed == "-" || trimmed.starts_with("- ")
}

fn is_empty_placeholder(inline: &str) -> bool {
    matches!(inline, "{}" | "~" | "null" | "Null" | "NULL")
}

/// Indentation width of the file: the distance between the first block mapping
/// key and its first child. Defaults to two spaces.
fn detect_indent_step(lines: &[String]) -> usize {
    let mut previous: Option<&String> = None;
    for line in lines.iter().filter(|line| is_content(line)) {
        if let Some(parent) = previous {
            let parent_indent = indent_of(parent);
            let opens_block = parse_key(&parent[parent_indent..]).is_some_and(|(_, after)| {
                split_value_comment(&parent[parent_indent + after..])
                    .0
                    .is_empty()
            });
            if opens_block && indent_of(line) > parent_indent && !is_sequence_item(line) {
                return indent_of(line) - parent_indent;
            }
        }
        previous = Some(line);
    }
    2
}

/// Parse the key of a `key: value` line (indentation already stripped).
/// Returns the key and the byte offset just past the `:`.
fn parse_key(text: &str) -> Option<(String, usize)> {
    let first = text.chars().next()?;
    let (key, after_key) = match first {
        '"' => {
            let end = closing_double_quote(text)?;
            let key = serde_yaml::from_str::<String>(&text[..=end]).ok()?;
            (key, end + 1)
        }
        '\'' => {
            let end = closing_single_quote(text)?;
            (text[1..end].replace("''", "'"), end + 1)
        }
        '-' if is_sequence_item(text) => return None,
        '?' | '[' | '{' | '&' | '*' | '!' | '|' | '>' | '#' | '%' | '@' | '`' => return None,
        _ => {
            let colon = plain_key_colon(text)?;
            (text[..colon].trim_end().to_string(), colon)
        }
    };
    let rest = &text[after_key..];
    let colon = after_key + (rest.len() - rest.trim_start().len());
    if !text[colon..].starts_with(':') {
        return None;
    }
    let after_colon = &text[colon + 1..];
    if after_colon.is_empty() || after_colon.starts_with([' ', '\t']) {
        Some((key, colon + 1))
    } else {
        None
    }
}

/// Position of the `:` that ends a plain key: the first one followed by
/// whitespace or the end of the line.
fn plain_key_colon(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    (0..bytes.len()).find(|&index| {
        bytes[index] == b':' && matches!(bytes.get(index + 1), None | Some(b' ') | Some(b'\t'))
    })
}

fn closing_double_quote(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return Some(index),
            _ => index += 1,
        }
    }
    None
}

fn closing_single_quote(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut index = 1;
    while index < bytes.len() {
        if bytes[index] == b'\'' {
            if bytes.get(index + 1) == Some(&b'\'') {
                index += 2;
                continue;
            }
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Split what follows `key:` into the inline value, the tail (whitespace plus
/// trailing comment) and whether the value ends on this line (`false` for a
/// quoted scalar that continues on the next line).
fn split_value_comment(rest: &str) -> (&str, &str, bool) {
    let leading = rest.len() - rest.trim_start().len();
    let body = &rest[leading..];
    if body.is_empty() {
        return ("", "", true);
    }
    if body.starts_with('#') {
        return ("", rest, true);
    }
    let quoted_end = match body.as_bytes()[0] {
        b'"' => Some(closing_double_quote(body)),
        b'\'' => Some(closing_single_quote(body)),
        _ => None,
    };
    if let Some(end) = quoted_end {
        let Some(end) = end else {
            return (body.trim_end(), "", false);
        };
        let after = &body[end + 1..];
        if after.trim().is_empty() || after.trim_start().starts_with('#') {
            return (&body[..=end], after, true);
        }
        // Something unusual follows the closing quote; treat it all as value.
        return (body.trim_end(), "", true);
    }
    let bytes = body.as_bytes();
    let comment = (1..bytes.len())
        .find(|&index| bytes[index] == b'#' && matches!(bytes[index - 1], b' ' | b'\t'));
    match comment {
        Some(position) => {
            let value = body[..position].trim_end();
            (value, &body[value.len()..], true)
        }
        None => (body.trim_end(), "", true),
    }
}

fn nest_value(path: &[String], value: Value) -> Value {
    path.iter().rev().fold(value, |inner, key| {
        let mut map = Mapping::new();
        map.insert(Value::String(key.clone()), inner);
        Value::Mapping(map)
    })
}

fn untagged(value: &Value) -> &Value {
    match value {
        Value::Tagged(tagged) => untagged(&tagged.value),
        other => other,
    }
}

/// Whether the value fits on the key line (scalars and empty collections).
fn is_inline(value: &Value) -> bool {
    match untagged(value) {
        Value::Mapping(map) => map.is_empty(),
        Value::Sequence(items) => items.is_empty(),
        _ => true,
    }
}

fn render_scalar(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Mapping(_) => "{}".to_string(),
        Value::Sequence(_) => "[]".to_string(),
        Value::Tagged(tagged) => render_scalar(&tagged.value),
        Value::String(text) => {
            let rendered = serde_yaml::to_string(value).unwrap_or_default();
            let rendered = rendered.trim_end();
            if rendered.is_empty() || rendered.contains('\n') {
                // Multi-line strings: a JSON string is a valid one-line YAML
                // double-quoted scalar and is independent of indentation.
                serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_string())
            } else {
                rendered.to_string()
            }
        }
        _ => serde_yaml::to_string(value)
            .unwrap_or_default()
            .trim_end()
            .to_string(),
    }
}

/// Render a string in the quoting style of the scalar it replaces, so that
/// `token: "old"` becomes `token: "new"` rather than `token: new`.
fn requote_like(old: &str, value: &Value) -> Option<String> {
    let Value::String(text) = value else {
        return None;
    };
    if old.starts_with('"') {
        serde_json::to_string(text).ok()
    } else if old.starts_with('\'') && !text.chars().any(char::is_control) {
        Some(format!("'{}'", text.replace('\'', "''")))
    } else {
        None
    }
}

fn render_key(key: &str) -> String {
    render_scalar(&Value::String(key.to_string()))
}

/// Render `value` as the content of `head` (`"  key:"` or `"  -"`). Block
/// children are indented to `child_indent`; `tail` is appended to the first
/// line (a preserved trailing comment).
fn render_node(
    head: String,
    value: &Value,
    child_indent: usize,
    step: usize,
    tail: &str,
) -> Vec<String> {
    let (head, inner) = match value {
        Value::Tagged(tagged) => (format!("{head} {}", tagged.tag), untagged(&tagged.value)),
        other => (head, other),
    };
    if is_inline(inner) {
        return vec![format!("{head} {}{tail}", render_scalar(inner))];
    }
    let mut out = vec![format!("{head}{tail}")];
    out.extend(render_block(inner, child_indent, step));
    out
}

/// Render a non-empty mapping or sequence as block lines at `indent`.
fn render_block(value: &Value, indent: usize, step: usize) -> Vec<String> {
    let pad = " ".repeat(indent);
    let mut out = Vec::new();
    match value {
        Value::Mapping(map) => {
            for (key, child) in map {
                let head = format!("{pad}{}:", render_scalar(key));
                out.extend(render_node(head, child, indent + step, step, ""));
            }
        }
        Value::Sequence(items) => {
            for item in items {
                if is_inline(item) || matches!(item, Value::Tagged(_)) {
                    out.extend(render_node(format!("{pad}-"), item, indent + 2, step, ""));
                    continue;
                }
                // `- key: value` with the rest of the item aligned under it.
                let mut lines = render_block(item, indent + 2, step);
                if let Some(first) = lines.first_mut() {
                    *first = format!("{pad}- {}", &first[indent + 2..]);
                }
                out.extend(lines);
            }
        }
        other => out.push(format!("{pad}{}", render_scalar(other))),
    }
    out
}

/// `[a, b]` for a sequence of scalars, used when the file already wrote the
/// sequence in flow style.
fn render_flow_sequence(value: &Value) -> Option<String> {
    let Value::Sequence(items) = value else {
        return None;
    };
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        let part = match item {
            Value::String(text) => {
                let plain = render_scalar(item);
                let safe = !text.is_empty()
                    && plain == *text
                    && text
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_-./@".contains(c));
                if safe {
                    plain
                } else {
                    serde_json::to_string(text).ok()?
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => render_scalar(item),
            _ => return None,
        };
        parts.push(part);
    }
    Some(format!("[{}]", parts.join(", ")))
}

fn restore_leading_comments(original: &str, rendered: &str) -> String {
    let leading = extract_leading_comments(original);
    if leading.is_empty() {
        return rendered.to_string();
    }
    if rendered.starts_with(&leading) {
        return rendered.to_string();
    }
    let mut out = String::with_capacity(leading.len() + rendered.len());
    out.push_str(&leading);
    out.push_str(rendered.trim_start_matches('\n'));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn extract_leading_comments(input: &str) -> String {
    let mut lines = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            lines.push(line);
        } else {
            break;
        }
    }
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::LlmProviderProfile;

    const BASE: &str = r#"# global comment
llm_provider: "anthropic"
api_key: "test-key"
# token budget comment
memory_token_budget: 1500
channels:
  web:
    # web enabled comment
    enabled: true
"#;

    fn parse_cfg(yaml: &str) -> Config {
        let mut cfg: Config = serde_yaml::from_str(yaml).expect("parse config");
        cfg.post_deserialize().expect("normalize config");
        cfg
    }

    fn yaml(text: &str) -> Value {
        serde_yaml::from_str(text).expect("valid yaml")
    }

    struct TempConfig(std::path::PathBuf);

    impl TempConfig {
        fn new(content: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "microclaw-config-patch-{}.yaml",
                uuid::Uuid::new_v4()
            ));
            std::fs::write(&path, content).expect("write config");
            Self(path)
        }

        fn read(&self) -> String {
            std::fs::read_to_string(&self.0).expect("read config")
        }
    }

    impl Drop for TempConfig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Save `mutate`'s change to a file holding `original`, check the result
    /// against `expected` (original structure plus `expected_patch` applied by
    /// the caller), check that a repeated save is byte-identical, and return
    /// the new file text.
    fn save_and_check(original: &str, mutate: impl Fn(&mut Config), expected: &str) -> String {
        let file = TempConfig::new(original);
        let before = parse_cfg(original);
        let mut after = before.clone();
        mutate(&mut after);
        after.post_deserialize().expect("normalize updated config");

        save_config_delta_preserving_comments(&file.0, &before, &after).expect("save");
        let saved = file.read();
        let parsed: Value = serde_yaml::from_str(&saved)
            .unwrap_or_else(|e| panic!("saved file is not valid YAML ({e}):\n{saved}"));
        assert_eq!(parsed, yaml(expected), "unexpected structure:\n{saved}");

        // Same delta again (stale `before`): nothing may change.
        save_config_delta_preserving_comments(&file.0, &before, &after).expect("save again");
        assert_eq!(file.read(), saved, "second save changed the file");

        // And once more from the reloaded state, as the HTTP endpoint does.
        let reloaded = parse_cfg(&saved);
        let mut again = reloaded.clone();
        mutate(&mut again);
        again.post_deserialize().expect("normalize reloaded config");
        save_config_delta_preserving_comments(&file.0, &reloaded, &again).expect("third save");
        assert_eq!(file.read(), saved, "save after reload changed the file");
        saved
    }

    fn set_channel_field(cfg: &mut Config, channel: &str, key: &str, value: Value) {
        let entry = cfg
            .channels
            .entry(channel.to_string())
            .or_insert_with(|| Value::Mapping(Mapping::new()));
        entry
            .as_mapping_mut()
            .expect("channel mapping")
            .insert(Value::String(key.to_string()), value);
    }

    fn assert_base_comments(saved: &str) {
        for comment in [
            "# global comment",
            "# token budget comment",
            "    # web enabled comment",
        ] {
            assert!(saved.contains(comment), "lost {comment:?}:\n{saved}");
        }
    }

    #[test]
    fn preserves_comments_when_updating_scalar_values() {
        let original = r#"# global comment
# provider comment
llm_provider: "anthropic"
api_key: "test-key"
# token budget comment
memory_token_budget: 1500 # inline budget comment
channels:
  web:
    # web enabled comment
    enabled: true
    port: 8080
"#;
        let saved = save_and_check(
            original,
            |cfg| {
                cfg.llm_provider = "openai".to_string();
                cfg.memory_token_budget = 2048;
                set_channel_field(cfg, "web", "port", Value::Number(9090.into()));
            },
            r#"
llm_provider: openai
api_key: test-key
memory_token_budget: 2048
channels:
  web:
    enabled: true
    port: 9090
"#,
        );
        assert!(saved.contains("# global comment"));
        assert!(saved.contains("# provider comment"));
        assert!(saved.contains("# token budget comment"));
        assert!(saved.contains("# web enabled comment"));
        assert!(saved.contains("llm_provider: \"openai\"\n"));
        assert!(saved.contains("memory_token_budget: 2048 # inline budget comment"));
        assert!(saved.contains("    enabled: true\n    port: 9090\n"));
        // Untouched lines keep their exact formatting.
        assert!(saved.contains("api_key: \"test-key\""));
    }

    #[test]
    fn nested_key_is_inserted_inside_its_existing_parent() {
        let saved = save_and_check(
            BASE,
            |cfg| set_channel_field(cfg, "web", "bot_username", Value::String("claw".into())),
            r#"
llm_provider: anthropic
api_key: test-key
memory_token_budget: 1500
channels:
  web:
    enabled: true
    bot_username: claw
"#,
        );
        assert_base_comments(&saved);
        assert!(saved.contains("\n    bot_username: claw\n"), "{saved}");
        assert!(!saved.contains("\nbot_username"), "{saved}");
    }

    #[test]
    fn missing_parent_mappings_are_created_at_the_right_depth() {
        let saved = save_and_check(
            BASE,
            |cfg| set_channel_field(cfg, "telegram", "bot_username", Value::String("x".into())),
            r#"
llm_provider: anthropic
api_key: test-key
memory_token_budget: 1500
channels:
  web:
    enabled: true
  telegram:
    bot_username: x
"#,
        );
        assert_base_comments(&saved);
        assert!(
            saved.contains("\n  telegram:\n    bot_username: x\n"),
            "{saved}"
        );
    }

    fn preset(models: &[&str]) -> LlmProviderProfile {
        LlmProviderProfile {
            provider: Some("openai".to_string()),
            api_key: Some("sk-one".to_string()),
            default_model: Some("gpt-a".to_string()),
            models: models.iter().map(|m| m.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn provider_presets_are_written_once_as_nested_maps() {
        let saved = save_and_check(
            BASE,
            |cfg| {
                cfg.provider_presets
                    .insert("p1".to_string(), preset(&["gpt-a", "gpt-b"]));
            },
            r#"
llm_provider: anthropic
api_key: test-key
memory_token_budget: 1500
channels:
  web:
    enabled: true
provider_presets:
  p1:
    provider: openai
    api_key: sk-one
    api_keys: []
    default_model: gpt-a
    models:
      - gpt-a
      - gpt-b
"#,
        );
        assert_base_comments(&saved);
        assert_eq!(saved.matches("p1:").count(), 1, "{saved}");
        assert!(!saved.contains("llm_providers"), "{saved}");
    }

    #[test]
    fn existing_preset_is_updated_in_place_and_keeps_its_comments() {
        let original = r#"llm_provider: anthropic
api_key: test-key
provider_presets:
  # primary account
  p1:
    provider: openai
    api_key: sk-one   # rotate monthly
    models:
      # cheap one first
      - gpt-a
  p2:
    provider: anthropic
"#;
        let saved = save_and_check(
            original,
            |cfg| {
                let p1 = cfg.provider_presets.get_mut("p1").expect("p1");
                p1.api_key = Some("sk-two".to_string());
                p1.default_model = Some("gpt-a".to_string());
                cfg.provider_presets.remove("p2");
                cfg.provider_presets.insert("p3".to_string(), preset(&[]));
            },
            r#"
llm_provider: anthropic
api_key: test-key
provider_presets:
  p1:
    provider: openai
    api_key: sk-two
    models:
      - gpt-a
    default_model: gpt-a
  p3:
    provider: openai
    api_key: sk-one
    api_keys: []
    default_model: gpt-a
    models: []
"#,
        );
        assert!(saved.contains("  # primary account\n  p1:"), "{saved}");
        assert!(
            saved.contains("    api_key: sk-two   # rotate monthly"),
            "{saved}"
        );
        assert!(
            saved.contains("      # cheap one first\n      - gpt-a"),
            "{saved}"
        );
    }

    #[test]
    fn sequences_are_replaced_in_block_and_flow_style() {
        let original = r#"llm_provider: anthropic
api_key: test-key
# who may talk
control_chat_ids: [1, 2] # flow list
api_keys:
- k1
- k2
channels:
  discord:
    allowed_channels:
      - 111
"#;
        let saved = save_and_check(
            original,
            |cfg| {
                cfg.control_chat_ids = vec![3, 4, 5];
                cfg.api_keys = vec!["k3".to_string()];
                set_channel_field(
                    cfg,
                    "discord",
                    "allowed_channels",
                    yaml("[1234567890123456789, 222]"),
                );
                cfg.a2a.shared_tokens = vec!["tok: 1".to_string(), "two".to_string()];
            },
            r#"
llm_provider: anthropic
api_key: test-key
control_chat_ids: [3, 4, 5]
api_keys: [k3]
channels:
  discord:
    allowed_channels: [1234567890123456789, 222]
a2a:
  shared_tokens: ["tok: 1", two]
"#,
        );
        assert!(
            saved.contains("control_chat_ids: [3, 4, 5] # flow list"),
            "{saved}"
        );
        assert!(saved.contains("api_keys:\n- k3\n"), "{saved}");
        assert!(
            saved.contains("    allowed_channels:\n      - 1234567890123456789\n      - 222\n"),
            "{saved}"
        );
        assert!(saved.contains("# who may talk"));
    }

    #[test]
    fn four_space_indent_is_detected_and_kept() {
        let original = r#"llm_provider: anthropic
api_key: test-key
channels:
    web:
        # keep me
        enabled: true
"#;
        let saved = save_and_check(
            original,
            |cfg| {
                set_channel_field(cfg, "web", "bot_username", Value::String("claw".into()));
                set_channel_field(cfg, "telegram", "bot_username", Value::String("x".into()));
                cfg.provider_presets
                    .insert("p1".to_string(), preset(&["gpt-a"]));
            },
            r#"
llm_provider: anthropic
api_key: test-key
channels:
  web:
    enabled: true
    bot_username: claw
  telegram:
    bot_username: x
provider_presets:
  p1:
    provider: openai
    api_key: sk-one
    api_keys: []
    default_model: gpt-a
    models: [gpt-a]
"#,
        );
        assert!(
            saved.contains("        # keep me\n        enabled: true"),
            "{saved}"
        );
        assert!(saved.contains("\n        bot_username: claw\n"), "{saved}");
        assert!(
            saved.contains("\n    telegram:\n        bot_username: x\n"),
            "{saved}"
        );
        assert!(
            saved.contains("\n    p1:\n        provider: openai\n"),
            "{saved}"
        );
        assert!(
            saved.contains("        models:\n            - gpt-a\n"),
            "{saved}"
        );
    }

    #[test]
    fn deleting_keys_removes_only_their_lines() {
        let original = r#"llm_provider: anthropic
api_key: test-key
souls_dir: my-souls # custom
channels:
  web:
    enabled: true
    # name shown in the UI
    bot_username: claw
  slack:
    bot_username: only-key
"#;
        let saved = save_and_check(
            original,
            |cfg| {
                cfg.souls_dir = None;
                for channel in ["web", "slack"] {
                    cfg.channels
                        .get_mut(channel)
                        .and_then(Value::as_mapping_mut)
                        .expect("channel")
                        .remove("bot_username");
                }
            },
            r#"
llm_provider: anthropic
api_key: test-key
channels:
  web:
    enabled: true
  slack: {}
"#,
        );
        assert!(!saved.contains("souls_dir"), "{saved}");
        assert!(saved.contains("  slack: {}"), "{saved}");
        assert!(saved.contains("    enabled: true"), "{saved}");
    }

    #[test]
    fn explicit_removals_delete_top_level_and_nested_keys() {
        let original = r#"# header
llm_provider: anthropic
api_key: test-key # secret
model: custom-model
a2a:
  # public name
  agent_name: claw
  enabled: true
"#;
        let file = TempConfig::new(original);
        let cfg = parse_cfg(original);
        let removals = vec![
            vec!["api_key".to_string()],
            vec!["a2a".to_string(), "agent_name".to_string()],
            vec!["not_in_file".to_string()],
        ];
        save_config_delta_with_removals(&file.0, &cfg, &cfg, &removals).expect("save");
        let saved = file.read();
        assert_eq!(
            yaml(&saved),
            yaml("llm_provider: anthropic\nmodel: custom-model\na2a:\n  enabled: true\n")
        );
        assert!(saved.starts_with("# header\nllm_provider: anthropic\nmodel: custom-model\n"));

        save_config_delta_with_removals(&file.0, &cfg, &cfg, &removals).expect("save again");
        assert_eq!(file.read(), saved);
    }

    #[test]
    fn empty_and_flow_style_parents_are_expanded() {
        let original = r#"llm_provider: anthropic
api_key: test-key
provider_presets: {} # none yet
channels: { web: { enabled: true } }
"#;
        let saved = save_and_check(
            original,
            |cfg| {
                cfg.provider_presets.insert(
                    "p1".to_string(),
                    LlmProviderProfile {
                        provider: Some("openai".to_string()),
                        ..Default::default()
                    },
                );
                set_channel_field(cfg, "web", "bot_username", Value::String("claw".into()));
            },
            r#"
llm_provider: anthropic
api_key: test-key
provider_presets:
  p1:
    provider: openai
    api_keys: []
    models: []
channels:
  web:
    enabled: true
    bot_username: claw
"#,
        );
        assert!(
            saved.contains("provider_presets: # none yet\n  p1:\n"),
            "{saved}"
        );
    }

    #[test]
    fn legacy_flat_channels_are_materialized_instead_of_shadowed() {
        let original = r#"llm_provider: anthropic
api_key: test-key
telegram_bot_token: "123:abc"
bot_username: legacy_bot
"#;
        // Every channel synthesized from the flat keys (telegram, and the web
        // channel that is on by default) has to land in the file.
        let web = parse_cfg(original).channels["web"].clone();
        let expected = format!(
            r#"
llm_provider: anthropic
api_key: test-key
telegram_bot_token: "123:abc"
bot_username: legacy_bot
channels:
  telegram:
    enabled: true
    bot_token: "123:abc"
    bot_username: x
    allowed_groups: []
  web: {}
"#,
            serde_json::to_string(&web).expect("web channel as json")
        );
        let saved = save_and_check(
            original,
            |cfg| set_channel_field(cfg, "telegram", "bot_username", Value::String("x".into())),
            &expected,
        );
        let reloaded = parse_cfg(&saved);
        assert_eq!(
            reloaded.channels["telegram"]["bot_token"],
            Value::String("123:abc".into())
        );
    }

    #[test]
    fn awkward_scalars_round_trip() {
        let saved = save_and_check(
            BASE,
            |cfg| {
                cfg.llm_user_agent = "agent: v1 # not a comment".to_string();
                cfg.api_key = "line one\n  line two".to_string();
                cfg.model = "123".to_string();
            },
            r#"
llm_provider: anthropic
api_key: "line one\n  line two"
memory_token_budget: 1500
channels:
  web:
    enabled: true
llm_user_agent: "agent: v1 # not a comment"
model: "123"
"#,
        );
        assert_base_comments(&saved);
    }

    #[test]
    fn body_override_nulls_are_written_literally() {
        save_and_check(
            BASE,
            |cfg| {
                cfg.openai_compat_body_overrides
                    .insert("temperature".to_string(), serde_json::Value::Null);
            },
            r#"
llm_provider: anthropic
api_key: test-key
memory_token_budget: 1500
channels:
  web:
    enabled: true
openai_compat_body_overrides:
  temperature: null
"#,
        );
    }

    #[test]
    fn unpatchable_layout_falls_back_to_a_correct_rewrite() {
        // The anchor/alias layout cannot be edited line by line.
        let original = r#"# header comment
llm_provider: anthropic
api_key: test-key
channels:
  web: &web
    enabled: true
  slack: *web
"#;
        let saved = save_and_check(
            original,
            |cfg| set_channel_field(cfg, "slack", "bot_username", Value::String("s".into())),
            r#"
llm_provider: anthropic
api_key: test-key
channels:
  web:
    enabled: true
  slack:
    enabled: true
    bot_username: s
"#,
        );
        assert!(saved.starts_with("# header comment\n"), "{saved}");
    }

    #[test]
    fn crlf_line_endings_are_kept() {
        let original = "llm_provider: anthropic\r\napi_key: test-key\r\nchannels:\r\n  web:\r\n    enabled: true\r\n";
        let file = TempConfig::new(original);
        let before = parse_cfg(original);
        let mut after = before.clone();
        set_channel_field(
            &mut after,
            "web",
            "bot_username",
            Value::String("claw".into()),
        );
        save_config_delta_preserving_comments(&file.0, &before, &after).expect("save");
        assert_eq!(
            file.read(),
            "llm_provider: anthropic\r\napi_key: test-key\r\nchannels:\r\n  web:\r\n    enabled: true\r\n    bot_username: claw\r\n"
        );
    }

    #[test]
    fn id_lists_accept_numbers_and_strings() {
        #[derive(Deserialize)]
        struct Holder {
            #[serde(default, deserialize_with = "deserialize_u64_id_list")]
            ids: Vec<u64>,
        }

        let from_yaml: Holder =
            serde_yaml::from_str("ids: [1234567890123456789, \"9007199254740993\", ' 7 ']")
                .expect("yaml ids");
        assert_eq!(
            from_yaml.ids,
            vec![1234567890123456789, 9007199254740993, 7]
        );

        let from_json: Holder =
            serde_json::from_str(r#"{"ids":["1234567890123456789",42]}"#).expect("json ids");
        assert_eq!(from_json.ids, vec![1234567890123456789, 42]);

        assert!(serde_yaml::from_str::<Holder>("{}")
            .expect("absent")
            .ids
            .is_empty());
        assert!(serde_yaml::from_str::<Holder>("ids: null")
            .expect("null")
            .ids
            .is_empty());
        assert!(serde_json::from_str::<Holder>(r#"{"ids":["12x"]}"#).is_err());
        assert!(serde_json::from_str::<Holder>(r#"{"ids":[-1]}"#).is_err());

        let cfg: Config =
            serde_yaml::from_str("discord_allowed_channels: [\"1234567890123456789\", 5]\n")
                .expect("config with string ids");
        assert_eq!(cfg.discord_allowed_channels, vec![1234567890123456789, 5]);
    }
}
