use super::builtin_legacy_hashes::LEGACY_BUILTIN_HASHES;
use include_dir::{include_dir, Dir, DirEntry, File};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

static BUILTIN_SKILLS_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/skills/built-in");

/// File in the skills directory recording the hash of every built-in file
/// as MicroClaw last wrote it. A file whose content still matches its
/// recorded hash was not edited by the user and is replaced when the
/// embedded version changes.
const BUILTIN_MANIFEST_FILENAME: &str = ".builtin-manifest.json";

/// `(manifest key, sha256)` of built-in files as shipped in released
/// versions (see `builtin_legacy_hashes.rs`).
type LegacyHashes<'a> = &'a [(&'a str, &'a str)];

#[derive(Debug, Serialize, Deserialize)]
struct BuiltinManifest {
    #[serde(default = "manifest_version")]
    version: u32,
    /// Path relative to the skills directory (`/`-separated) -> `sha256:<hex>`.
    #[serde(default)]
    files: BTreeMap<String, String>,
    /// Locally modified files already reported as kept (path -> hash of the
    /// local content), so each edit is logged once rather than every start.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    kept: BTreeMap<String, String>,
}

impl Default for BuiltinManifest {
    fn default() -> Self {
        BuiltinManifest {
            version: manifest_version(),
            files: BTreeMap::new(),
            kept: BTreeMap::new(),
        }
    }
}

fn manifest_version() -> u32 {
    1
}

/// What one sync pass did, for logging and tests.
#[derive(Debug, Default, PartialEq, Eq)]
struct BuiltinSyncReport {
    /// Files written because they were missing.
    added: Vec<String>,
    /// Unmodified files replaced with a newer embedded version.
    updated: Vec<String>,
    /// Files that differ from the embedded version and were kept because
    /// the user changed them (or they predate the manifest).
    kept: Vec<String>,
    /// The subset of `kept` not reported by an earlier pass.
    newly_kept: Vec<String>,
}

/// Install the built-in skills into `skills_root` and bring unmodified
/// copies up to date with the embedded versions. Files the user edited are
/// kept; skills that are no longer built in are never removed.
pub fn ensure_builtin_skills(skills_root: &Path) -> std::io::Result<()> {
    let report = sync_builtin_skills(&BUILTIN_SKILLS_DIR, skills_root, LEGACY_BUILTIN_HASHES)?;
    if !report.added.is_empty() {
        tracing::debug!("Installed {} built-in skill file(s)", report.added.len());
    }
    if !report.updated.is_empty() {
        tracing::info!(
            "Updated {} built-in skill file(s): {}",
            report.updated.len(),
            report.updated.join(", ")
        );
    }
    if !report.newly_kept.is_empty() {
        tracing::warn!(
            "Kept {} locally modified built-in skill file(s) instead of updating them: {} \
             (delete a file to get the current built-in version)",
            report.newly_kept.len(),
            report.newly_kept.join(", ")
        );
    }
    Ok(())
}

fn sync_builtin_skills(
    embedded: &Dir<'_>,
    skills_root: &Path,
    legacy: LegacyHashes,
) -> std::io::Result<BuiltinSyncReport> {
    std::fs::create_dir_all(skills_root)?;
    let manifest_path = skills_root.join(BUILTIN_MANIFEST_FILENAME);
    let mut manifest = read_manifest(&manifest_path);
    let mut report = BuiltinSyncReport::default();
    copy_compatible_skills(embedded, skills_root, &mut manifest, &mut report, legacy)?;
    write_manifest(&manifest_path, &manifest)?;
    Ok(report)
}

fn read_manifest(path: &Path) -> BuiltinManifest {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
            tracing::warn!(
                "Ignoring unreadable built-in skills manifest {}: {e}",
                path.display()
            );
            BuiltinManifest::default()
        }),
        Err(_) => BuiltinManifest::default(),
    }
}

fn write_manifest(path: &Path, manifest: &BuiltinManifest) -> std::io::Result<()> {
    let body = serde_json::to_string_pretty(manifest).map_err(std::io::Error::other)?;
    if std::fs::read_to_string(path).ok().as_deref() == Some(body.as_str()) {
        return Ok(());
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)
}

fn content_hash(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn copy_compatible_skills(
    embedded: &Dir<'_>,
    destination: &Path,
    manifest: &mut BuiltinManifest,
    report: &mut BuiltinSyncReport,
    legacy: LegacyHashes,
) -> std::io::Result<()> {
    for entry in embedded.entries() {
        let DirEntry::Dir(skill_dir) = entry else {
            continue;
        };
        let Some(skill_name) = skill_dir.path().file_name() else {
            continue;
        };
        let skill_name_str = skill_name.to_string_lossy();
        tracing::debug!("Found built-in skill: {}", skill_name_str);

        let Some(skill_md) = get_file_with_relative_dir(skill_dir, "SKILL.md") else {
            tracing::debug!("Skipping {} - missing SKILL.md", skill_name_str);
            continue;
        };
        let content = String::from_utf8_lossy(skill_md.contents());
        if let Some(reason) = skill_skip_reason(&content) {
            tracing::debug!(
                "Skipping built-in skill '{}' on this host: {}",
                skill_name_str,
                reason
            );
            continue;
        }
        let next_dest = destination.join(skill_name);
        std::fs::create_dir_all(&next_dest)?;
        sync_entries(skill_dir, &next_dest, manifest, report, legacy)?;
    }
    Ok(())
}

fn get_file_with_relative_dir<'a>(dir: &'a Dir<'a>, relative_path: &str) -> Option<&'a File<'a>> {
    let full_path = dir.path().join(relative_path);
    dir.get_file(full_path)
}

/// Manifest key of an embedded file: its path inside the built-in tree,
/// which is also its path relative to the skills directory.
fn manifest_key(file: &File<'_>) -> String {
    file.path().to_string_lossy().replace('\\', "/")
}

fn sync_entries(
    embedded: &Dir<'_>,
    destination: &Path,
    manifest: &mut BuiltinManifest,
    report: &mut BuiltinSyncReport,
    legacy: LegacyHashes,
) -> std::io::Result<()> {
    for entry in embedded.entries() {
        match entry {
            DirEntry::Dir(dir) => {
                let Some(name) = dir.path().file_name() else {
                    continue;
                };
                let next_dest = destination.join(name);
                std::fs::create_dir_all(&next_dest)?;
                sync_entries(dir, &next_dest, manifest, report, legacy)?;
            }
            DirEntry::File(file) => {
                let Some(name) = file.path().file_name() else {
                    continue;
                };
                sync_file(file, &destination.join(name), manifest, report, legacy)?;
            }
        }
    }
    Ok(())
}

fn sync_file(
    file: &File<'_>,
    out_path: &Path,
    manifest: &mut BuiltinManifest,
    report: &mut BuiltinSyncReport,
    legacy: LegacyHashes,
) -> std::io::Result<()> {
    let key = manifest_key(file);
    let embedded_hash = content_hash(file.contents());
    let current = match std::fs::read(out_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let Some(bytes) = current else {
        tracing::debug!("Writing file: {}", out_path.display());
        std::fs::write(out_path, file.contents())?;
        manifest.files.insert(key.clone(), embedded_hash);
        report.added.push(key);
        return Ok(());
    };
    let current_hash = content_hash(&bytes);
    if current_hash == embedded_hash {
        manifest.kept.remove(&key);
        manifest.files.insert(key, embedded_hash);
    } else if manifest.files.get(&key) == Some(&current_hash)
        || (!manifest.files.contains_key(&key)
            && legacy
                .iter()
                .any(|(path, hash)| *path == key && *hash == current_hash))
    {
        // Still exactly what MicroClaw wrote last time, or (installed
        // before the manifest existed) a copy as some release shipped it:
        // safe to update.
        std::fs::write(out_path, file.contents())?;
        manifest.kept.remove(&key);
        manifest.files.insert(key.clone(), embedded_hash);
        report.updated.push(key);
    } else {
        // Edited by the user (or an unknown pre-manifest copy): keep it.
        // The recorded hash stays, so reverting the edit brings updates
        // back.
        if manifest.kept.get(&key) != Some(&current_hash) {
            manifest.kept.insert(key.clone(), current_hash);
            report.newly_kept.push(key.clone());
        }
        report.kept.push(key);
    }
    Ok(())
}

#[derive(Debug, Deserialize, Default)]
struct SkillFrontmatter {
    #[serde(default)]
    platforms: Vec<String>,
    #[serde(default)]
    deps: Vec<String>,
    #[serde(default)]
    compatibility: SkillCompatibility,
}

#[derive(Debug, Deserialize, Default)]
struct SkillCompatibility {
    #[serde(default)]
    os: Vec<String>,
    #[serde(default)]
    deps: Vec<String>,
}

fn parse_frontmatter(content: &str) -> Option<SkillFrontmatter> {
    let normalized = content.replace("\r\n", "\n");
    let trimmed = normalized.trim_start_matches('\u{feff}');
    let rest = trimmed.strip_prefix("---\n")?;
    let end_idx = rest.find("\n---\n").or_else(|| rest.find("\n...\n"))?;
    let yaml = &rest[..end_idx];
    serde_yaml::from_str(yaml).ok()
}

fn skill_skip_reason(content: &str) -> Option<String> {
    let fm = parse_frontmatter(content)?;
    let mut supported = fm.platforms;
    supported.extend(fm.compatibility.os);
    supported.sort();
    supported.dedup();
    if !platform_allowed(&supported) {
        return Some(format!(
            "unsupported platform (current: {}, supported: {})",
            current_platform(),
            supported.join(", ")
        ));
    }

    let mut deps = fm.deps;
    deps.extend(fm.compatibility.deps);
    deps.sort();
    deps.dedup();
    let missing: Vec<String> = deps.into_iter().filter(|d| !command_exists(d)).collect();
    if !missing.is_empty() {
        return Some(format!("missing dependencies: {}", missing.join(", ")));
    }
    None
}

fn current_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "unknown"
    }
}

fn normalize_platform(value: &str) -> String {
    let v = value.trim().to_ascii_lowercase();
    match v.as_str() {
        "macos" | "osx" => "darwin".to_string(),
        _ => v,
    }
}

fn platform_allowed(platforms: &[String]) -> bool {
    if platforms.is_empty() {
        return true;
    }
    let current = current_platform();
    platforms.iter().any(|p| {
        let p = normalize_platform(p);
        p == "all" || p == "*" || p == current
    })
}

fn command_exists(command: &str) -> bool {
    if command.trim().is_empty() {
        return true;
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let paths = std::env::split_paths(&path_var);

    #[cfg(target_os = "windows")]
    let candidates: Vec<String> = {
        let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let ext_list: Vec<String> = exts
            .split(';')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let lower = command.to_ascii_lowercase();
        if ext_list.iter().any(|ext| lower.ends_with(ext)) {
            vec![command.to_string()]
        } else {
            let mut c = vec![command.to_string()];
            for ext in ext_list {
                c.push(format!("{command}{ext}"));
            }
            c
        }
    };

    #[cfg(not(target_os = "windows"))]
    let candidates: Vec<String> = vec![command.to_string()];

    for base in paths {
        for candidate in &candidates {
            let full = base.join(candidate);
            if full.is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "microclaw_builtin_skills_test_{}",
            uuid::Uuid::new_v4()
        ))
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn test_ensure_builtin_skills_writes_missing_files() {
        let root = temp_root();
        let skills_root = root.join("skills");
        ensure_builtin_skills(&skills_root).unwrap();
        let sample = skills_root.join("pdf").join("SKILL.md");
        assert!(sample.exists());
        let content = std::fs::read_to_string(sample).unwrap();
        assert!(!content.trim().is_empty());
        cleanup(&root);
    }

    #[test]
    fn test_ensure_builtin_skills_does_not_overwrite_existing_file() {
        let root = temp_root();
        let skills_root = root.join("skills");
        let custom_pdf = skills_root.join("pdf");
        std::fs::create_dir_all(&custom_pdf).unwrap();
        let custom_file = custom_pdf.join("SKILL.md");
        std::fs::write(&custom_file, "custom-content").unwrap();

        ensure_builtin_skills(&skills_root).unwrap();
        let content = std::fs::read_to_string(custom_file).unwrap();
        assert_eq!(content, "custom-content");
        cleanup(&root);
    }

    const DEMO_V1: &[u8] = b"---\nname: demo\ndescription: v1\n---\nversion one\n";
    const DEMO_V2: &[u8] = b"---\nname: demo\ndescription: v2\n---\nversion two\n";
    const REF_V1: &[u8] = b"reference one\n";
    const REF_V2: &[u8] = b"reference two\n";

    static EMBEDDED_V1: Dir<'static> = Dir::new(
        "",
        &[DirEntry::Dir(Dir::new(
            "demo",
            &[
                DirEntry::File(File::new("demo/SKILL.md", DEMO_V1)),
                DirEntry::Dir(Dir::new(
                    "demo/refs",
                    &[DirEntry::File(File::new("demo/refs/notes.md", REF_V1))],
                )),
            ],
        ))],
    );
    static EMBEDDED_V2: Dir<'static> = Dir::new(
        "",
        &[DirEntry::Dir(Dir::new(
            "demo",
            &[
                DirEntry::File(File::new("demo/SKILL.md", DEMO_V2)),
                DirEntry::File(File::new("demo/extra.md", b"new file\n")),
                DirEntry::Dir(Dir::new(
                    "demo/refs",
                    &[DirEntry::File(File::new("demo/refs/notes.md", REF_V2))],
                )),
            ],
        ))],
    );

    #[test]
    fn builtin_update_replaces_unmodified_files_and_keeps_edited_ones() {
        let root = temp_root();
        let first = sync_builtin_skills(&EMBEDDED_V1, &root, &[]).unwrap();
        assert_eq!(first.added, vec!["demo/SKILL.md", "demo/refs/notes.md"]);
        assert!(root.join(BUILTIN_MANIFEST_FILENAME).exists());

        // The user edits the reference file but leaves SKILL.md alone.
        std::fs::write(root.join("demo/refs/notes.md"), "my own notes\n").unwrap();

        let second = sync_builtin_skills(&EMBEDDED_V2, &root, &[]).unwrap();
        assert_eq!(second.updated, vec!["demo/SKILL.md"]);
        assert_eq!(second.added, vec!["demo/extra.md"]);
        assert_eq!(second.kept, vec!["demo/refs/notes.md"]);
        assert_eq!(second.newly_kept, vec!["demo/refs/notes.md"]);
        assert_eq!(std::fs::read(root.join("demo/SKILL.md")).unwrap(), DEMO_V2);
        assert_eq!(
            std::fs::read_to_string(root.join("demo/refs/notes.md")).unwrap(),
            "my own notes\n"
        );

        // A later pass keeps the edit again but does not report it again.
        let third = sync_builtin_skills(&EMBEDDED_V2, &root, &[]).unwrap();
        assert_eq!(third.kept, vec!["demo/refs/notes.md"]);
        assert!(third.newly_kept.is_empty());
        assert!(third.updated.is_empty() && third.added.is_empty());

        // Reverting the edit to the recorded version brings updates back.
        std::fs::write(root.join("demo/refs/notes.md"), REF_V1).unwrap();
        let fourth = sync_builtin_skills(&EMBEDDED_V2, &root, &[]).unwrap();
        assert_eq!(fourth.updated, vec!["demo/refs/notes.md"]);
        assert_eq!(
            std::fs::read(root.join("demo/refs/notes.md")).unwrap(),
            REF_V2
        );
        cleanup(&root);
    }

    #[test]
    fn builtin_files_without_a_manifest_entry_are_kept() {
        // An install from before the manifest existed: the file differs
        // from the embedded one and nothing proves it was not edited.
        let root = temp_root();
        std::fs::create_dir_all(root.join("demo")).unwrap();
        std::fs::write(root.join("demo/SKILL.md"), DEMO_V1).unwrap();
        let report = sync_builtin_skills(&EMBEDDED_V2, &root, &[]).unwrap();
        assert_eq!(report.kept, vec!["demo/SKILL.md"]);
        assert_eq!(std::fs::read(root.join("demo/SKILL.md")).unwrap(), DEMO_V1);
        cleanup(&root);
    }

    #[test]
    fn pre_manifest_files_matching_a_released_version_are_updated() {
        let root = temp_root();
        std::fs::create_dir_all(root.join("demo/refs")).unwrap();
        // SKILL.md is exactly as an old release shipped it; the reference
        // file was edited by the user.
        std::fs::write(root.join("demo/SKILL.md"), DEMO_V1).unwrap();
        std::fs::write(root.join("demo/refs/notes.md"), "my own notes\n").unwrap();
        let v1_hash = content_hash(DEMO_V1);
        let ref_v1_hash = content_hash(REF_V1);
        let edited_hash = content_hash(b"my own notes\n");
        let legacy = [
            ("demo/SKILL.md", v1_hash.as_str()),
            ("demo/refs/notes.md", ref_v1_hash.as_str()),
            // A shipped hash for another path must not match this file.
            ("other/SKILL.md", edited_hash.as_str()),
        ];

        let report = sync_builtin_skills(&EMBEDDED_V2, &root, &legacy).unwrap();
        assert_eq!(report.updated, vec!["demo/SKILL.md"]);
        assert_eq!(report.kept, vec!["demo/refs/notes.md"]);
        assert_eq!(std::fs::read(root.join("demo/SKILL.md")).unwrap(), DEMO_V2);
        let manifest = read_manifest(&root.join(BUILTIN_MANIFEST_FILENAME));
        assert_eq!(
            manifest.files.get("demo/SKILL.md"),
            Some(&content_hash(DEMO_V2))
        );

        // Once the manifest has an entry it wins over the legacy table: a
        // user who later restores the old shipped text has edited the file.
        std::fs::write(root.join("demo/SKILL.md"), DEMO_V1).unwrap();
        let again = sync_builtin_skills(&EMBEDDED_V2, &root, &legacy).unwrap();
        assert!(again.kept.contains(&"demo/SKILL.md".to_string()));
        cleanup(&root);
    }

    #[test]
    fn removed_builtin_skills_leave_user_copies_alone() {
        static EMPTY: Dir<'static> = Dir::new("", &[]);
        let root = temp_root();
        sync_builtin_skills(&EMBEDDED_V1, &root, &[]).unwrap();
        let report = sync_builtin_skills(&EMPTY, &root, &[]).unwrap();
        assert_eq!(report, BuiltinSyncReport::default());
        assert_eq!(std::fs::read(root.join("demo/SKILL.md")).unwrap(), DEMO_V1);
        cleanup(&root);
    }

    #[test]
    fn test_get_file_with_relative_dir_handles_include_dir_subdirs() {
        let pdf_dir = BUILTIN_SKILLS_DIR.get_dir("pdf").unwrap();
        assert!(pdf_dir.get_file("SKILL.md").is_none());
        assert!(get_file_with_relative_dir(pdf_dir, "SKILL.md").is_some());
    }

    #[test]
    fn test_parse_frontmatter_accepts_crlf() {
        let frontmatter =
            "---\r\nname: mac-only\r\nplatforms:\r\n  - darwin\r\ndeps: []\r\n---\r\n";
        let parsed = parse_frontmatter(frontmatter).unwrap();
        assert_eq!(parsed.platforms, vec!["darwin"]);
    }

    #[test]
    fn test_ensure_builtin_skills_includes_new_macos_and_weather_skills() {
        let root = temp_root();
        let skills_root = root.join("skills");
        ensure_builtin_skills(&skills_root).unwrap();

        for skill in [
            "pdf",
            "docx",
            "xlsx",
            "pptx",
            "skill-creator",
            // factory-ready cross-platform skills bundled for a one-stop default set
            "calculator",
            "planning",
            "code-review",
            "regex",
            "unit-converter",
            "datetime",
            "csv-tools",
            "json-tools",
            "debugging",
            "shell-scripting",
            "api-design",
            "testing",
            "git",
            "research",
            "wikipedia",
            "define",
            "brainstorming",
            "decision-matrix",
            "meeting-notes",
            "goal-setting",
            "mermaid",
            "color-tools",
            "writing-editor",
            "summarize",
            "email-drafting",
            "translate",
            "sql",
            "qrcode",
            "data-analysis",
            "algorithmic-art",
        ] {
            let skill_file = skills_root.join(skill).join("SKILL.md");
            assert!(skill_file.exists(), "missing built-in skill: {skill}");
            let content = std::fs::read_to_string(skill_file).unwrap();
            assert!(!content.trim().is_empty(), "empty skill file: {skill}");
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!skills_root.join("apple-notes").exists());
            assert!(!skills_root.join("apple-reminders").exists());
            assert!(!skills_root.join("apple-calendar").exists());
        }
        #[cfg(target_os = "macos")]
        {
            if command_exists("memo") {
                assert!(skills_root.join("apple-notes").exists());
            } else {
                assert!(!skills_root.join("apple-notes").exists());
            }
            if command_exists("remindctl") {
                assert!(skills_root.join("apple-reminders").exists());
            } else {
                assert!(!skills_root.join("apple-reminders").exists());
            }
            if command_exists("icalBuddy") {
                assert!(skills_root.join("apple-calendar").exists());
            } else {
                assert!(!skills_root.join("apple-calendar").exists());
            }
        }
        if command_exists("curl") {
            assert!(skills_root.join("find-skills").exists());
            assert!(skills_root.join("weather").exists());
        }

        cleanup(&root);
    }

    #[test]
    fn test_skill_skip_reason_parses_compatibility() {
        let content = r#"---
name: x
description: x
compatibility:
  os: [darwin]
  deps: [curl]
---
body
"#;
        let reason = skill_skip_reason(content);
        if cfg!(target_os = "macos") && command_exists("curl") {
            assert!(reason.is_none());
        } else {
            assert!(reason.is_some());
        }
    }

    #[test]
    fn test_ensure_builtin_skills_includes_contract_governed_research_workflow() {
        let root = temp_root();
        let skills_root = root.join("skills");
        ensure_builtin_skills(&skills_root).unwrap();

        let workflow =
            std::fs::read_to_string(skills_root.join("deep-research-workflow").join("SKILL.md"))
                .unwrap();
        assert!(workflow.contains("subagents_orchestrate"));
        assert!(workflow.contains("VERDICT: PASS"));
        assert!(workflow.contains("Citation coverage"));

        std::fs::remove_dir_all(root).unwrap();
    }
}
