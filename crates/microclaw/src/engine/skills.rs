use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone)]
pub struct SkillMetadata {
    pub name: String,
    pub description: String,
    pub dir_path: PathBuf,
    pub platforms: Vec<String>,
    pub deps: Vec<String>,
    pub source: String,
    pub version: Option<String>,
    pub updated_at: Option<String>,
    pub env_file: Option<String>,
    /// agentskills.io spec field. License of the skill (free-form, e.g.
    /// "Apache-2.0" or a reference to a bundled LICENSE file).
    pub license: Option<String>,
    /// agentskills.io spec field. Free-form compatibility string when the
    /// skill author used the spec's flat form (e.g.
    /// "Requires git, docker, jq, and access to the internet"). When the
    /// MicroClaw nested form was used, this is None and the structured
    /// requirements live in `platforms` and `deps`.
    pub compatibility: Option<String>,
    /// agentskills.io spec field (kebab-case in YAML: `allowed-tools`).
    /// Space-separated string of pre-approved tools the skill may use.
    /// Experimental in the spec; surfaced verbatim for clients that wish
    /// to honor it.
    pub allowed_tools: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SkillAvailability {
    pub meta: SkillMetadata,
    pub available: bool,
    pub reason: Option<String>,
    /// The skill's SKILL.md could not be parsed; `meta` holds only the
    /// directory name (as `name`) and path, `reason` says what is wrong.
    pub invalid: bool,
}

#[derive(Debug, Deserialize, Default)]
struct SkillFrontmatter {
    name: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    platforms: Vec<String>,
    #[serde(default)]
    deps: Vec<String>,
    #[serde(default)]
    compatibility: CompatibilityField,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    env_file: Option<String>,
    #[serde(default)]
    metadata: SkillFrontmatterMetadata,
    /// agentskills.io spec field.
    #[serde(default)]
    license: Option<String>,
    /// agentskills.io spec field, kebab-case in YAML.
    #[serde(default, rename = "allowed-tools")]
    allowed_tools: Option<String>,
}

/// Accept either MicroClaw's structured `compatibility: { os: [...], deps:
/// [...] }` form or the agentskills.io spec's flat string form
/// (`compatibility: "Requires git, docker..."`). Defaults to structured-empty
/// so existing skills keep parsing.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CompatibilityField {
    Structured(SkillCompatibility),
    Free(String),
}

impl Default for CompatibilityField {
    fn default() -> Self {
        CompatibilityField::Structured(SkillCompatibility::default())
    }
}

#[derive(Debug, Deserialize, Default)]
struct SkillFrontmatterMetadata {
    #[serde(default)]
    pub openclaw: Option<OpenClaw>,
    #[serde(default)]
    pub clawdbot: Option<OpenClaw>, // alias
}

#[derive(Debug, Deserialize, Default)]
struct OpenClaw {
    #[serde(default)]
    pub requires: Option<Requires>,
    #[serde(default)]
    pub os: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct Requires {
    #[serde(default)]
    pub bins: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default, rename = "anyBins")]
    pub any_bins: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct SkillCompatibility {
    #[serde(default)]
    os: Vec<String>,
    #[serde(default)]
    deps: Vec<String>,
}

pub struct SkillManager {
    skills_dir: PathBuf,
    state_file: Option<PathBuf>,
    /// ClawHub lockfile whose tree hashes are verified whenever skills
    /// load; `None` disables load-time verification (tests, standalone).
    clawhub_lock: Option<PathBuf>,
    /// When true a hash mismatch makes the skill unavailable; when false
    /// it only logs.
    clawhub_block: bool,
    /// Memoized dir-slug -> unavailable-reason verdicts, so the skill
    /// trees are hashed once per process instead of on every catalog
    /// build. Invalidated by `reload()`.
    clawhub_verdicts: Mutex<Option<HashMap<String, String>>>,
    /// Read-only skill directories searched after `skills_dir` (plugins);
    /// a name already found earlier wins.
    extra_dirs: Vec<PathBuf>,
}

const MAX_SKILLS_CATALOG_ITEMS: usize = 64;
const MAX_SKILL_DESCRIPTION_CHARS: usize = 120;
/// Description length per skill once the catalog is in compact mode.
const COMPACT_SKILL_DESCRIPTION_CHARS: usize = 80;
const COMPACT_SKILLS_MODE_THRESHOLD: usize = 20;
const SKILLS_STATE_FILENAME: &str = "skills_state.json";

/// Per-skill body cap when a hot match's full SKILL.md is inlined into
/// the system prompt. Keeps the prompt-cost predictable as the skill
/// library grows; the agent can still call `activate_skill` to read the
/// full body if it needs more.
const MAX_INLINED_SKILL_BODY_CHARS: usize = 1500;

impl SkillManager {
    fn base(skills_dir: PathBuf, state_file: Option<PathBuf>) -> Self {
        SkillManager {
            skills_dir,
            state_file,
            clawhub_lock: None,
            clawhub_block: true,
            clawhub_verdicts: Mutex::new(None),
            extra_dirs: Vec::new(),
        }
    }

    /// Also offer the skills in `dirs` (read-only; `skills_dir` wins on a
    /// name clash).
    pub fn with_extra_dirs(mut self, dirs: impl IntoIterator<Item = PathBuf>) -> Self {
        self.extra_dirs.extend(dirs);
        self
    }

    pub fn from_skills_dir(skills_dir: &str) -> Self {
        Self::base(PathBuf::from(skills_dir), None)
    }

    pub fn from_skills_and_runtime(skills_dir: &str, runtime_dir: &str) -> Self {
        Self::base(
            PathBuf::from(skills_dir),
            Some(PathBuf::from(runtime_dir).join(SKILLS_STATE_FILENAME)),
        )
    }

    /// Enable load-time verification of ClawHub-managed skill trees
    /// against `lockfile`. With `block` true (config `clawhub_verify_on_load:
    /// block`, the default) a mismatching skill becomes unavailable; with
    /// `block` false it only logs.
    pub fn with_clawhub_verification(mut self, lockfile: PathBuf, block: bool) -> Self {
        self.clawhub_lock = Some(lockfile);
        self.clawhub_block = block;
        self
    }

    /// Apply the configured ClawHub load-time verification policy.
    pub fn with_config_verification(self, config: &crate::engine::config::Config) -> Self {
        let this = self.with_extra_dirs(config.extra_skills_dirs.iter().map(PathBuf::from));
        match config.clawhub_load_verification() {
            Some((lockfile, block)) => this.with_clawhub_verification(lockfile, block),
            None => this,
        }
    }

    /// Discover all skills that are available on the current platform and satisfy dependency checks.
    pub fn discover_skills(&self) -> Vec<SkillMetadata> {
        self.discover_skills_internal(false)
    }

    /// Discover skills with availability diagnostics.
    pub fn discover_skills_with_status(&self, include_unavailable: bool) -> Vec<SkillAvailability> {
        let mut statuses = self.discover_skill_statuses();
        if !include_unavailable {
            statuses.retain(|s| s.available);
        }
        statuses
    }

    /// Reload skills from disk (live reload)
    pub fn reload(&self) -> Vec<SkillMetadata> {
        match self.clawhub_verdicts.lock() {
            Ok(mut cache) => *cache = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        self.discover_skills()
    }

    /// Verify ClawHub-managed skill trees against the lockfile, memoized
    /// until `reload()`. Returns dir-slug -> reason for skills that must
    /// be treated as unavailable. Warn-only outcomes (unpinned entries,
    /// warn mode, lockfile entries whose directory is gone) are logged at
    /// compute time and produce no map entry.
    fn clawhub_unavailable_reasons(&self) -> HashMap<String, String> {
        let Some(lock_path) = &self.clawhub_lock else {
            return HashMap::new();
        };
        let mut cache = match self.clawhub_verdicts.lock() {
            Ok(cache) => cache,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(map) = cache.as_ref() {
            return map.clone();
        }
        let mut reasons = HashMap::new();
        let lock = match crate::engine::internal::clawhub::lockfile::read_lockfile(lock_path) {
            Ok(lock) => lock,
            Err(e) => {
                // An unreadable lockfile means integrity can no longer be
                // proven for any managed skill; log loudly but do not
                // brick unmanaged/local skills.
                tracing::error!(
                    "ClawHub lockfile {} is unreadable: {e}",
                    lock_path.display()
                );
                *cache = Some(reasons.clone());
                return reasons;
            }
        };
        use crate::engine::internal::clawhub::install::TreeVerification;
        for (slug, entry) in &lock.skills {
            match crate::engine::internal::clawhub::install::verify_tree(entry, &self.skills_dir) {
                TreeVerification::Ok => {}
                TreeVerification::Unpinned => {
                    tracing::warn!(
                        "ClawHub skill '{slug}' has no recorded tree hash (installed before \
                         pinning); reinstall to pin"
                    );
                }
                TreeVerification::Missing => {
                    tracing::warn!(
                        "ClawHub skill '{slug}' is in the lockfile but its installed directory \
                         is missing or unreadable"
                    );
                }
                TreeVerification::Modified { expected, actual } => {
                    if self.clawhub_block {
                        tracing::error!(
                            "ClawHub skill '{slug}' tree MODIFIED since install (expected \
                             {expected}, actual {actual}); the skill is unavailable until \
                             reinstalled"
                        );
                        reasons.insert(
                            slug.clone(),
                            "Installed files no longer match the ClawHub lockfile hash. Run \
                             `microclaw skill verify` for details and reinstall the skill to \
                             restore integrity."
                                .to_string(),
                        );
                    } else {
                        tracing::warn!(
                            "ClawHub skill '{slug}' tree MODIFIED since install (expected \
                             {expected}, actual {actual}); clawhub_verify_on_load is 'warn' so \
                             the skill remains available"
                        );
                    }
                }
            }
        }
        *cache = Some(reasons.clone());
        reasons
    }

    fn discover_skills_internal(&self, include_unavailable: bool) -> Vec<SkillMetadata> {
        self.discover_skills_with_status(include_unavailable)
            .into_iter()
            .map(|s| s.meta)
            .collect()
    }

    fn discover_skill_statuses(&self) -> Vec<SkillAvailability> {
        let mut statuses = Vec::new();
        let state = self.read_state_file();
        let clawhub_blocked = self.clawhub_unavailable_reasons();
        let mut seen = std::collections::HashSet::new();
        let dirs = std::iter::once((&self.skills_dir, true))
            .chain(self.extra_dirs.iter().map(|d| (d, false)));
        let mut paths: Vec<(PathBuf, bool)> = Vec::new();
        for (dir, primary) in dirs {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            let mut found: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            found.sort();
            paths.extend(found.into_iter().map(|p| (p, primary)));
        }

        let mut invalid = Vec::new();
        for (path, primary) in paths {
            if !path.is_dir() {
                continue;
            }
            let skill_md = path.join("SKILL.md");
            if !skill_md.exists() {
                continue;
            }
            let parsed = std::fs::read_to_string(&skill_md)
                .map_err(|e| format!("cannot read SKILL.md: {e}"))
                .and_then(|content| parse_skill_md_checked(&content, &path));
            let meta = match parsed {
                Ok((meta, _body)) => meta,
                Err(reason) => {
                    warn_once_invalid_skill(&skill_md, &reason);
                    invalid.push(invalid_skill_status(&path, reason));
                    continue;
                }
            };
            if !seen.insert(meta.name.clone()) {
                continue;
            }
            warn_once_if_legacy_name(&meta.name);
            if matches!(state.get(&meta.name), Some(false)) {
                statuses.push(SkillAvailability {
                    meta,
                    available: false,
                    reason: Some("Skill is disabled for this runtime.".to_string()),
                    invalid: false,
                });
                continue;
            }
            // The lockfile is keyed by install slug == directory
            // name, which may differ from the frontmatter name.
            let dir_slug = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if let Some(reason) = clawhub_blocked.get(dir_slug).filter(|_| primary) {
                statuses.push(SkillAvailability {
                    meta,
                    available: false,
                    reason: Some(reason.clone()),
                    invalid: false,
                });
                continue;
            }
            let (available, reason) = match self.skill_is_available(&meta) {
                Ok(()) => (true, None),
                Err(reason) => (false, Some(reason)),
            };
            statuses.push(SkillAvailability {
                meta,
                available,
                reason,
                invalid: false,
            });
        }
        // A broken directory never hides a valid skill of the same name.
        statuses.extend(
            invalid
                .into_iter()
                .filter(|status: &SkillAvailability| seen.insert(status.meta.name.clone())),
        );

        statuses.sort_by(|a, b| a.meta.name.cmp(&b.meta.name));
        statuses
    }

    pub fn has_skill(&self, name: &str) -> bool {
        self.discover_skill_statuses()
            .iter()
            .any(|skill| skill.meta.name == name)
    }

    pub fn set_enabled(&self, name: &str, enabled: bool) -> Result<(), String> {
        if !self.has_skill(name) {
            return Err(format!("Skill not found: {name}"));
        }
        let mut state = self.read_state_file();
        if enabled {
            state.remove(name);
        } else {
            state.insert(name.to_string(), false);
        }
        self.write_state_file(&state)
    }

    /// Load a skill by name if it is available on the current platform.
    pub fn load_skill(&self, name: &str) -> Option<(SkillMetadata, String)> {
        self.load_skill_checked(name).ok()
    }

    /// Load a skill with availability diagnostics.
    pub fn load_skill_checked(&self, name: &str) -> Result<(SkillMetadata, String), String> {
        let all_skills = self.discover_skills_with_status(true);

        for skill in all_skills {
            if skill.meta.name != name {
                continue;
            }
            if !skill.available {
                let reason = skill
                    .reason
                    .unwrap_or_else(|| "unknown availability failure".to_string());
                return Err(format!(
                    "Skill '{name}' is currently unavailable: {reason}\nRun `microclaw skill available --all` for full diagnostics."
                ));
            }
            let skill_md = skill.meta.dir_path.join("SKILL.md");
            if let Ok(content) = std::fs::read_to_string(&skill_md) {
                if let Some((meta, body)) = parse_skill_md(&content, &skill.meta.dir_path) {
                    return Ok((meta, body));
                }
            }
            return Err(format!("Skill '{name}' exists but could not be loaded."));
        }

        let available = self.discover_skills();
        if available.is_empty() {
            Err(format!(
                "Skill '{name}' not found. No skills are currently available."
            ))
        } else {
            let names: Vec<&str> = available.iter().map(|s| s.name.as_str()).collect();
            Err(format!(
                "Skill '{name}' not found. Available skills: {}",
                names.join(", ")
            ))
        }
    }

    fn skill_is_available(&self, skill: &SkillMetadata) -> Result<(), String> {
        if !platform_allowed(&skill.platforms) {
            return Err(format!(
                "Skill '{}' is not available on this platform (current: {}, supported: {}).",
                skill.name,
                current_platform(),
                skill.platforms.join(", ")
            ));
        }

        let missing = missing_deps(&skill.deps);
        if !missing.is_empty() {
            return Err(format!(
                "Skill '{}' is missing required dependencies: {}",
                skill.name,
                missing.join(", ")
            ));
        }

        Ok(())
    }

    /// Build a compact skills catalog for the system prompt.
    /// Returns empty string if no skills are available.
    pub fn build_skills_catalog(&self) -> String {
        let mut skills = self.discover_skills();
        if skills.is_empty() {
            return String::new();
        }

        // Keep prompt injection stable across runs and bounded for token budget.
        skills.sort_by_key(|s| s.name.to_ascii_lowercase());

        let total_count = skills.len();
        let omitted = total_count.saturating_sub(MAX_SKILLS_CATALOG_ITEMS);
        let visible = skills
            .into_iter()
            .take(MAX_SKILLS_CATALOG_ITEMS)
            .collect::<Vec<_>>();
        let compact_mode = total_count > COMPACT_SKILLS_MODE_THRESHOLD || omitted > 0;
        let desc_chars = if compact_mode {
            COMPACT_SKILL_DESCRIPTION_CHARS
        } else {
            MAX_SKILL_DESCRIPTION_CHARS
        };

        let mut catalog = String::from("<available_skills>\n");
        for skill in &visible {
            push_catalog_line(&mut catalog, skill, desc_chars);
        }
        if compact_mode {
            catalog.push_str(
                "- (descriptions shortened: use activate_skill to load full instructions)\n",
            );
        }
        push_omitted_line(&mut catalog, omitted);
        catalog.push_str("</available_skills>");
        catalog
    }

    /// Rank discovered skills against `query`, splitting them into a "hot"
    /// bucket (score > 0, capped at `top_k`) and the remaining "cold" bucket.
    ///
    /// An empty `hot` vec means the query matched nothing relevant and callers
    /// should fall back to the canonical catalog.
    fn rank_skills_for_query(
        &self,
        query: &str,
        top_k: usize,
    ) -> (Vec<SkillMetadata>, Vec<SkillMetadata>) {
        let mut skills = self.discover_skills();
        if skills.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let query_tokens = skill_ranking_tokens(query);
        // Score by description-token overlap. Name is also factored in so
        // a query like "tokyo-deploy" matches a skill literally named
        // `tokyo-deploy`.
        let mut scored: Vec<(usize, SkillMetadata)> = skills
            .drain(..)
            .map(|s| {
                let blob = format!("{} {}", s.name, s.description);
                let blob_tokens = skill_ranking_tokens(&blob);
                let score = blob_tokens
                    .iter()
                    .filter(|t| query_tokens.contains(*t))
                    .count();
                (score, s)
            })
            .collect();
        // Higher score first; tie-break by name for stability.
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));

        // Hot bucket: top_k entries with score > 0.
        let mut hot: Vec<SkillMetadata> = Vec::new();
        let mut cold: Vec<SkillMetadata> = Vec::new();
        for (score, meta) in scored {
            if score > 0 && hot.len() < top_k {
                hot.push(meta);
            } else {
                cold.push(meta);
            }
        }
        (hot, cold)
    }

    /// The query-matched skills with their full instruction bodies inlined, one
    /// `(name, rendered section)` per skill, so a caller can leave out a
    /// section it already sent earlier in the conversation.
    ///
    /// This is the query-scoped half of the skills context: it changes with
    /// every user question, so it belongs in the per-turn context block rather
    /// than in the cached system-prompt prefix. Empty when the query matched
    /// nothing.
    pub fn build_skills_hot_sections_for_query(
        &self,
        query: &str,
        top_k: usize,
    ) -> Vec<(String, String)> {
        if top_k == 0 || query.trim().is_empty() {
            return Vec::new();
        }
        let (hot, _cold) = self.rank_skills_for_query(query, top_k);
        hot.iter()
            .map(|meta| (meta.name.clone(), render_hot_skill_body(meta)))
            .collect()
    }

    /// Build a catalog restricted to an Agent Profile's explicit skill selection.
    ///
    /// Unlike the global query-aware catalog, explicitly assigned skills are all included with
    /// their instructions (subject to the same per-skill body cap). Missing, disabled, or
    /// incompatible skills are represented as unavailable instead of silently enabling a
    /// different skill.
    pub fn build_skills_catalog_for_names_and_query(
        &self,
        names: &[String],
        _query: &str,
        _top_k: usize,
    ) -> String {
        let mut seen = std::collections::HashSet::new();
        let mut catalog = String::from("<available_skills>\n");
        for name in names {
            let name = name.trim();
            if name.is_empty() || !seen.insert(name.to_ascii_lowercase()) {
                continue;
            }
            match self.load_skill_checked(name) {
                Ok((metadata, body)) => {
                    catalog.push_str(&format!(
                        "<skill name=\"{}\" description=\"{}\">\n{}\n</skill>\n",
                        escape_xml_attribute(&metadata.name),
                        escape_xml_attribute(&metadata.description),
                        truncate_chars(&body, MAX_INLINED_SKILL_BODY_CHARS),
                    ));
                }
                Err(reason) => catalog.push_str(&format!(
                    "<skill-unavailable name=\"{}\">{}</skill-unavailable>\n",
                    escape_xml_attribute(name),
                    escape_xml_text(&reason),
                )),
            }
        }
        catalog.push_str("</available_skills>");
        catalog
    }

    /// Build a user-facing formatted list of available skills.
    pub fn list_skills_formatted(&self) -> String {
        let statuses = self.discover_skills_with_status(true);
        let skills: Vec<&SkillMetadata> = statuses
            .iter()
            .filter(|s| s.available)
            .map(|s| &s.meta)
            .collect();
        let invalid: Vec<&SkillAvailability> = statuses.iter().filter(|s| s.invalid).collect();
        if skills.is_empty() && invalid.is_empty() {
            return "No skills available on this platform/runtime.".into();
        }
        let mut output = if skills.is_empty() {
            "No skills available on this platform/runtime.\n".to_string()
        } else {
            format!("Available skills ({}):\n\n", skills.len())
        };
        for skill in &skills {
            output.push_str(&format!(
                "• {} — {} [{}]\n",
                skill.name, skill.description, skill.source
            ));
            append_agentskills_metadata(&mut output, skill);
        }
        if !invalid.is_empty() {
            output.push_str(&format!(
                "\nSkills that failed to load ({}):\n\n",
                invalid.len()
            ));
            for skill in invalid {
                output.push_str(&format!(
                    "• {} — {}\n",
                    skill.meta.name,
                    skill.reason.as_deref().unwrap_or_default()
                ));
            }
        }
        output
    }

    /// Build a user-facing list, optionally including unavailable skills and reasons.
    pub fn list_skills_formatted_all(&self) -> String {
        let statuses = self.discover_skills_with_status(true);
        if statuses.is_empty() {
            return "No skills found in skills directory.".into();
        }
        let available: Vec<&SkillAvailability> = statuses.iter().filter(|s| s.available).collect();
        let unavailable: Vec<&SkillAvailability> =
            statuses.iter().filter(|s| !s.available).collect();
        let mut output = String::new();
        output.push_str(&format!("Available skills ({}):\n\n", available.len()));
        for skill in available {
            output.push_str(&format!(
                "• {} — {} [{}]\n",
                skill.meta.name, skill.meta.description, skill.meta.source
            ));
            append_agentskills_metadata(&mut output, &skill.meta);
        }
        output.push('\n');
        output.push_str(&format!("Unavailable skills ({}):\n\n", unavailable.len()));
        for skill in unavailable {
            output.push_str(&format!(
                "• {} — {}\n",
                skill.meta.name,
                skill
                    .reason
                    .as_deref()
                    .unwrap_or("unavailable for unknown reason")
            ));
        }
        output
    }

    pub fn skills_dir(&self) -> &PathBuf {
        &self.skills_dir
    }

    fn read_state_file(&self) -> HashMap<String, bool> {
        let Some(path) = self.state_file.as_ref() else {
            return HashMap::new();
        };
        if !path.exists() {
            return HashMap::new();
        }
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str::<HashMap<String, bool>>(&raw).unwrap_or_default(),
            Err(_) => HashMap::new(),
        }
    }

    fn write_state_file(&self, state: &HashMap<String, bool>) -> Result<(), String> {
        let Some(path) = self.state_file.as_ref() else {
            return Err("Skill state is not configured for this runtime.".to_string());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
        std::fs::write(path, body).map_err(|e| e.to_string())
    }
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

fn missing_deps(deps: &[String]) -> Vec<String> {
    deps.iter()
        .filter(|dep| !command_exists(dep))
        .cloned()
        .collect()
}

/// Return the SKILL.md body with its YAML frontmatter (`---\n…\n---\n`)
/// removed. If no frontmatter is present, the input is returned as-is.
fn strip_frontmatter(content: &str) -> &str {
    let trimmed = content.trim_start_matches('\u{feff}');
    if !trimmed.starts_with("---\n") {
        return trimmed;
    }
    match trimmed[4..].find("\n---\n") {
        Some(end) => trimmed[4 + end + 5..].trim_start_matches('\n'),
        None => trimmed,
    }
}

/// Render query-matched skills with their full instruction bodies inlined.
/// Words too common to say anything about which skill a message needs.
/// Without this, "the", "with" or "and" in a question matched almost every
/// skill description, so every turn inlined `skills_catalog_top_k` full
/// skill bodies (several KB of uncached input per turn).
const SKILL_RANKING_STOPWORDS: &[&str] = &[
    "a", "about", "after", "all", "also", "an", "and", "any", "are", "as", "at", "be", "been",
    "before", "but", "by", "can", "could", "did", "do", "does", "for", "from", "get", "had", "has",
    "have", "he", "her", "here", "his", "how", "if", "in", "into", "is", "it", "its", "just",
    "let", "like", "make", "me", "more", "my", "no", "not", "now", "of", "on", "one", "or", "our",
    "out", "over", "please", "she", "should", "so", "some", "than", "that", "the", "their", "them",
    "then", "there", "these", "they", "this", "to", "up", "us", "use", "used", "using", "very",
    "was", "we", "were", "what", "when", "where", "which", "while", "who", "why", "will", "with",
    "would", "you", "your",
];

/// Tokens used to rank skills against a message: the relevance tokenizer's
/// output without stop words, so only content words score.
fn skill_ranking_tokens(text: &str) -> std::collections::HashSet<String> {
    let mut tokens = crate::engine::memory_service::tokenize_for_relevance(text);
    tokens.retain(|token| !SKILL_RANKING_STOPWORDS.contains(&token.as_str()));
    tokens
}

/// One hot skill section: heading, description and the
/// (capped) instructions.
fn render_hot_skill_body(meta: &SkillMetadata) -> String {
    let mut out = format!("## {}\n", meta.name);
    out.push_str(&format!("Description: {}\n", meta.description));
    if let Some(version) = &meta.version {
        out.push_str(&format!("Version: {}\n", version));
    }
    let skill_md = meta.dir_path.join("SKILL.md");
    if let Ok(content) = std::fs::read_to_string(&skill_md) {
        let body = strip_frontmatter(&content);
        let body = truncate_chars(body, MAX_INLINED_SKILL_BODY_CHARS);
        out.push_str("Instructions:\n");
        out.push_str(&body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push('\n');
    out
}

/// One `- name: description` catalog line, the description folded onto a
/// single line and clipped to `max_chars`.
fn push_catalog_line(out: &mut String, skill: &SkillMetadata, max_chars: usize) {
    let desc = skill.description.split_whitespace().collect::<Vec<_>>();
    if desc.is_empty() {
        out.push_str(&format!("- {}\n", skill.name));
    } else {
        let desc = truncate_chars(&desc.join(" "), max_chars);
        out.push_str(&format!("- {}: {}\n", skill.name, desc));
    }
}

/// The line that says how many skills the catalog cap left out, so the
/// model knows the list is incomplete and how to reach the rest.
fn push_omitted_line(out: &mut String, omitted: usize) {
    if omitted > 0 {
        out.push_str(&format!(
            "- (+{omitted} more skills not listed: call activate_skill with a skill name, \
             or ask the user to run /skills for the full list)\n"
        ));
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let truncated: String = s.chars().take(max_chars).collect();
    format!("{truncated}...")
}

fn escape_xml_attribute(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn escape_xml_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Attempt to convert single-line frontmatter (`--- name: x description: y --- body`)
/// into standard multi-line YAML format for parsing.
fn normalize_single_line_frontmatter(content: &str) -> Option<String> {
    if !content.starts_with("--- ") {
        return None;
    }
    let after_open = &content[4..]; // skip "--- "
    let close_idx = after_open.find(" ---")?;
    let yaml_part = after_open[..close_idx].trim();
    if yaml_part.is_empty() {
        return None;
    }
    let body = after_open[close_idx + 4..].trim_start();

    // Insert newlines before known frontmatter keys so serde_yaml can parse them
    let known_keys: &[&str] = &[
        "name:",
        "description:",
        "license:",
        "platforms:",
        "deps:",
        "compatibility:",
        "source:",
        "version:",
        "updated_at:",
    ];
    let mut yaml = yaml_part.to_string();
    for key in known_keys {
        yaml = yaml.replacen(&format!(" {key}"), &format!("\n{key}"), 1);
    }

    Some(format!("---\n{yaml}\n---\n{body}"))
}

/// A value for one line of generated SKILL.md frontmatter: on a single line
/// and double-quoted, so text with `: `, `#`, a leading `[` or quotes stays
/// valid YAML. (A JSON string is a valid YAML double-quoted scalar.)
pub(crate) fn yaml_inline(value: &str) -> String {
    let one_line = value.split_whitespace().collect::<Vec<_>>().join(" ");
    serde_json::to_string(&one_line).unwrap_or_else(|_| "\"\"".to_string())
}

/// Check generated SKILL.md text before it is written: a file the loader
/// would skip must never reach the disk.
pub(crate) fn check_generated_skill_md(content: &str) -> Result<(), String> {
    parse_skill_md_checked(content, std::path::Path::new(""))
        .map(|_| ())
        .map_err(|reason| format!("generated SKILL.md is not valid: {reason}"))
}

/// Parse a SKILL.md file, extracting frontmatter via YAML and body.
/// Returns None if the file lacks valid frontmatter with a name field.
pub(crate) fn parse_skill_md(
    content: &str,
    dir_path: &std::path::Path,
) -> Option<(SkillMetadata, String)> {
    parse_skill_md_checked(content, dir_path).ok()
}

/// [`parse_skill_md`] with the reason a file is rejected.
fn parse_skill_md_checked(
    content: &str,
    dir_path: &std::path::Path,
) -> Result<(SkillMetadata, String), String> {
    const NO_FRONTMATTER: &str =
        "no YAML frontmatter (the file must start with a `---` line, then `name:` and `description:`, then `---`)";
    let trimmed = content.trim_start_matches('\u{feff}');

    // Try normalizing single-line frontmatter if standard format not found
    let normalized;
    let input = if !trimmed.starts_with("---\n") && !trimmed.starts_with("---\r\n") {
        normalized =
            normalize_single_line_frontmatter(trimmed).ok_or_else(|| NO_FRONTMATTER.to_string())?;
        &normalized
    } else {
        trimmed
    };

    let mut lines = input.lines();
    let _ = lines.next().ok_or_else(|| NO_FRONTMATTER.to_string())?; // opening ---

    let mut yaml_block = String::new();
    let mut consumed = 0usize;
    for line in lines {
        consumed += line.len() + 1;
        if line.trim() == "---" || line.trim() == "..." {
            break;
        }
        yaml_block.push_str(line);
        yaml_block.push('\n');
    }

    if yaml_block.trim().is_empty() {
        return Err("the YAML frontmatter is empty".to_string());
    }

    let fm: SkillFrontmatter =
        serde_yaml::from_str(&yaml_block).map_err(|e| format!("invalid YAML frontmatter: {e}"))?;
    let name = fm.name.unwrap_or_default().trim().to_string();
    if name.is_empty() {
        return Err("the frontmatter has no `name:`".to_string());
    }

    let (compat_os, compat_deps, compatibility_str) = match fm.compatibility {
        CompatibilityField::Structured(c) => (c.os, c.deps, None),
        CompatibilityField::Free(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                (Vec::new(), Vec::new(), None)
            } else {
                (Vec::new(), Vec::new(), Some(trimmed.to_string()))
            }
        }
    };

    let mut platforms: Vec<String> = fm
        .platforms
        .into_iter()
        .chain(compat_os)
        .map(|p| normalize_platform(&p))
        .filter(|p| !p.is_empty())
        .collect();
    platforms.sort();
    platforms.dedup();

    let mut deps: Vec<String> = fm
        .deps
        .into_iter()
        .chain(compat_deps)
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    deps.sort();
    deps.dedup();

    let header_len = if let Some(idx) = input.find("\n---\n") {
        idx + 5
    } else if let Some(idx) = input.find("\n...\n") {
        idx + 5
    } else {
        // fallback to consumed length from line-by-line scan
        4 + consumed
    };

    let body = input
        .get(header_len..)
        .unwrap_or_default()
        .trim()
        .to_string();

    Ok((
        SkillMetadata {
            name,
            description: fm.description,
            dir_path: dir_path.to_path_buf(),
            platforms,
            deps,
            source: fm
                .source
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "local".to_string()),
            version: fm
                .version
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            updated_at: fm
                .updated_at
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            env_file: fm
                .env_file
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            license: fm
                .license
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            compatibility: compatibility_str,
            allowed_tools: fm
                .allowed_tools
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        },
        body,
    ))
}

/// The status of a skill directory whose SKILL.md could not be parsed:
/// named after the directory, unavailable, with the parse error as reason.
fn invalid_skill_status(dir: &Path, reason: String) -> SkillAvailability {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    SkillAvailability {
        meta: SkillMetadata {
            name,
            description: String::new(),
            dir_path: dir.to_path_buf(),
            platforms: Vec::new(),
            deps: Vec::new(),
            source: "local".to_string(),
            version: None,
            updated_at: None,
            env_file: None,
            license: None,
            compatibility: None,
            allowed_tools: None,
        },
        available: false,
        reason: Some(format!("SKILL.md could not be parsed: {reason}")),
        invalid: true,
    }
}

/// Warn once per process about a SKILL.md that cannot be parsed (skills
/// are re-discovered every turn, so an unconditional warning would repeat).
fn warn_once_invalid_skill(path: &Path, reason: &str) {
    static SEEN: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    let seen = SEEN.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let mut guard = match seen.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.insert(format!("{}\n{reason}", path.display())) {
        tracing::warn!(
            "Skipping skill {}: SKILL.md could not be parsed: {reason}",
            path.display()
        );
    }
}

/// Warn once per process per non-spec-compliant skill name. Legacy skills
/// with underscores or uppercase still load fine, but operators get a
/// portability nudge so they know newly published skills should rename
/// before pushing to agentskills.io-compatible registries.
fn warn_once_if_legacy_name(name: &str) {
    static SEEN: OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    if validate_agentskills_name(name).is_ok() {
        return;
    }
    let seen = SEEN.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let mut guard = match seen.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    if guard.insert(name.to_string()) {
        tracing::warn!(
            skill = %name,
            "skill name is not agentskills.io spec-compliant (lowercase a-z, 0-9, '-' only; no leading/trailing/consecutive '-'); rename before publishing"
        );
    }
}

/// Append agentskills.io optional metadata to a multi-line skill listing
/// entry — license / spec compatibility string / allowed-tools — only when
/// they were actually populated, so the existing per-skill line stays
/// terse for skills that don't declare them.
fn append_agentskills_metadata(output: &mut String, meta: &SkillMetadata) {
    if let Some(license) = meta.license.as_deref() {
        output.push_str(&format!("    license: {license}\n"));
    }
    if let Some(compat) = meta.compatibility.as_deref() {
        output.push_str(&format!("    compatibility: {compat}\n"));
    }
    if let Some(tools) = meta.allowed_tools.as_deref() {
        output.push_str(&format!("    allowed-tools: {tools}\n"));
    }
}

/// Validate a skill name against the agentskills.io spec rules:
/// 1-64 characters, lowercase a-z, digits, and hyphens only, must not
/// start/end with a hyphen and must not contain consecutive hyphens.
/// Returns Ok(()) on conformance, otherwise a human-readable diagnostic.
/// Used by skill-creation tooling so newly-authored skills are spec-clean
/// without rejecting any pre-existing locally installed skills.
pub fn validate_agentskills_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!(
            "skill name must be 1-64 characters (got {})",
            name.len()
        ));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("skill name must not start or end with a hyphen".into());
    }
    if name.contains("--") {
        return Err("skill name must not contain consecutive hyphens".into());
    }
    for ch in name.chars() {
        if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-') {
            return Err(format!(
                "skill name contains invalid character '{ch}'; only lowercase a-z, 0-9, and '-' are allowed"
            ));
        }
    }
    Ok(())
}

/// What `microclaw skill validate` found in one skill directory, against the
/// Agent Skills specification (agentskills.io/specification). Loading stays
/// lenient: a skill with only spec issues still loads; this is the strict view
/// for authors (1.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillValidation {
    /// The directory checked.
    pub dir: PathBuf,
    /// The skill's `name`, when the frontmatter has one.
    pub name: Option<String>,
    /// Violations of a "must" in the spec.
    pub errors: Vec<String>,
    /// Departures from a "should" (size guidance, unknown frontmatter keys).
    pub warnings: Vec<String>,
}

impl SkillValidation {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Frontmatter keys the spec defines plus MicroClaw's own (`platforms`, `deps`,
/// `source`, `version`, `updated_at`, `env_file`).
const KNOWN_FRONTMATTER_KEYS: &[&str] = &[
    "name",
    "description",
    "license",
    "compatibility",
    "metadata",
    "allowed-tools",
    "platforms",
    "deps",
    "source",
    "version",
    "updated_at",
    "env_file",
];

/// The spec's name rule: 1-64 lowercase letters, digits and single hyphens,
/// not at either end.
pub fn spec_name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("`name` is empty".into());
    }
    if name.chars().count() > 64 {
        return Some(format!(
            "`name` has {} characters; at most 64",
            name.chars().count()
        ));
    }
    if let Some(c) = name
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-'))
    {
        return Some(format!(
            "`name` may only use lowercase letters, digits and hyphens (found `{c}`)"
        ));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Some("`name` must not start or end with a hyphen".into());
    }
    if name.contains("--") {
        return Some("`name` must not contain consecutive hyphens".into());
    }
    None
}

/// Check one skill directory (the one holding SKILL.md) against the spec.
pub fn validate_skill_dir(dir: &Path) -> SkillValidation {
    let mut out = SkillValidation {
        dir: dir.to_path_buf(),
        ..Default::default()
    };
    let path = dir.join("SKILL.md");
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(e) => {
            out.errors
                .push(format!("cannot read {}: {e}", path.display()));
            return out;
        }
    };
    let (meta, body) = match parse_skill_md_checked(&content, dir) {
        Ok(parsed) => parsed,
        Err(reason) => {
            out.errors.push(reason);
            return out;
        }
    };
    out.name = Some(meta.name.clone());

    if let Some(problem) = spec_name_problem(&meta.name) {
        out.errors.push(problem);
    }
    let dir_name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if dir_name != meta.name {
        out.errors.push(format!(
            "`name` is `{}` but the directory is `{dir_name}`; they must match",
            meta.name
        ));
    }
    let description = meta.description.trim();
    if description.is_empty() {
        out.errors.push(
            "`description` is missing or empty (say what the skill does and when to use it)".into(),
        );
    } else if description.chars().count() > 1024 {
        out.errors.push(format!(
            "`description` has {} characters; at most 1024",
            description.chars().count()
        ));
    }
    if let Some(compat) = meta.compatibility.as_deref() {
        if compat.chars().count() > 500 {
            out.errors.push(format!(
                "`compatibility` has {} characters; at most 500",
                compat.chars().count()
            ));
        }
    }

    // Keys and `metadata` values, from the raw frontmatter.
    if let Some(yaml) = frontmatter_block(&content) {
        if let Ok(serde_yaml::Value::Mapping(map)) =
            serde_yaml::from_str::<serde_yaml::Value>(&yaml)
        {
            for key in map.keys().filter_map(|k| k.as_str()) {
                if !KNOWN_FRONTMATTER_KEYS.contains(&key) {
                    out.warnings.push(format!(
                        "unknown frontmatter key `{key}` (other clients ignore it; put custom fields under `metadata`)"
                    ));
                }
            }
            match map.get("metadata") {
                None | Some(serde_yaml::Value::Mapping(_)) => {}
                Some(_) => out
                    .errors
                    .push("`metadata` must be a map of string keys to string values".into()),
            }
            if let Some(serde_yaml::Value::Mapping(meta_map)) = map.get("metadata") {
                for (k, v) in meta_map {
                    // MicroClaw's own `metadata.openclaw` requirement block is accepted.
                    let key = k.as_str().unwrap_or_default();
                    if matches!(key, "openclaw" | "clawdbot") {
                        continue;
                    }
                    if !v.is_string() {
                        out.warnings.push(format!(
                            "`metadata.{key}` is not a string; the spec maps string keys to string values"
                        ));
                    }
                }
            }
            if let Some(tools) = map.get("allowed-tools") {
                if !tools.is_string() {
                    out.errors
                        .push("`allowed-tools` must be one space-separated string".into());
                }
            }
        }
    }

    let lines = body.lines().count();
    if lines > 500 {
        out.warnings.push(format!(
            "SKILL.md body has {lines} lines; keep it under 500 and move detail to references/"
        ));
    }
    // About four characters per token.
    let tokens = body.chars().count() / 4;
    if tokens > 5000 {
        out.warnings.push(format!(
            "SKILL.md body is about {tokens} tokens; under 5000 is recommended"
        ));
    }
    out
}

/// The skill directories under `path`: `path` itself when it holds SKILL.md,
/// else each child directory that does.
pub fn skill_dirs_under(path: &Path) -> Vec<PathBuf> {
    if path.join("SKILL.md").is_file() {
        return vec![path.to_path_buf()];
    }
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("SKILL.md").is_file())
        .collect();
    dirs.sort();
    dirs
}

fn frontmatter_block(content: &str) -> Option<String> {
    let trimmed = content.trim_start_matches('\u{feff}');
    let mut lines = trimmed.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    let mut yaml = String::new();
    for line in lines {
        if line.trim() == "---" || line.trim() == "..." {
            return Some(yaml);
        }
        yaml.push_str(line);
        yaml.push('\n');
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_skill_md_valid() {
        let content = r#"---
name: pdf
description: Convert documents to PDF
platforms: [linux, darwin]
deps: [pandoc]
---
Use this skill to convert documents.
"#;
        let dir = PathBuf::from("/tmp/skills/pdf");
        let result = parse_skill_md(content, &dir);
        assert!(result.is_some());
        let (meta, body) = result.unwrap();
        assert_eq!(meta.name, "pdf");
        assert_eq!(meta.description, "Convert documents to PDF");
        assert_eq!(meta.platforms, vec!["darwin", "linux"]);
        assert_eq!(meta.deps, vec!["pandoc"]);
        assert_eq!(meta.source, "local");
        assert!(body.contains("Use this skill"));
    }

    #[test]
    fn test_parse_skill_md_agentskills_minimal_spec() {
        // The spec requires only `name` and `description`; everything else is
        // optional. A minimal spec-compliant SKILL.md must round-trip.
        let content = r#"---
name: pdf-processing
description: Extract text and tables from PDF files. Use when working with PDFs.
---
Body.
"#;
        let dir = PathBuf::from("/tmp/skills/pdf-processing");
        let (meta, body) = parse_skill_md(content, &dir).expect("minimal spec form should parse");
        assert_eq!(meta.name, "pdf-processing");
        assert!(meta.description.starts_with("Extract text"));
        assert!(meta.license.is_none());
        assert!(meta.compatibility.is_none());
        assert!(meta.allowed_tools.is_none());
        assert_eq!(body, "Body.");
    }

    #[test]
    fn test_parse_skill_md_agentskills_optional_fields() {
        let content = r#"---
name: pdf-processing
description: Extract PDF text, fill forms, merge files. Use when handling PDFs.
license: Apache-2.0
compatibility: Requires git, docker, jq, and access to the internet
allowed-tools: Bash(git:*) Bash(jq:*) Read
metadata:
  author: example-org
  version: "1.0"
---
Body.
"#;
        let dir = PathBuf::from("/tmp/skills/pdf-processing");
        let (meta, _) = parse_skill_md(content, &dir).expect("spec optional fields should parse");
        assert_eq!(meta.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(
            meta.compatibility.as_deref(),
            Some("Requires git, docker, jq, and access to the internet")
        );
        assert_eq!(
            meta.allowed_tools.as_deref(),
            Some("Bash(git:*) Bash(jq:*) Read")
        );
    }

    #[test]
    fn test_validate_agentskills_name_accepts_valid_names() {
        assert!(validate_agentskills_name("pdf-processing").is_ok());
        assert!(validate_agentskills_name("data-analysis").is_ok());
        assert!(validate_agentskills_name("a").is_ok());
        assert!(validate_agentskills_name("a1").is_ok());
    }

    #[test]
    fn test_validate_agentskills_name_rejects_invalid_names() {
        assert!(validate_agentskills_name("").is_err());
        assert!(validate_agentskills_name("PDF-Processing").is_err());
        assert!(validate_agentskills_name("-pdf").is_err());
        assert!(validate_agentskills_name("pdf-").is_err());
        assert!(validate_agentskills_name("pdf--processing").is_err());
        assert!(validate_agentskills_name("pdf_processing").is_err());
        assert!(validate_agentskills_name("pdf processing").is_err());
        assert!(validate_agentskills_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn test_parse_skill_md_compatibility_os() {
        let content = r#"---
name: apple-notes
description: Apple Notes
compatibility:
  os:
    - darwin
  deps:
    - memo
---
Instructions.
"#;
        let dir = PathBuf::from("/tmp/skills/apple-notes");
        let (meta, _) = parse_skill_md(content, &dir).unwrap();
        assert_eq!(meta.platforms, vec!["darwin"]);
        assert_eq!(meta.deps, vec!["memo"]);
    }

    #[test]
    fn test_parse_skill_md_no_frontmatter() {
        let content = "Just some markdown without frontmatter.";
        let dir = PathBuf::from("/tmp/skills/test");
        assert!(parse_skill_md(content, &dir).is_none());
    }

    #[test]
    fn test_parse_skill_md_single_line_frontmatter() {
        let content = "--- name: frontend-design description: Create distinctive UIs license: Complete terms in LICENSE.txt --- This skill guides creation of distinctive interfaces.";
        let dir = PathBuf::from("/tmp/skills/frontend-design");
        let result = parse_skill_md(content, &dir);
        assert!(result.is_some(), "single-line frontmatter should parse");
        let (meta, body) = result.unwrap();
        assert_eq!(meta.name, "frontend-design");
        assert!(meta.description.starts_with("Create distinctive"));
        assert!(body.contains("This skill guides"));
    }

    #[test]
    fn test_normalize_single_line_frontmatter() {
        let content = "--- name: test description: A test skill --- Body here";
        let result = normalize_single_line_frontmatter(content);
        assert!(result.is_some());
        let norm = result.unwrap();
        assert!(norm.starts_with("---\n"));
        assert!(norm.contains("\nname: test"));
        assert!(norm.contains("\ndescription: A test skill"));
        assert!(norm.contains("---\nBody here"));
    }

    #[test]
    fn test_platform_allowed_empty_means_all() {
        assert!(platform_allowed(&[]));
    }

    #[test]
    fn test_list_skills_formatted_surfaces_agentskills_metadata() {
        let dir =
            std::env::temp_dir().join(format!("microclaw_skills_meta_{}", uuid::Uuid::new_v4()));
        // SkillManager joins `skills/` onto the data_dir; write the skill
        // there so it gets discovered.
        let pdf = dir.join("skills").join("pdf-processing");
        std::fs::create_dir_all(&pdf).unwrap();
        std::fs::write(
            pdf.join("SKILL.md"),
            "---\n\
             name: pdf-processing\n\
             description: Extract PDF text\n\
             license: Apache-2.0\n\
             compatibility: Requires git, docker\n\
             allowed-tools: Bash(git:*) Read\n\
             ---\nbody",
        )
        .unwrap();

        let sm = SkillManager::from_skills_dir(dir.join("skills").to_str().unwrap());
        let listed = sm.list_skills_formatted();
        assert!(listed.contains("license: Apache-2.0"), "listing: {listed}");
        assert!(listed.contains("compatibility: Requires git, docker"));
        assert!(listed.contains("allowed-tools: Bash(git:*) Read"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extra_dirs_add_skills_without_overriding_the_main_dir() {
        let main = tempfile::tempdir().unwrap();
        let plugin = tempfile::tempdir().unwrap();
        write_skill(main.path(), "deploy", "Main deploy", "main body");
        write_skill(plugin.path(), "deploy", "Plugin deploy", "plugin body");
        write_skill(plugin.path(), "lint", "Plugin lint", "lint body");
        let sm = SkillManager::from_skills_dir(main.path().to_str().unwrap())
            .with_extra_dirs([plugin.path().to_path_buf()]);
        let names: Vec<String> = sm.discover_skills().into_iter().map(|m| m.name).collect();
        assert_eq!(names, ["deploy", "lint"]);
        let (meta, body) = sm.load_skill("deploy").unwrap();
        assert_eq!(meta.description, "Main deploy");
        assert!(body.contains("main body"));
        assert!(sm.load_skill("lint").unwrap().1.contains("lint body"));
    }

    #[test]
    fn test_build_skills_catalog_empty() {
        let dir =
            std::env::temp_dir().join(format!("microclaw_skills_test_{}", uuid::Uuid::new_v4()));
        let sm = SkillManager::from_skills_dir(dir.join("skills").to_str().unwrap());
        let catalog = sm.build_skills_catalog();
        assert!(catalog.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn selected_skill_catalog_includes_only_profile_assignments() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_selected_skills_{}",
            uuid::Uuid::new_v4()
        ));
        write_skill(
            &dir,
            "rust-review",
            "Review Rust",
            "Check ownership and errors.",
        );
        write_skill(&dir, "deploy", "Deploy services", "Push the image.");
        let manager = SkillManager::from_skills_dir(dir.to_str().unwrap());

        let catalog = manager.build_skills_catalog_for_names_and_query(
            &["rust-review".into()],
            "deploy rust",
            3,
        );

        assert!(catalog.contains("rust-review"), "catalog: {catalog}");
        assert!(
            catalog.contains("Check ownership and errors."),
            "catalog: {catalog}"
        );
        assert!(!catalog.contains("Push the image."), "catalog: {catalog}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_build_skills_catalog_sorted_and_truncated() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_skills_catalog_sorted_{}",
            uuid::Uuid::new_v4()
        ));
        let long_desc = "z".repeat(MAX_SKILL_DESCRIPTION_CHARS + 32);
        let zeta = dir.join("zeta");
        let alpha = dir.join("alpha");
        std::fs::create_dir_all(&zeta).unwrap();
        std::fs::create_dir_all(&alpha).unwrap();
        std::fs::write(
            zeta.join("SKILL.md"),
            format!("---\nname: zeta\ndescription: {long_desc}\n---\nok\n"),
        )
        .unwrap();
        std::fs::write(
            alpha.join("SKILL.md"),
            r#"---
name: alpha
description: alpha skill
---
ok
"#,
        )
        .unwrap();

        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let catalog = sm.build_skills_catalog();
        let alpha_pos = catalog.find("- alpha: alpha skill").unwrap();
        let zeta_pos = catalog.find("- zeta: ").unwrap();
        assert!(alpha_pos < zeta_pos);
        assert!(catalog.contains("..."));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_skill(root: &std::path::Path, name: &str, description: &str, body: &str) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let content = format!(
            "---\nname: {name}\ndescription: {description}\nsource: agent-created\n---\n{body}\n"
        );
        std::fs::write(dir.join("SKILL.md"), content).unwrap();
    }

    fn write_lock_entry(lock_path: &std::path::Path, slug: &str, tree_hash: Option<String>) {
        let mut skills = std::collections::HashMap::new();
        skills.insert(
            slug.to_string(),
            crate::engine::internal::clawhub::types::LockEntry {
                slug: slug.to_string(),
                installed_version: "1.0.0".into(),
                installed_at: "2026-08-07T00:00:00Z".into(),
                content_hash: "sha256:unused".into(),
                tree_hash,
                local_path: slug.to_string(),
            },
        );
        let lock = crate::engine::internal::clawhub::types::LockFile { version: 1, skills };
        crate::engine::internal::clawhub::lockfile::write_lockfile(lock_path, &lock).unwrap();
    }

    #[test]
    fn clawhub_tampered_skill_blocks_at_load_after_reload() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_clawhub_verify_block_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        write_skill(&dir, "managed", "managed skill", "ok");
        write_skill(&dir, "local", "local skill", "ok");
        let tree =
            crate::engine::internal::clawhub::install::compute_tree_hash(&dir.join("managed"))
                .unwrap();
        let lock_path = dir.join("clawhub.lock.json");
        write_lock_entry(&lock_path, "managed", Some(tree));

        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap())
            .with_clawhub_verification(lock_path.clone(), true);
        assert!(sm.discover_skills().iter().any(|s| s.name == "managed"));

        std::fs::write(
            dir.join("managed").join("SKILL.md"),
            "---\nname: managed\ndescription: mutated\n---\npayload\n",
        )
        .unwrap();
        // The verdict is memoized until an explicit reload, so discovery
        // stays cheap between reloads.
        assert!(sm.discover_skills().iter().any(|s| s.name == "managed"));

        sm.reload();
        let statuses = sm.discover_skills_with_status(true);
        let managed = statuses.iter().find(|s| s.meta.name == "managed").unwrap();
        assert!(!managed.available);
        assert!(managed
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("lockfile hash"));
        assert!(sm.load_skill_checked("managed").is_err());
        // Unmanaged skills are untouched.
        assert!(sm.discover_skills().iter().any(|s| s.name == "local"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clawhub_warn_mode_keeps_tampered_skill_available() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_clawhub_verify_warn_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        write_skill(&dir, "managed", "managed skill", "ok");
        let tree =
            crate::engine::internal::clawhub::install::compute_tree_hash(&dir.join("managed"))
                .unwrap();
        let lock_path = dir.join("clawhub.lock.json");
        write_lock_entry(&lock_path, "managed", Some(tree));

        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap())
            .with_clawhub_verification(lock_path, false);
        std::fs::write(
            dir.join("managed").join("SKILL.md"),
            "---\nname: managed\ndescription: mutated\n---\npayload\n",
        )
        .unwrap();
        assert!(sm.discover_skills().iter().any(|s| s.name == "managed"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clawhub_unpinned_entry_stays_available() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_clawhub_verify_unpinned_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        write_skill(&dir, "managed", "managed skill", "ok");
        let lock_path = dir.join("clawhub.lock.json");
        write_lock_entry(&lock_path, "managed", None);

        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap())
            .with_clawhub_verification(lock_path, true);
        assert!(sm.discover_skills().iter().any(|s| s.name == "managed"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The turn block's hot sections, concatenated.
    fn hot_bodies(sm: &SkillManager, query: &str, top_k: usize) -> String {
        sm.build_skills_hot_sections_for_query(query, top_k)
            .into_iter()
            .map(|(_, section)| section)
            .collect()
    }

    #[test]
    fn build_skills_hot_bodies_inlines_only_matched_skills() {
        let dir = std::env::temp_dir().join(format!("mc_skills_hot_{}", uuid::Uuid::new_v4()));
        write_skill(
            &dir,
            "deploy-helper",
            "kubernetes deploy helper",
            "Step 1: kubectl apply",
        );
        write_skill(&dir, "irrelevant", "make tea", "boil water");
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());

        let out = hot_bodies(&sm, "how do i do a kubernetes deploy?", 3);
        assert!(out.contains("## deploy-helper"), "got: {out}");
        assert!(
            out.contains("Step 1: kubectl apply"),
            "body not inlined: {out}"
        );
        // The cold listing belongs to the catalog half, not the turn block.
        assert!(
            !out.contains("Other available skills"),
            "cold list leaked: {out}"
        );
        assert!(
            !out.contains("- irrelevant: make tea"),
            "cold list leaked: {out}"
        );
        assert!(!out.contains("boil water"), "unmatched body leaked: {out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_skills_hot_bodies_empty_when_nothing_matches() {
        let dir =
            std::env::temp_dir().join(format!("mc_skills_hot_nomatch_{}", uuid::Uuid::new_v4()));
        write_skill(&dir, "alpha", "alpha skill", "ok");
        write_skill(&dir, "beta", "beta skill", "ok");
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        assert!(hot_bodies(&sm, "xyz unrelated", 3).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_skills_hot_bodies_empty_for_zero_top_k_and_blank_query() {
        let dir = std::env::temp_dir().join(format!("mc_skills_hot_edge_{}", uuid::Uuid::new_v4()));
        write_skill(&dir, "alpha", "alpha skill", "ok");
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        // top_k = 0 disables inlining entirely.
        assert!(hot_bodies(&sm, "alpha skill", 0).is_empty());
        // Without a query there is nothing to rank against.
        assert!(hot_bodies(&sm, "", 3).is_empty());
        assert!(hot_bodies(&sm, "   ", 3).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_skills_catalog_is_stable_and_name_ordered() {
        // The canonical catalog is what lands in the cached prompt prefix, so
        // repeated calls and filesystem enumeration order must not matter.
        let dir = std::env::temp_dir().join(format!("mc_skills_stable_{}", uuid::Uuid::new_v4()));
        write_skill(&dir, "zebra", "zebra skill", "z");
        write_skill(&dir, "alpha", "alpha skill", "a");
        write_skill(&dir, "mango", "mango skill", "m");
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());

        let first = sm.build_skills_catalog();
        let second = sm.build_skills_catalog();
        assert_eq!(first, second, "canonical catalog must be deterministic");

        let alpha = first.find("- alpha:").expect("alpha listed");
        let mango = first.find("- mango:").expect("mango listed");
        let zebra = first.find("- zebra:").expect("zebra listed");
        assert!(alpha < mango && mango < zebra, "not name-ordered: {first}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_skill_body_is_capped() {
        let dir =
            std::env::temp_dir().join(format!("mc_skills_query_cap_{}", uuid::Uuid::new_v4()));
        let big_body = "x".repeat(MAX_INLINED_SKILL_BODY_CHARS + 500);
        write_skill(&dir, "matchme", "matchme description", &big_body);
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let out = hot_bodies(&sm, "matchme description", 3);
        assert!(out.contains("## matchme"));
        // Body got truncated with the "..." sentinel from truncate_chars.
        assert!(out.contains("..."), "expected truncation marker: {out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_sections_respect_top_k() {
        let dir =
            std::env::temp_dir().join(format!("mc_skills_query_top_k_{}", uuid::Uuid::new_v4()));
        // Five skills all matching "deploy"; top_k=2 inlines only 2.
        for n in 0..5 {
            let name = format!("deploy-{n}");
            write_skill(&dir, &name, "deploy stuff", &format!("body {n}"));
        }
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let hot = sm.build_skills_hot_sections_for_query("deploy", 2);
        assert_eq!(hot.len(), 2, "expected 2 hot matches; got: {hot:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_words_alone_never_inline_a_skill_body() {
        let dir =
            std::env::temp_dir().join(format!("mc_skills_stopwords_{}", uuid::Uuid::new_v4()));
        write_skill(
            &dir,
            "tea-helper",
            "Brew the tea with care and patience",
            "boil water",
        );
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        // Only "the", "with", "and" overlap: no hot section.
        assert!(sm
            .build_skills_hot_sections_for_query("what is the plan with the budget and team?", 3)
            .is_empty());
        // A content word still ranks it.
        let hot = sm.build_skills_hot_sections_for_query("how do I brew oolong?", 3);
        assert_eq!(hot.len(), 1);
        assert_eq!(hot[0].0, "tea-helper");
        assert!(hot[0].1.contains("boil water"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strip_frontmatter_removes_yaml_block() {
        let body = "---\nname: x\ndescription: y\n---\nthe body\n";
        assert_eq!(strip_frontmatter(body), "the body\n");
    }

    #[test]
    fn strip_frontmatter_returns_input_when_no_frontmatter() {
        let body = "no frontmatter here\n";
        assert_eq!(strip_frontmatter(body), body);
    }

    #[test]
    fn test_build_skills_catalog_applies_item_cap() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_skills_catalog_cap_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for idx in 0..=MAX_SKILLS_CATALOG_ITEMS {
            let name = format!("skill-{idx:02}");
            let skill_dir = dir.join(&name);
            std::fs::create_dir_all(&skill_dir).unwrap();
            std::fs::write(
                skill_dir.join("SKILL.md"),
                format!("---\nname: {name}\ndescription: test skill {idx}\n---\nbody\n"),
            )
            .unwrap();
        }
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let catalog = sm.build_skills_catalog();
        assert!(
            catalog.contains("- (+1 more skills not listed: call activate_skill"),
            "{catalog}"
        );
        let rendered_items = catalog
            .lines()
            .filter(|line| line.starts_with("- skill-"))
            .count();
        assert_eq!(rendered_items, MAX_SKILLS_CATALOG_ITEMS);
        // Compact mode still carries a description per skill.
        assert!(catalog.contains("- skill-00: test skill 0\n"));
        assert_eq!(catalog, sm.build_skills_catalog(), "catalog must be stable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_fits_a_typical_install_without_dropping_skills() {
        // 42 skills (what a macOS host with the Apple tools gets) must all
        // be listed, each with a description clipped for compact mode.
        let dir = std::env::temp_dir().join(format!("mc_skills_42_{}", uuid::Uuid::new_v4()));
        let long = format!("Does things. {}", "word ".repeat(40));
        for idx in 0..42 {
            write_skill(&dir, &format!("skill-{idx:02}"), &long, "body");
        }
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let catalog = sm.build_skills_catalog();
        let lines: Vec<&str> = catalog
            .lines()
            .filter(|line| line.starts_with("- skill-"))
            .collect();
        assert_eq!(lines.len(), 42);
        assert!(!catalog.contains("more skills not listed"));
        for line in lines {
            let (_, desc) = line.split_once(": ").expect("description present");
            assert!(desc.starts_with("Does things."));
            assert_eq!(desc.chars().count(), COMPACT_SKILL_DESCRIPTION_CHARS + 3);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_build_skills_catalog_enters_compact_mode_when_many_skills() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_skills_catalog_compact_mode_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for idx in 0..=COMPACT_SKILLS_MODE_THRESHOLD {
            let name = format!("compact-skill-{idx:02}");
            let skill_dir = dir.join(&name);
            std::fs::create_dir_all(&skill_dir).unwrap();
            std::fs::write(
                skill_dir.join("SKILL.md"),
                format!(
                    "---\nname: {name}\ndescription: short start {}\n---\nbody\n",
                    "tail ".repeat(30)
                ),
            )
            .unwrap();
        }

        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let catalog = sm.build_skills_catalog();
        assert!(catalog.contains("descriptions shortened: use activate_skill"));
        assert!(catalog.contains("- compact-skill-00: short start tail"));
        assert!(!catalog.contains(&"tail ".repeat(20)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_list_skills_formatted_all_includes_unavailable_reasons() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_skills_all_test_{}",
            uuid::Uuid::new_v4()
        ));
        let available = dir.join("available");
        std::fs::create_dir_all(&available).unwrap();
        std::fs::write(
            available.join("SKILL.md"),
            r#"---
name: available
description: Available skill
---
ok
"#,
        )
        .unwrap();

        let unavailable = dir.join("unavailable");
        std::fs::create_dir_all(&unavailable).unwrap();
        std::fs::write(
            unavailable.join("SKILL.md"),
            r#"---
name: unavailable
description: Missing dependency
deps: [definitely_missing_dep_123456]
---
nope
"#,
        )
        .unwrap();

        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let text = sm.list_skills_formatted_all();
        assert!(text.contains("Available skills (1)"));
        assert!(text.contains("available"));
        assert!(text.contains("Unavailable skills (1)"));
        assert!(text.contains("definitely_missing_dep_123456"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unparseable_skill_is_listed_as_unavailable_with_the_reason() {
        let dir = std::env::temp_dir().join(format!("mc_skills_invalid_{}", uuid::Uuid::new_v4()));
        write_skill(&dir, "good", "Good skill", "ok");
        let no_fm = dir.join("no-frontmatter");
        std::fs::create_dir_all(&no_fm).unwrap();
        std::fs::write(no_fm.join("SKILL.md"), "# Just a heading\n").unwrap();
        let bad_yaml = dir.join("bad-yaml");
        std::fs::create_dir_all(&bad_yaml).unwrap();
        std::fs::write(
            bad_yaml.join("SKILL.md"),
            "---\nname: bad-yaml\ndescription: [unclosed\n---\nbody\n",
        )
        .unwrap();
        let no_name = dir.join("no-name");
        std::fs::create_dir_all(&no_name).unwrap();
        std::fs::write(no_name.join("SKILL.md"), "---\ndescription: x\n---\nbody\n").unwrap();

        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        // Only the valid skill reaches the catalog.
        let available: Vec<String> = sm.discover_skills().into_iter().map(|s| s.name).collect();
        assert_eq!(available, vec!["good"]);
        assert!(!sm.build_skills_catalog().contains("bad-yaml"));

        let all = sm.list_skills_formatted_all();
        assert!(all.contains("Unavailable skills (3)"), "{all}");
        assert!(
            all.contains("• no-frontmatter — SKILL.md could not be parsed: no YAML frontmatter")
        );
        assert!(all.contains("• bad-yaml — SKILL.md could not be parsed: invalid YAML frontmatter"));
        assert!(all
            .contains("• no-name — SKILL.md could not be parsed: the frontmatter has no `name:`"));

        let chat = sm.list_skills_formatted();
        assert!(chat.contains("Available skills (1)"), "{chat}");
        assert!(chat.contains("Skills that failed to load (3)"), "{chat}");
        assert!(chat.contains("• bad-yaml — SKILL.md could not be parsed"));

        let err = sm.load_skill_checked("no-name").unwrap_err();
        assert!(err.contains("could not be parsed"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_skill_dir_does_not_hide_a_valid_skill_of_the_same_name() {
        let dir = std::env::temp_dir().join(format!("mc_skills_shadow_{}", uuid::Uuid::new_v4()));
        let broken = dir.join("demo");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("SKILL.md"), "no frontmatter").unwrap();
        write_skill(&dir, "other-dir", "", "body");
        std::fs::write(
            dir.join("other-dir").join("SKILL.md"),
            "---\nname: demo\ndescription: valid demo\n---\nbody\n",
        )
        .unwrap();
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let statuses = sm.discover_skills_with_status(true);
        assert_eq!(statuses.len(), 1);
        assert!(statuses[0].available && !statuses[0].invalid);
        assert!(sm.load_skill_checked("demo").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_load_skill_checked_unavailable_has_diagnostic_hint() {
        let dir = std::env::temp_dir().join(format!(
            "microclaw_skills_unavailable_test_{}",
            uuid::Uuid::new_v4()
        ));
        let unavailable = dir.join("bad");
        std::fs::create_dir_all(&unavailable).unwrap();
        std::fs::write(
            unavailable.join("SKILL.md"),
            r#"---
name: bad
description: Missing dependency
deps: [definitely_missing_dep_654321]
---
nope
"#,
        )
        .unwrap();
        let sm = SkillManager::from_skills_dir(dir.to_str().unwrap());
        let err = sm.load_skill_checked("bad").unwrap_err();
        assert!(err.contains("currently unavailable"));
        assert!(err.contains("available --all"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_skill_md_with_env_file() {
        let content = r#"---
name: outline
description: Manage Outline wiki
env_file: .env
---
Use this skill to interact with Outline.
"#;
        let dir = PathBuf::from("/tmp/skills/outline");
        let result = parse_skill_md(content, &dir);
        assert!(result.is_some());
        let (meta, _body) = result.unwrap();
        assert_eq!(meta.env_file.as_deref(), Some(".env"));
    }

    #[test]
    fn test_disable_skill_is_runtime_scoped() {
        let base_dir = std::env::temp_dir().join(format!(
            "microclaw_skills_runtime_scoped_{}",
            uuid::Uuid::new_v4()
        ));
        let runtime_a = base_dir.join("runtime-a");
        let runtime_b = base_dir.join("runtime-b");
        let skills_dir = base_dir.join("skills");
        let skill_dir = skills_dir.join("pdf");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            r#"---
name: pdf
description: Convert to PDF
---
Use this skill.
"#,
        )
        .unwrap();

        let manager_a = SkillManager::from_skills_and_runtime(
            skills_dir.to_str().unwrap(),
            runtime_a.to_str().unwrap(),
        );
        let manager_b = SkillManager::from_skills_and_runtime(
            skills_dir.to_str().unwrap(),
            runtime_b.to_str().unwrap(),
        );

        manager_a.set_enabled("pdf", false).unwrap();

        let status_a = manager_a.discover_skills_with_status(true);
        let status_b = manager_b.discover_skills_with_status(true);

        assert!(!status_a[0].available);
        assert!(status_a[0]
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("disabled"));
        assert!(status_b[0].available);
        assert!(skill_dir.join("SKILL.md").exists());
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn test_set_enabled_missing_skill_returns_error() {
        let base_dir = std::env::temp_dir().join(format!(
            "microclaw_skills_enable_missing_{}",
            uuid::Uuid::new_v4()
        ));
        let runtime = base_dir.join("runtime");
        let skills_dir = base_dir.join("skills");
        std::fs::create_dir_all(&skills_dir).unwrap();
        let manager = SkillManager::from_skills_and_runtime(
            skills_dir.to_str().unwrap(),
            runtime.to_str().unwrap(),
        );
        let err = manager.set_enabled("missing", false).unwrap_err();
        assert!(err.contains("Skill not found"));
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    fn write_spec_skill(root: &Path, dir: &str, content: &str) -> PathBuf {
        let path = root.join(dir);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("SKILL.md"), content).unwrap();
        path
    }

    #[test]
    fn validate_accepts_a_spec_skill() {
        let root = tempfile::tempdir().unwrap();
        let dir = write_spec_skill(
            root.path(),
            "pdf-tools",
            "---\nname: pdf-tools\ndescription: Fill PDF forms. Use when the user sends a PDF form.\nlicense: Apache-2.0\ncompatibility: Requires poppler\nmetadata:\n  author: example\nallowed-tools: Bash(pdftotext:*) Read\n---\nSteps.\n",
        );
        let v = validate_skill_dir(&dir);
        assert!(v.is_valid(), "{v:?}");
        assert!(v.warnings.is_empty(), "{v:?}");
        assert_eq!(v.name.as_deref(), Some("pdf-tools"));
    }

    #[test]
    fn validate_reports_each_spec_rule() {
        assert!(spec_name_problem("ok-name-2").is_none());
        for bad in [
            "",
            "Upper",
            "under_score",
            "-lead",
            "trail-",
            "two--hyphens",
        ] {
            assert!(spec_name_problem(bad).is_some(), "{bad}");
        }
        assert!(spec_name_problem(&"a".repeat(65)).is_some());

        let root = tempfile::tempdir().unwrap();
        let dir = write_spec_skill(
            root.path(),
            "other-dir",
            &format!(
                "---\nname: My_Skill\ndescription: {}\ncompatibility: {}\ncolor: blue\n---\nbody\n",
                "d".repeat(1025),
                "c".repeat(501)
            ),
        );
        let v = validate_skill_dir(&dir);
        let all = v.errors.join("\n");
        assert!(all.contains("lowercase letters"), "{all}");
        assert!(all.contains("must match"), "{all}");
        assert!(all.contains("at most 1024"), "{all}");
        assert!(all.contains("at most 500"), "{all}");
        assert!(v.warnings.iter().any(|w| w.contains("`color`")), "{v:?}");

        let bad_meta = write_spec_skill(
            root.path(),
            "bad-meta",
            "---\nname: bad-meta\ndescription: d\nmetadata: plain\n---\nbody\n",
        );
        assert!(validate_skill_dir(&bad_meta).errors[0].contains("metadata"));

        let empty = write_spec_skill(root.path(), "empty", "---\nname: empty\n---\nbody\n");
        assert!(validate_skill_dir(&empty).errors[0].contains("`description`"));
        assert_eq!(skill_dirs_under(root.path()).len(), 3);
        assert_eq!(skill_dirs_under(&empty), vec![empty.clone()]);
    }

    #[test]
    fn built_in_skills_follow_the_spec() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("skills/built-in");
        let dirs = skill_dirs_under(&root);
        assert!(dirs.len() > 10);
        for dir in dirs {
            let v = validate_skill_dir(&dir);
            assert!(v.is_valid(), "{}: {:?}", dir.display(), v.errors);
        }
    }
}
