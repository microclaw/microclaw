//! Local OS sandbox for shell commands (`sandbox.backend: local`).
//!
//! Commands run on the host, confined by the operating system instead of a
//! container:
//!
//! - **Linux**: [bubblewrap](https://github.com/containers/bubblewrap)
//!   (`bwrap`). The whole filesystem is mounted read-only, the workspace,
//!   the temp directory and the writable roots are bound read-write,
//!   credential directories are replaced by empty tmpfs mounts, and the
//!   network namespace is unshared when network access is off.
//! - **macOS**: Seatbelt (`sandbox-exec`) with a generated profile: reads
//!   are allowed except for credential directories; writes only under the
//!   workspace, the temp directories and the writable roots; network access
//!   is denied when off.
//!
//! The process keeps the caller's user and toolchains, so builds and tests
//! behave as they do outside the sandbox. What it cannot do is change files
//! outside the allowed roots, read SSH/cloud/package-registry credentials or
//! MicroClaw's own data directory, inherit credential-like environment
//! variables (API keys, tokens, `MICROCLAW_*`; see
//! [`EnvFilter`](crate::engine::internal::tool_runtime::command_runner::EnvFilter)),
//! or (when network is off) reach the network, DNS included.
//!
//! A hidden directory that contains the workspace (the default layout puts
//! the working directory at `~/.microclaw/working_dir`) stays hidden: only
//! the path down to the workspace can be looked up, and the workspace itself
//! is usable. The Landlock fallback cannot hide anything.
//!
//! On Windows the same policy can be enforced by MXC, a separate opt-in
//! (`sandbox.backend: mxc`, see [`mxc`]); [`detect`] never returns it.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use std::sync::Arc;

use crate::engine::internal::tool_runtime::command_runner::{CommandSpec, EnvFilter};
use crate::engine::internal::tool_runtime::mxc;

/// The OS mechanism a [`LocalPolicy`] is enforced with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSandboxKind {
    Bubblewrap,
    Seatbelt,
    /// Linux fallback without bubblewrap: write confinement (and TCP
    /// blocking on newer kernels) through Landlock; cannot hide directories.
    Landlock,
    /// Windows, only with `sandbox.backend: mxc`.
    Mxc,
}

impl LocalSandboxKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Bubblewrap => "bubblewrap",
            Self::Seatbelt => "seatbelt",
            Self::Landlock => "landlock",
            Self::Mxc => "mxc",
        }
    }

    /// Whether this mechanism hides the credential directories.
    pub fn hides_credentials(self) -> bool {
        !matches!(self, Self::Landlock)
    }
}

const SEATBELT: &str = "/usr/bin/sandbox-exec";

/// Home-relative directories and files a sandboxed command can never read.
/// Files inside a writable tool cache (`.cargo/credentials.toml`) are hidden
/// on their own; the rest of the cache stays writable.
const HIDDEN_HOME_DIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".config/gh",
    ".config/hub",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".gem/credentials",
    ".terraform.d/credentials.tfrc.json",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    "Library/Keychains",
    ".microclaw",
    // Retired MicroClaw Code home; still hidden to protect leftover installs.
    ".mccode",
];

/// The same for the places Windows programs use; applied on Windows only.
const WINDOWS_HIDDEN_HOME_DIRS: &[&str] = &[
    "_netrc",
    "AppData/Roaming/gcloud",
    "AppData/Roaming/GitHub CLI",
    "AppData/Roaming/gnupg",
    "AppData/Roaming/Microsoft/Credentials",
    "AppData/Local/Microsoft/Credentials",
];

/// Home-relative tool caches commands may write (package downloads, build
/// caches), so builds and tests keep working.
const DEFAULT_WRITABLE_HOME_DIRS: &[&str] = &[
    ".cache",
    ".cargo",
    ".rustup",
    ".npm",
    ".pnpm-store",
    ".yarn",
    ".bun",
    ".gradle",
    ".m2",
    "go",
    "Library/Caches",
];

/// The same for Windows; applied on Windows only.
const WINDOWS_WRITABLE_HOME_DIRS: &[&str] = &[
    "AppData/Local/npm-cache",
    "AppData/Local/pip",
    "AppData/Local/go-build",
];

/// Which mechanism is available on this machine, probed once. On Linux the
/// probe runs `bwrap` for real, because user namespaces can be disabled
/// (some containers, hardened kernels); without it, Landlock is used when the
/// kernel supports it. `MICROCLAW_LOCAL_SANDBOX=bubblewrap|landlock|none`
/// overrides the choice.
pub fn detect() -> Option<LocalSandboxKind> {
    static DETECTED: OnceLock<Option<LocalSandboxKind>> = OnceLock::new();
    *DETECTED.get_or_init(|| {
        let forced = std::env::var("MICROCLAW_LOCAL_SANDBOX").ok();
        match forced.as_deref().map(str::trim) {
            Some("none") | Some("off") => return None,
            Some("landlock") => {
                return crate::engine::internal::tool_runtime::landlock::abi()
                    .map(|_| LocalSandboxKind::Landlock)
            }
            _ => {}
        }
        if cfg!(target_os = "macos") {
            Path::new(SEATBELT)
                .exists()
                .then_some(LocalSandboxKind::Seatbelt)
        } else if cfg!(target_os = "linux") {
            let works = crate::engine::internal::tool_runtime::sandbox::probe_succeeds(
                std::process::Command::new("bwrap").args([
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--unshare-net",
                    "--die-with-parent",
                    "--",
                    "true",
                ]),
                crate::engine::internal::tool_runtime::sandbox::PROBE_TIMEOUT,
            );
            if works {
                Some(LocalSandboxKind::Bubblewrap)
            } else {
                crate::engine::internal::tool_runtime::landlock::abi()
                    .map(|_| LocalSandboxKind::Landlock)
            }
        } else {
            None
        }
    })
}

/// What a sandboxed command may touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPolicy {
    /// Writable (the repository / chat working directory).
    pub workspace: PathBuf,
    /// Additional writable directories (existing ones only are applied).
    pub writable_roots: Vec<PathBuf>,
    /// Allow network access.
    pub network: bool,
    /// Directories that are hidden (unreadable).
    pub hidden: Vec<PathBuf>,
    /// Credential-like variable names that are passed through anyway
    /// (`sandbox.credential_env_allowlist`).
    pub env_allowlist: Vec<String>,
}

fn canonical(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

fn home_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        return std::env::home_dir();
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

impl LocalPolicy {
    /// The default policy for a workspace: write the workspace, the temp
    /// directory and the usual tool caches; hide credential directories.
    pub fn for_workspace(workspace: &Path, extra_writable: &[PathBuf], network: bool) -> Self {
        let home = home_dir();
        let mut writable_roots = vec![std::env::temp_dir()];
        if cfg!(target_os = "macos") {
            writable_roots.push(PathBuf::from("/private/tmp"));
            writable_roots.push(PathBuf::from("/private/var/folders"));
        } else if cfg!(unix) {
            writable_roots.push(PathBuf::from("/tmp"));
        }
        let mut hidden = Vec::new();
        if let Some(home) = &home {
            writable_roots.extend(DEFAULT_WRITABLE_HOME_DIRS.iter().map(|d| home.join(d)));
            hidden.extend(HIDDEN_HOME_DIRS.iter().map(|d| home.join(d)));
            if cfg!(windows) {
                writable_roots.extend(WINDOWS_WRITABLE_HOME_DIRS.iter().map(|d| home.join(d)));
                hidden.extend(WINDOWS_HIDDEN_HOME_DIRS.iter().map(|d| home.join(d)));
            }
        }
        writable_roots.extend(extra_writable.iter().cloned());
        Self {
            workspace: workspace.to_path_buf(),
            writable_roots,
            network,
            hidden,
            env_allowlist: Vec::new(),
        }
    }

    /// Pass these credential-like variables through to commands.
    pub fn with_env_allowlist(mut self, allowlist: &[String]) -> Self {
        self.env_allowlist = allowlist.to_vec();
        self
    }

    /// Canonical workspace and existing writable roots, deduplicated; hidden
    /// paths that exist. A hidden path may contain the workspace: the
    /// mechanisms hide it and then expose the workspace again.
    pub(super) fn resolved(&self) -> (PathBuf, Vec<PathBuf>, Vec<PathBuf>) {
        let workspace = canonical(&self.workspace).unwrap_or_else(|| self.workspace.clone());
        let mut writable: Vec<PathBuf> = Vec::new();
        for root in &self.writable_roots {
            let Some(root) = canonical(root) else {
                continue;
            };
            if root.parent().is_none()
                || writable.iter().any(|w| root.starts_with(w))
                || root.starts_with(&workspace)
            {
                continue;
            }
            writable.retain(|w| !w.starts_with(&root));
            writable.push(root);
        }
        let hidden = self.hidden.iter().filter_map(|p| canonical(p)).collect();
        (workspace, writable, hidden)
    }
}

/// Wrap `spec` so it runs under `kind` with `policy`, starting in `cwd`.
pub fn wrap(
    kind: LocalSandboxKind,
    policy: &LocalPolicy,
    spec: &CommandSpec,
    cwd: &Path,
) -> CommandSpec {
    let mut wrapped = match kind {
        LocalSandboxKind::Bubblewrap => bubblewrap(policy, spec, cwd),
        LocalSandboxKind::Seatbelt => seatbelt(policy, spec),
        LocalSandboxKind::Landlock => landlock(policy, spec),
        LocalSandboxKind::Mxc => mxc::wrap(policy, spec, cwd),
    };
    wrapped.env_filter = Some(Arc::new(EnvFilter::new(&policy.env_allowlist)));
    wrapped
}

/// Hidden paths that contain the workspace (the workspace is exposed again
/// inside them).
fn hidden_around_workspace<'a>(workspace: &Path, hidden: &'a [PathBuf]) -> Vec<&'a PathBuf> {
    hidden
        .iter()
        .filter(|dir| workspace.starts_with(dir))
        .collect()
}

fn landlock(policy: &LocalPolicy, spec: &CommandSpec) -> CommandSpec {
    let (workspace, writable, _) = policy.resolved();
    let mut roots = writable;
    roots.push(workspace);
    match crate::engine::internal::tool_runtime::landlock::Ruleset::new(&roots, policy.network) {
        Ok(rules) => CommandSpec {
            program: spec.program.clone(),
            args: spec.args.clone(),
            landlock: Some(Arc::new(rules)),
            mxc: None,
            env_filter: None,
        },
        // Never run unconfined when the sandbox was requested.
        Err(e) => CommandSpec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                format!(
                    "echo 'microclaw: could not set up the Landlock sandbox: {e}' >&2; exit 126"
                ),
            ],
            landlock: None,
            mxc: None,
            env_filter: None,
        },
    }
}

fn bubblewrap(policy: &LocalPolicy, spec: &CommandSpec, cwd: &Path) -> CommandSpec {
    let (workspace, writable, hidden) = policy.resolved();
    let path = |p: &Path| p.to_string_lossy().into_owned();
    let mut args: Vec<String> = vec![
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
    ];
    for root in writable.iter().chain(std::iter::once(&workspace)) {
        args.extend(["--bind".into(), path(root), path(root)]);
    }
    for dir in &hidden {
        if dir.is_dir() {
            args.extend(["--tmpfs".into(), path(dir)]);
        } else {
            args.extend(["--ro-bind".into(), "/dev/null".into(), path(dir)]);
        }
    }
    // A hidden directory that contains the workspace is now an empty tmpfs;
    // bind the workspace back into it (bwrap creates the path down to it).
    if !hidden_around_workspace(&workspace, &hidden).is_empty() {
        args.extend(["--bind".into(), path(&workspace), path(&workspace)]);
    }
    if !policy.network {
        args.push("--unshare-net".into());
    }
    args.extend([
        "--die-with-parent".into(),
        "--new-session".into(),
        "--chdir".into(),
        path(cwd),
        "--".into(),
        spec.program.clone(),
    ]);
    args.extend(spec.args.iter().cloned());
    CommandSpec {
        program: "bwrap".into(),
        args,
        landlock: None,
        mxc: None,
        env_filter: None,
    }
}

/// Quote a path for a Seatbelt profile string literal.
fn sbpl_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for c in raw.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The Seatbelt profile for `policy` (later rules win in SBPL).
pub fn seatbelt_profile(policy: &LocalPolicy) -> String {
    let (workspace, writable, hidden) = policy.resolved();
    let mut profile = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow process-info*)\n\
         (allow signal (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow mach-lookup)\n\
         (allow ipc-posix-shm*)\n\
         (allow ipc-posix-sem)\n\
         (allow iokit-open)\n\
         (allow pseudo-tty)\n\
         (allow file-ioctl)\n\
         (allow file-read*)\n\
         (allow file-write-data (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/tty\") (regex #\"^/dev/fd/\"))\n",
    );
    profile.push_str("(allow file-write*");
    for root in writable.iter().chain(std::iter::once(&workspace)) {
        profile.push_str(&format!(" (subpath {})", sbpl_string(root)));
    }
    profile.push_str(")\n");
    if !hidden.is_empty() {
        profile.push_str("(deny file-read* file-write*");
        for dir in &hidden {
            profile.push_str(&format!(" (subpath {})", sbpl_string(dir)));
        }
        profile.push_str(")\n");
    }
    // A hidden directory that contains the workspace: its other entries stay
    // denied (and it cannot be listed); the directories down to the
    // workspace can be looked up, and the workspace is usable again.
    let around = hidden_around_workspace(&workspace, &hidden);
    let mut lookup: Vec<&Path> = Vec::new();
    for dir in &around {
        let mut cur = workspace.parent();
        while let Some(p) = cur.filter(|p| p.starts_with(dir)) {
            if !lookup.contains(&p) {
                lookup.push(p);
            }
            cur = p.parent();
        }
    }
    if !around.is_empty() {
        if !lookup.is_empty() {
            profile.push_str("(allow file-read-metadata");
            for p in &lookup {
                profile.push_str(&format!(" (literal {})", sbpl_string(p)));
            }
            profile.push_str(")\n");
        }
        profile.push_str(&format!(
            "(allow file-read* file-write* (subpath {}))\n",
            sbpl_string(&workspace)
        ));
    }
    if policy.network {
        profile.push_str("(allow network*)\n(allow system-socket)\n");
    } else {
        // Local sockets only, and not the system resolver: name lookups go
        // through mDNSResponder (mach service or its unix socket), which
        // would answer DNS queries on the command's behalf.
        profile.push_str(
            "(allow network* (local unix))\n\
             (deny network-outbound (literal \"/private/var/run/mDNSResponder\"))\n\
             (deny mach-lookup (global-name \"com.apple.dnssd.service\") (global-name \"com.apple.mDNSResponder\"))\n",
        );
    }
    profile
}

fn seatbelt(policy: &LocalPolicy, spec: &CommandSpec) -> CommandSpec {
    let mut args = vec![
        "-p".to_string(),
        seatbelt_profile(policy),
        spec.program.clone(),
    ];
    args.extend(spec.args.iter().cloned());
    CommandSpec {
        program: SEATBELT.into(),
        args,
        landlock: None,
        mxc: None,
        env_filter: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::tool_runtime::command_runner::{build_command, shell_command};

    fn policy(workspace: &Path, network: bool) -> LocalPolicy {
        LocalPolicy {
            workspace: workspace.to_path_buf(),
            writable_roots: vec![std::env::temp_dir()],
            network,
            hidden: Vec::new(),
            env_allowlist: Vec::new(),
        }
    }

    #[test]
    fn bubblewrap_arguments_bind_the_workspace_and_drop_the_network() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let secret = dir.path().join("secret");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        let mut p = policy(&ws, false);
        p.hidden = vec![secret.clone(), dir.path().join("missing")];
        let spec = bubblewrap(&p, &shell_command("ls"), &ws);
        let args = spec.args.join(" ");
        let ws = std::fs::canonicalize(&ws).unwrap();
        let secret = std::fs::canonicalize(&secret).unwrap();
        assert_eq!(spec.program, "bwrap");
        assert!(args.starts_with("--ro-bind / /"), "{args}");
        assert!(args.contains(&format!("--bind {} {}", ws.display(), ws.display())));
        assert!(args.contains(&format!("--tmpfs {}", secret.display())));
        assert!(!args.contains("missing"));
        assert!(args.contains("--unshare-net"));
        assert!(!bubblewrap(&policy(&ws, true), &shell_command("ls"), &ws)
            .args
            .contains(&"--unshare-net".to_string()));
    }

    #[test]
    fn seatbelt_profile_limits_writes_and_hides_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws \"q\"");
        std::fs::create_dir_all(&ws).unwrap();
        let secret = dir.path().join(".ssh");
        std::fs::create_dir_all(&secret).unwrap();
        let mut p = policy(&ws, false);
        p.hidden = vec![secret];
        let profile = seatbelt_profile(&p);
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(allow file-write* "));
        assert!(profile.contains("ws \\\"q\\\""), "{profile}");
        assert!(profile.contains("(deny file-read* file-write* (subpath"));
        assert!(profile.contains("(allow network* (local unix))"));
        assert!(seatbelt_profile(&policy(&ws, true)).contains("(allow network*)\n"));
    }

    #[test]
    fn a_hidden_directory_around_the_workspace_stays_hidden() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("a/b/ws");
        std::fs::create_dir_all(&ws).unwrap();
        let mut p = policy(&ws, true);
        p.hidden = vec![dir.path().join("a")];
        let (ws, _, hidden) = p.resolved();
        let a = std::fs::canonicalize(dir.path().join("a")).unwrap();
        assert_eq!(hidden, vec![a.clone()]);

        // Seatbelt: deny the directory, allow lookups down to the workspace,
        // then the workspace itself.
        let profile = seatbelt_profile(&p);
        let deny = profile
            .find(&format!(
                "(deny file-read* file-write* (subpath {})",
                sbpl_string(&a)
            ))
            .expect(&profile);
        let lookup = profile
            .find(&format!(
                "(allow file-read-metadata (literal {}) (literal {}))",
                sbpl_string(&a.join("b")),
                sbpl_string(&a)
            ))
            .expect(&profile);
        let reallow = profile
            .find(&format!(
                "(allow file-read* file-write* (subpath {}))",
                sbpl_string(&ws)
            ))
            .expect(&profile);
        assert!(deny < lookup && lookup < reallow, "{profile}");

        // bubblewrap: tmpfs over the directory, then the workspace bound back.
        let args = bubblewrap(&p, &shell_command("ls"), &ws).args.join(" ");
        let tmpfs = args.find(&format!("--tmpfs {}", a.display())).expect(&args);
        let rebind = args
            .rfind(&format!("--bind {} {}", ws.display(), ws.display()))
            .expect(&args);
        assert!(tmpfs < rebind, "{args}");
    }

    #[test]
    fn default_policy_hides_registry_and_cli_credentials() {
        let Some(home) = home_dir() else {
            return;
        };
        let p = LocalPolicy::for_workspace(Path::new("/nonexistent-ws"), &[], false);
        for rel in [
            ".ssh",
            ".microclaw",
            ".config/gh",
            ".npmrc",
            ".pypirc",
            "Library/Keychains",
            ".docker",
            ".netrc",
            ".cargo/credentials.toml",
        ] {
            assert!(p.hidden.contains(&home.join(rel)), "{rel} not hidden");
        }
        // The cargo cache stays writable; only its credentials are hidden.
        assert!(p.writable_roots.contains(&home.join(".cargo")));
    }

    #[test]
    fn windows_locations_are_in_the_policy_on_windows_only() {
        let Some(home) = home_dir() else {
            return;
        };
        let p = LocalPolicy::for_workspace(Path::new("/nonexistent-ws"), &[], false);
        for rel in [
            "_netrc",
            "AppData/Roaming/gcloud",
            "AppData/Roaming/GitHub CLI",
            "AppData/Roaming/gnupg",
            "AppData/Roaming/Microsoft/Credentials",
            "AppData/Local/Microsoft/Credentials",
        ] {
            assert_eq!(p.hidden.contains(&home.join(rel)), cfg!(windows), "{rel}");
        }
        for rel in [
            "AppData/Local/npm-cache",
            "AppData/Local/pip",
            "AppData/Local/go-build",
        ] {
            let writable = p.writable_roots.contains(&home.join(rel));
            assert_eq!(writable, cfg!(windows), "{rel}");
        }
    }

    #[test]
    fn seatbelt_profile_blocks_dns_only_without_network() {
        let dir = tempfile::tempdir().unwrap();
        let off = seatbelt_profile(&policy(dir.path(), false));
        assert!(off.contains("com.apple.dnssd.service"), "{off}");
        assert!(off.contains("/private/var/run/mDNSResponder"), "{off}");
        let on = seatbelt_profile(&policy(dir.path(), true));
        assert!(!on.contains("com.apple.dnssd.service"), "{on}");
    }

    #[test]
    fn wrapped_commands_carry_the_env_filter() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = policy(dir.path(), false);
        p.env_allowlist = vec!["GITHUB_TOKEN".into()];
        let spec = wrap(
            LocalSandboxKind::Bubblewrap,
            &p,
            &shell_command("true"),
            dir.path(),
        );
        let filter = spec.env_filter.as_ref().expect("filter");
        assert!(filter.withholds("OPENAI_API_KEY"));
        assert!(filter.withholds("MICROCLAW_WEB_PASSWORD"));
        assert!(filter.withholds("AWS_SECRET_ACCESS_KEY"));
        assert!(filter.withholds("STRIPE_KEY"));
        assert!(!filter.withholds("github_token"));
        assert!(!filter.withholds("PATH"));
        assert!(!filter.withholds("HOME"));
        assert!(!spec.env_allowed("ANTHROPIC_API_KEY"));
        assert!(spec.env_allowed("LANG"));
        assert!(shell_command("true").env_allowed("ANTHROPIC_API_KEY"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn landlock_wrapping_confines_writes() {
        if crate::engine::internal::tool_runtime::landlock::abi().is_none() {
            eprintln!("Landlock unavailable; skipping");
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let outside = base.path().join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let p = LocalPolicy {
            workspace: ws.clone(),
            writable_roots: Vec::new(),
            network: true,
            hidden: Vec::new(),
            env_allowlist: Vec::new(),
        };
        let script = format!(
            "echo in > inside.txt; echo out > '{}/x.txt'; echo done",
            outside.display()
        );
        let spec = wrap(LocalSandboxKind::Landlock, &p, &shell_command(&script), &ws);
        let output = build_command(&spec, Some(&ws)).output().await.unwrap();
        assert!(ws.join("inside.txt").exists());
        assert!(!outside.join("x.txt").exists());
        assert!(String::from_utf8_lossy(&output.stdout).contains("done"));
    }

    /// Runs only where the OS sandbox actually works (bwrap with user
    /// namespaces, or macOS).
    #[tokio::test]
    async fn sandboxed_commands_can_write_the_workspace_only() {
        let Some(kind) = detect() else {
            eprintln!("no local sandbox on this machine; skipping");
            return;
        };
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let outside = base.path().join("outside");
        let secret = base.path().join("secret");
        for d in [&ws, &outside, &secret] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(secret.join("key"), "hunter2").unwrap();
        let p = LocalPolicy {
            workspace: ws.clone(),
            writable_roots: Vec::new(),
            network: false,
            hidden: vec![secret.clone()],
            env_allowlist: Vec::new(),
        };
        let run = |script: &str| {
            let spec = wrap(kind, &p, &shell_command(script), &ws);
            let mut cmd = build_command(&spec, Some(&ws));
            async move { cmd.output().await.unwrap() }
        };
        let ok = run("echo inside > inside.txt && cat inside.txt").await;
        assert!(
            ok.status.success(),
            "{}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "inside");
        assert!(ws.join("inside.txt").exists());

        let denied = run(&format!("echo x > '{}/escape.txt'", outside.display())).await;
        assert!(!denied.status.success());
        assert!(!outside.join("escape.txt").exists());

        let hidden = run(&format!("cat '{}/key'", secret.display())).await;
        assert!(!String::from_utf8_lossy(&hidden.stdout).contains("hunter2"));
    }

    /// The default layout: the workspace lives inside a hidden directory
    /// (`~/.microclaw/working_dir`). Its siblings (config, database) stay
    /// unreadable; the workspace works.
    #[tokio::test]
    async fn sandboxed_commands_cannot_read_around_a_nested_workspace() {
        let Some(kind) = detect() else {
            eprintln!("no local sandbox on this machine; skipping");
            return;
        };
        if !kind.hides_credentials() {
            eprintln!("{} cannot hide paths; skipping", kind.name());
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let data = base.path().join("data");
        let ws = data.join("working_dir");
        let cargo = base.path().join("cargo");
        for d in [&ws, &data.join("runtime"), &cargo] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(data.join("microclaw.config.yaml"), "api_key: hunter2").unwrap();
        std::fs::write(data.join("runtime/db"), "hunter2").unwrap();
        std::fs::write(cargo.join("credentials.toml"), "hunter2").unwrap();
        let p = LocalPolicy {
            workspace: ws.clone(),
            writable_roots: vec![cargo.clone()],
            network: false,
            hidden: vec![data.clone(), cargo.join("credentials.toml")],
            env_allowlist: Vec::new(),
        };
        let run = |script: String| {
            let spec = wrap(kind, &p, &shell_command(&script), &ws);
            let mut cmd = build_command(&spec, Some(&ws));
            async move { cmd.output().await.unwrap() }
        };
        let ok = run("echo inside > f.txt && cat f.txt && pwd".into()).await;
        assert!(
            ok.status.success(),
            "{}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert!(String::from_utf8_lossy(&ok.stdout).starts_with("inside"));
        for target in [
            data.join("microclaw.config.yaml"),
            data.join("runtime/db"),
            cargo.join("credentials.toml"),
        ] {
            let out = run(format!("cat '{}'", target.display())).await;
            assert!(
                !String::from_utf8_lossy(&out.stdout).contains("hunter2"),
                "{} readable",
                target.display()
            );
        }
        let listing = run(format!("ls '{}'", data.display())).await;
        assert!(
            !String::from_utf8_lossy(&listing.stdout).contains("microclaw.config.yaml"),
            "hidden directory listable"
        );
        // Seatbelt refuses the write; bubblewrap lets it land in the empty
        // tmpfs that hides the directory and is thrown away with the command.
        // Either way nothing reaches the real directory.
        let _ = run(format!("echo x > '{}/new.txt'", data.display())).await;
        assert!(!data.join("new.txt").exists());
        // The rest of the writable cache still works.
        let cache = run(format!("echo x > '{}/registry.txt'", cargo.display())).await;
        assert!(cache.status.success());
    }

    /// Credential-like variables of the parent process are not inherited.
    #[tokio::test]
    async fn sandboxed_commands_do_not_inherit_credentials() {
        let Some(kind) = detect() else {
            eprintln!("no local sandbox on this machine; skipping");
            return;
        };
        let secret = format!("MC_LOCAL_SANDBOX_TEST_{}_API_KEY", std::process::id());
        let allowed = format!("MC_LOCAL_SANDBOX_TEST_{}_TOKEN", std::process::id());
        let plain = format!("MC_LOCAL_SANDBOX_TEST_{}_MODE", std::process::id());
        // Unique names: no other test reads them.
        std::env::set_var(&secret, "leaked123");
        std::env::set_var(&allowed, "allowed456");
        std::env::set_var(&plain, "fast");
        let base = tempfile::tempdir().unwrap();
        let mut p = policy(base.path(), false);
        p.env_allowlist = vec![allowed.clone()];
        let script = format!("echo \"${secret}|${allowed}|${plain}\"");
        let spec = wrap(kind, &p, &shell_command(&script), base.path());
        let out = build_command(&spec, Some(base.path()))
            .output()
            .await
            .unwrap();
        std::env::remove_var(&secret);
        std::env::remove_var(&allowed);
        std::env::remove_var(&plain);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "|allowed456|fast",
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
