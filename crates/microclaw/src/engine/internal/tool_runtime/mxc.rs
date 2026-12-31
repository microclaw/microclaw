//! MXC sandbox for shell commands on Windows (`sandbox.backend: mxc`).
//!
//! [MXC](https://github.com/microsoft/mxc) runs a command in a Windows
//! process container without administrator rights. The user installs it;
//! MicroClaw starts its `wxc-exec.exe` with the same [`LocalPolicy`] as the
//! other OS sandboxes: read-only drives, writable workspace, temp directory,
//! tool caches and writable roots, hidden credential paths, and no network
//! when it is off.
//!
//! It is never picked by `auto`: official MXC builds send required telemetry
//! to Microsoft, so it needs an explicit `backend: mxc`. Once chosen, a
//! command that cannot be confined is refused, whatever `sandbox.mode` (other
//! than `off`) and `sandbox.require_runtime` say.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::json;

use crate::engine::internal::tool_runtime::command_runner::CommandSpec;
use crate::engine::internal::tool_runtime::local_sandbox::LocalPolicy;

const WXC_EXEC: &str = "wxc-exec.exe";
/// The folder of [`WXC_EXEC`] below `MXC_BIN_DIR`.
const ARCH_DIR: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "x64"
};
const BIN_DIR_ENV: &str = "MXC_BIN_DIR";
/// `wxc-exec --config-env` reads its request from this variable, so the
/// command's environment is on no command line and in no file.
const CONFIG_ENV: &str = "MXC_CONFIG_BASE64";
/// Windows' limit for the value of one environment variable.
const MAX_CONFIG_LEN: usize = 32_766;
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// The Windows 11 builds that enforce every rule of the policy.
pub const WINDOWS_REQUIREMENT: &str = "Windows 11 build 26100.9278 (24H2), 26200.9278 (25H2), \
     26300.9550 or 28000.2804 (26H1), or later";

/// Where the opt-in, its requirements and its telemetry are described.
pub const DOCS_URL: &str = "https://microclaw.org/docs/configuration#mxc-on-windows-backend-mxc";

/// `wxc-exec.exe` when MXC can confine commands here, or why it cannot.
/// Probed once per process, and only when `backend: mxc` is configured.
pub fn status() -> Result<&'static Path, &'static str> {
    static STATUS: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    STATUS
        .get_or_init(|| {
            if !cfg!(windows) {
                return Err("MXC runs on Windows only".into());
            }
            let exe = find_wxc_exec(std::env::var_os(BIN_DIR_ENV).as_deref()).ok_or_else(|| {
                format!(
                    "wxc-exec.exe was not found: install MXC, then set MXC_BIN_DIR to the folder \
                     that contains {ARCH_DIR}\\{WXC_EXEC}"
                )
            })?;
            check_probe(&probe(&exe)?)?;
            Ok(exe)
        })
        .as_ref()
        .map(PathBuf::as_path)
        .map_err(String::as_str)
}

/// `wxc-exec.exe` under `MXC_BIN_DIR`, laid out as MXC's own SDK expects.
/// `PATH` is not searched: commands can write to folders that are often on it
/// (`~/.cargo/bin`), and could leave a program there for the next start.
fn find_wxc_exec(bin_dir: Option<&OsStr>) -> Option<PathBuf> {
    let exe = Path::new(bin_dir?).join(ARCH_DIR).join(WXC_EXEC);
    if !exe.is_absolute() || !exe.is_file() {
        return None;
    }
    std::fs::canonicalize(exe).ok()
}

fn find_on_path(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .map(|dir| dir.join(name))
        .find(|file| file.is_absolute() && file.is_file())
}

fn probe(exe: &Path) -> Result<String, String> {
    let failed = |e: &dyn std::fmt::Display| format!("`{} --probe` failed: {e}", exe.display());
    let mut child = Command::new(exe)
        .arg("--probe")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| failed(&e))?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    while child.try_wait().map_err(|e| failed(&e))?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(failed(&"no answer"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().map_err(|e| failed(&e))?;
    if !output.status.success() {
        return Err(failed(&output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Only the `base-container` tier enforces read-only and hidden paths; on
/// the others MXC can ignore them.
fn check_probe(stdout: &str) -> Result<(), String> {
    let probe: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|e| format!("the answer of `wxc-exec.exe --probe` is not valid: {e}"))?;
    if probe["tier"] == "base-container" {
        return Ok(());
    }
    Err(format!(
        "this version of Windows cannot enforce the sandbox (MXC tier: {}); it needs \
         {WINDOWS_REQUIREMENT}. Install the latest Windows updates",
        probe["tier"]
    ))
}

/// One command to run under MXC (see [`CommandSpec::prepare`]).
pub struct Launch {
    policy: LocalPolicy,
    program: String,
    args: Vec<String>,
    cwd: PathBuf,
}

/// `spec` under MXC. Nothing can fail here: [`Launch::prepare`] refuses the
/// command before it starts.
pub(super) fn wrap(policy: &LocalPolicy, spec: &CommandSpec, cwd: &Path) -> CommandSpec {
    CommandSpec {
        program: status()
            .unwrap_or(Path::new(WXC_EXEC))
            .to_string_lossy()
            .into_owned(),
        args: vec!["--config-env".into()],
        landlock: None,
        mxc: Some(std::sync::Arc::new(Launch {
            policy: policy.clone(),
            program: spec.program.clone(),
            args: spec.args.clone(),
            cwd: cwd.to_path_buf(),
        })),
        env_filter: None,
    }
}

impl Launch {
    /// Hand the policy and the command, with the environment `cmd` would
    /// have given it, to `wxc-exec`.
    pub(super) fn prepare(&self, cmd: &mut tokio::process::Command) -> Result<(), String> {
        self.request(cmd.as_std())
            .and_then(|request| encode(&request))
            .map(|config| {
                cmd.env(CONFIG_ENV, config);
                // Ending wxc-exec ends everything it started.
                cmd.kill_on_drop(true);
            })
            .map_err(|e| {
                format!("the command did not run: sandbox.backend is `mxc` but {e}. See {DOCS_URL}")
            })
    }

    fn request(&self, cmd: &Command) -> Result<serde_json::Value, String> {
        let exe = status()?;
        let (workspace, mut writable, hidden) = self.policy.resolved();
        let hidden = hide_around(&workspace, hidden)
            .map_err(|e| format!("the hidden directories cannot be read: {e}"))?;
        // As with the other sandboxes, hidden wins over writable.
        writable.retain(|root| !hidden.iter().any(|path| root.starts_with(path)));
        writable.push(workspace);
        for folder in folders_to_hold(&writable, &hidden) {
            hold_folder(&folder)
                .map_err(|e| format!("{} cannot be protected: {e}", folder.display()))?;
        }
        if writable.iter().any(|root| exe.starts_with(root)) {
            return Err(format!(
                "commands can write to the folder of {}: install MXC elsewhere",
                exe.display()
            ));
        }
        let bin_dir = std::env::var_os(BIN_DIR_ENV).map(PathBuf::from);
        let given = std::iter::once(&self.policy.workspace)
            .chain(&self.policy.writable_roots)
            .chain(&bin_dir);
        for path in given {
            if goes_through_link_in(path, &writable) {
                return Err(format!(
                    "{} goes through a link in a folder that commands can write to, so a \
                     command could point it anywhere: use the real folder",
                    path.display()
                ));
            }
        }

        let program = if Path::new(&self.program).components().count() > 1 {
            PathBuf::from(&self.program)
        } else {
            find_on_path(
                &format!("{}.exe", self.program),
                std::env::var_os("PATH").as_deref(),
            )
            .ok_or_else(|| format!("{} was not found on PATH", self.program))?
        };
        let cwd = std::fs::canonicalize(&self.cwd)
            .map_err(|e| format!("{} cannot be opened: {e}", self.cwd.display()))?;
        let mut readonly: Vec<String> = ('A'..='Z').map(|drive| format!("{drive}:\\")).collect();
        readonly.push(drive_path(exe.parent().unwrap_or(exe))?);
        Ok(request(
            &command_line(&program.to_string_lossy(), &self.args)?,
            &drive_path(&cwd)?,
            &child_env(cmd),
            &drive_paths(&writable)?,
            &readonly,
            &drive_paths(&hidden)?,
            self.policy.network,
        ))
    }
}

/// The MXC request. The nearest rule above a path decides, in any order.
fn request(
    command_line: &str,
    cwd: &str,
    env: &[String],
    writable: &[String],
    readonly: &[String],
    hidden: &[String],
    network: bool,
) -> serde_json::Value {
    let access = if network { "allow" } else { "deny" };
    json!({
        "version": "1.0.0",
        "containment": "processcontainer",
        "process": {"commandLine": command_line, "cwd": cwd, "env": env},
        "filesystem": {
            "readwritePaths": writable,
            "readonlyPaths": readonly,
            "deniedPaths": hidden,
        },
        "network": {
            "egress": {"default": access},
            "ingress": {"default": access, "hostLoopback": access},
        },
        // PowerShell does not start without access to the UI subsystem.
        "ui": {"disable": false, "clipboard": "none", "injection": false},
    })
}

fn encode(request: &serde_json::Value) -> Result<String, String> {
    let config = base64::engine::general_purpose::STANDARD.encode(request.to_string());
    if config.len() > MAX_CONFIG_LEN {
        return Err(format!(
            "the command and its environment variables are too large for it ({} of at most \
             {MAX_CONFIG_LEN} characters)",
            config.len()
        ));
    }
    Ok(config)
}

/// The variables a child of `cmd` gets, as `NAME=value`.
fn child_env(cmd: &Command) -> Vec<String> {
    let changed: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
    let inherited = std::env::vars_os().filter(|(name, _)| {
        // `=C:` and the like are cmd.exe's per-drive directories.
        !name.to_string_lossy().starts_with('=')
            && !changed.iter().any(|(c, _)| c.eq_ignore_ascii_case(name))
    });
    let set = changed
        .iter()
        .filter_map(|(name, value)| Some((name.to_os_string(), value.as_ref()?.to_os_string())));
    inherited
        .chain(set)
        .filter_map(|(name, value)| Some(format!("{}={}", name.to_str()?, value.to_str()?)))
        .collect()
}

/// Replace a hidden directory that contains the workspace by its other
/// entries. PowerShell does not start in a folder below one it cannot open.
fn hide_around(workspace: &Path, hidden: Vec<PathBuf>) -> std::io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for path in hidden {
        let Ok(inside) = workspace.strip_prefix(&path) else {
            paths.push(path);
            continue;
        };
        let mut dir = path.clone();
        for part in inside.components() {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_name() != part.as_os_str() {
                    paths.push(entry.path());
                }
            }
            dir.push(part);
        }
    }
    Ok(paths)
}

/// A rule goes by the path, not the file. A folder inside a writable one can
/// be renamed: a hidden path below it would then have a new name that no rule
/// covers, and a writable folder could be replaced by a link. Returns the
/// folders that must keep their names.
fn folders_to_hold(writable: &[PathBuf], hidden: &[PathBuf]) -> Vec<PathBuf> {
    hidden
        .iter()
        .filter_map(|path| path.parent())
        .chain(writable.iter().map(PathBuf::as_path))
        .filter(|folder| {
            writable
                .iter()
                .any(|root| *folder != root && folder.starts_with(root))
        })
        .map(Path::to_path_buf)
        .collect()
}

/// Whether `path` goes through a link that lies in one of `folders`, which
/// are canonical. With Windows' Developer Mode on, a command can create
/// symbolic links in the folders it can write to.
fn goes_through_link_in(path: &Path, folders: &[PathBuf]) -> bool {
    let Ok(mut path) = std::path::absolute(path) else {
        return true;
    };
    // Links can form a loop.
    for _ in 0..40 {
        // Without a trailing separator, which would follow the link on Unix.
        path = path.components().collect();
        let ancestors: Vec<&Path> = path.ancestors().collect();
        let link = ancestors
            .into_iter()
            .rev()
            .find_map(|entry| Some((entry, std::fs::read_link(entry).ok()?)));
        let Some((entry, target)) = link else {
            return false;
        };
        let Some(parent) = entry.parent().and_then(|p| std::fs::canonicalize(p).ok()) else {
            return true;
        };
        if folders.iter().any(|folder| parent.starts_with(folder)) {
            return true;
        }
        let rest = path.strip_prefix(entry).unwrap_or(Path::new(""));
        path = parent.join(target).join(rest);
    }
    true
}

static HELD_FOLDERS: Mutex<BTreeMap<PathBuf, File>> = Mutex::new(BTreeMap::new());

/// Keep `folder` open until MicroClaw exits. While it is open, neither it nor
/// a folder above it can be renamed; its files stay usable.
fn hold_folder(folder: &Path) -> std::io::Result<()> {
    let mut held = HELD_FOLDERS.lock().unwrap_or_else(PoisonError::into_inner);
    if !held.contains_key(folder) {
        held.insert(folder.to_path_buf(), open_folder(folder)?);
    }
    Ok(())
}

#[cfg(windows)]
fn open_folder(folder: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_LIST_DIRECTORY: u32 = 0x1;
    /// Read and write, not delete: that is what blocks the rename.
    const FILE_SHARE_READ_WRITE: u32 = 0x3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(folder)
}

#[cfg(not(windows))]
fn open_folder(folder: &Path) -> std::io::Result<File> {
    File::open(folder)
}

fn drive_paths(paths: &[PathBuf]) -> Result<Vec<String>, String> {
    paths.iter().map(|path| drive_path(path)).collect()
}

/// `C:\dir` for the canonical `\\?\C:\dir`. Network folders and whole drives
/// are refused: the rules are only known to hold for folders on a drive.
fn drive_path(path: &Path) -> Result<String, String> {
    let text = path.to_string_lossy();
    let plain = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let mut chars = plain.chars();
    let on_drive = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && chars.next() == Some('\\');
    if on_drive && chars.next().is_some() {
        Ok(plain.to_string())
    } else {
        Err(format!("{plain} is not a folder on a local drive"))
    }
}

fn command_line(program: &str, args: &[String]) -> Result<String, String> {
    let line = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(quote_arg)
        .collect::<Vec<_>>()
        .join(" ");
    if line.contains('\0') {
        return Err("the command contains a NUL character".into());
    }
    Ok(line)
}

/// Quote one argument the way `std::process::Command` does on Windows.
fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\r', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        out.push(c);
    }
    out.push_str(&"\\".repeat(backslashes));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::tool_runtime::sandbox::{
        SandboxBackend, SandboxConfig, SandboxExecOptions, SandboxExecResult, SandboxMode,
        SandboxRouter,
    };
    use std::collections::HashMap;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn mxc_config(mode: SandboxMode) -> SandboxConfig {
        SandboxConfig {
            mode,
            backend: SandboxBackend::Mxc,
            ..SandboxConfig::default()
        }
    }

    #[test]
    fn the_request_carries_the_policy() {
        let build = |network| {
            request(
                "powershell.exe -Command ls",
                r"C:\ws\tmp",
                &strings(&["A=1"]),
                &strings(&[r"C:\ws"]),
                &strings(&[r"C:\"]),
                &strings(&[r"C:\Users\me\.ssh"]),
                network,
            )
        };
        let off = build(false);
        assert_eq!(off["containment"], "processcontainer");
        assert_eq!(off["process"]["cwd"], r"C:\ws\tmp");
        assert_eq!(off["process"]["env"][0], "A=1");
        assert_eq!(off["filesystem"]["readwritePaths"][0], r"C:\ws");
        assert_eq!(off["filesystem"]["readonlyPaths"][0], r"C:\");
        assert_eq!(off["filesystem"]["deniedPaths"][0], r"C:\Users\me\.ssh");
        for pointer in [
            "/network/egress/default",
            "/network/ingress/default",
            "/network/ingress/hostLoopback",
        ] {
            assert_eq!(off.pointer(pointer).unwrap(), "deny", "{pointer}");
            assert_eq!(build(true).pointer(pointer).unwrap(), "allow", "{pointer}");
        }
    }

    #[test]
    fn a_request_that_does_not_fit_is_refused() {
        assert!(encode(&json!({"env": ["A=1"]})).is_ok());
        let error = encode(&json!({"env": ["x".repeat(MAX_CONFIG_LEN)]})).unwrap_err();
        assert!(error.contains("too large"), "{error}");
    }

    #[test]
    fn only_the_tier_that_enforces_every_rule_is_accepted() {
        assert!(check_probe(r#"{"tier": "base-container"}"#).is_ok());
        for old in [
            r#"{"tier": "appcontainer-dacl"}"#,
            r#"{"tier": null}"#,
            "{}",
        ] {
            let error = check_probe(old).unwrap_err();
            assert!(error.contains("26100.9278"), "{error}");
        }
        assert!(check_probe("").is_err());
        assert!(check_probe("not json").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_probe_that_exits_with_an_error_is_not_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let answer = r#"{"tier": "base-container"}"#;
        for (code, accepted) in [(0, true), (3, false)] {
            let exe = dir.path().join(format!("probe{code}.cmd"));
            std::fs::write(&exe, format!("@echo {answer}\r\n@exit /b {code}\r\n")).unwrap();
            let result = probe(&exe).and_then(|stdout| check_probe(&stdout));
            assert_eq!(result.is_ok(), accepted, "{code}: {result:?}");
        }
    }

    #[test]
    fn wxc_exec_is_found_in_an_absolute_mxc_bin_dir_only() {
        let dir = tempfile::tempdir().unwrap();
        for arch in ["x64", "arm64"] {
            std::fs::create_dir_all(dir.path().join(arch)).unwrap();
            std::fs::write(dir.path().join(arch).join(WXC_EXEC), "").unwrap();
        }
        assert!(find_wxc_exec(Some(dir.path().as_os_str())).is_some());
        for missing in [None, Some(OsStr::new("")), Some(OsStr::new("."))] {
            assert!(find_wxc_exec(missing).is_none(), "{missing:?}");
        }
    }

    #[test]
    fn folders_that_could_be_renamed_are_held() {
        let ws = PathBuf::from("/ws");
        let held = |path: &str| folders_to_hold(std::slice::from_ref(&ws), &[path.into()]);
        assert_eq!(held("/ws/a/b/secret"), vec![PathBuf::from("/ws/a/b")]);
        // Nothing above these is writable, so they cannot be moved.
        assert!(held("/ws/secret").is_empty());
        assert!(held("/home/secret").is_empty());
        let nested = PathBuf::from("/ws/a/nested");
        assert_eq!(folders_to_hold(&[ws, nested.clone()], &[]), [nested]);
    }

    fn link(path: &Path, target: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, path).unwrap();
        #[cfg(windows)]
        {
            // A junction: symbolic links need Developer Mode.
            let made = Command::new("cmd.exe")
                .args(["/c", "mklink", "/J"])
                // mklink reads `/` as a switch.
                .args([path, target].map(|p| p.components().collect::<PathBuf>()))
                .stdout(Stdio::null())
                .status();
            assert!(made.unwrap().success());
        }
    }

    #[test]
    fn links_in_writable_folders_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let writable = base.join("writable");
        for folder in ["writable/ws", "real"] {
            std::fs::create_dir_all(base.join(folder)).unwrap();
        }
        let found = |path: &str| {
            goes_through_link_in(&dir.path().join(path), std::slice::from_ref(&writable))
        };
        // The user's own link, which commands cannot change.
        link(&dir.path().join("mine"), &dir.path().join("writable/ws"));
        for allowed in ["writable/ws", "mine", "real", "missing"] {
            assert!(!found(allowed), "{allowed}");
        }
        std::fs::remove_dir(base.join("writable/ws")).unwrap();
        link(&dir.path().join("writable/ws"), &dir.path().join("real"));
        for refused in ["writable/ws", "writable/ws/deeper", "mine"] {
            assert!(found(refused), "{refused}");
        }
    }

    #[test]
    fn a_hidden_directory_around_the_workspace_hides_its_other_entries() {
        let base = tempfile::tempdir().unwrap();
        let data = base.path().join("data");
        let ws = data.join("chats/ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(data.join("runtime")).unwrap();
        std::fs::write(data.join("config.yaml"), "").unwrap();
        std::fs::write(data.join("chats/other"), "").unwrap();
        let ssh = base.path().join(".ssh");
        let mut hidden = hide_around(&ws, vec![ssh.clone(), data.clone()]).unwrap();
        hidden.sort();
        assert_eq!(
            hidden,
            [
                ssh,
                data.join("chats/other"),
                data.join("config.yaml"),
                data.join("runtime"),
            ]
        );
    }

    #[test]
    fn rules_are_written_for_folders_on_a_drive() {
        assert_eq!(drive_path(Path::new(r"\\?\C:\ws")).unwrap(), r"C:\ws");
        for refused in [r"\\?\UNC\host\share\ws", r"\\host\share", r"\\?\C:\", "/ws"] {
            assert!(drive_path(Path::new(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn arguments_are_quoted_for_windows() {
        let line = command_line("p.exe", &strings(&["-c", r#"echo "a b" c\"#, ""])).unwrap();
        assert_eq!(line, r#"p.exe -c "echo \"a b\" c\\" """#);
        assert!(command_line("p.exe", &strings(&["a\0b"])).is_err());
    }

    #[test]
    fn auto_never_selects_mxc() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [SandboxMode::Auto, SandboxMode::All, SandboxMode::Off] {
            for backend in [SandboxBackend::Auto, SandboxBackend::Local] {
                let config = SandboxConfig {
                    mode,
                    backend,
                    ..SandboxConfig::default()
                };
                let router = SandboxRouter::new(config, dir.path(), vec![]);
                assert_ne!(router.backend_name(), "mxc", "{mode:?} {backend:?}");
            }
        }
        let off = SandboxRouter::new(mxc_config(SandboxMode::Off), dir.path(), vec![]);
        assert_eq!(off.backend_name(), "none");
        let chosen = SandboxRouter::new(mxc_config(SandboxMode::Auto), dir.path(), vec![]);
        assert_eq!(chosen.backend_name(), "mxc");
    }

    /// Let a temporary folder be deleted.
    fn release(folder: &Path) {
        let folder = std::fs::canonicalize(folder).unwrap();
        HELD_FOLDERS.lock().unwrap().remove(&folder);
    }

    async fn run(router: &SandboxRouter, cwd: &Path, command: &str) -> SandboxExecResult {
        try_run(router, cwd, command).await.unwrap()
    }

    async fn try_run(
        router: &SandboxRouter,
        cwd: &Path,
        command: &str,
    ) -> anyhow::Result<SandboxExecResult> {
        let opts = SandboxExecOptions {
            timeout: Duration::from_secs(60),
            working_dir: Some(cwd.to_path_buf()),
            envs: HashMap::from([
                ("PLAIN_MODE".to_string(), "fast".to_string()),
                ("PLUGIN_API_KEY".to_string(), "dummy-key".to_string()),
            ]),
            env_files: Vec::new(),
        };
        router.exec("chat-1", command, &opts).await
    }

    /// `backend: mxc` never falls back to the host, in the foreground or the
    /// background, even with `mode: auto` and `require_runtime: false`.
    #[tokio::test]
    async fn commands_are_refused_when_mxc_cannot_run() {
        let Err(reason) = status() else {
            eprintln!("MXC works on this machine; skipping");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        for mode in [SandboxMode::Auto, SandboxMode::All] {
            let config = SandboxConfig {
                require_runtime: false,
                ..mxc_config(mode)
            };
            let router = SandboxRouter::new(config, dir.path(), vec![]);
            assert!(router.is_active());
            assert!(!router.runtime_available());
            let error = try_run(&router, dir.path(), "echo hi > ran.txt")
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("did not run"), "{error}");
            assert!(error.contains(reason), "{error}");

            let spec = router
                .local()
                .expect("background commands use the sandbox")
                .command_spec("echo hi > ran.txt", dir.path());
            let registry = crate::engine::tools::background_process::ProcessRegistry::default();
            let error = registry
                .spawn_spec("chat-1", "echo", &spec, dir.path(), &HashMap::new())
                .unwrap_err();
            assert!(error.contains("did not run"), "{error}");
        }
        assert!(!dir.path().join("ran.txt").exists());
    }

    /// Whether the tests with real commands can run. Without MXC, or on a
    /// Windows that is too old for it, they are skipped; any other reason why
    /// MXC does not work here is a failure.
    fn mxc_works() -> bool {
        if !cfg!(windows) || std::env::var_os(BIN_DIR_ENV).is_none() {
            eprintln!("MXC_BIN_DIR is not set, or this is not Windows; skipping");
            return false;
        }
        match status() {
            Ok(_) => true,
            // The probe worked and named a tier that older versions have.
            Err(reason) if reason.contains("MXC tier: \"appcontainer-") => {
                eprintln!("{reason}; skipping");
                false
            }
            Err(reason) => panic!("MXC_BIN_DIR is set but {reason}"),
        }
    }

    /// The router for `ws` as the configuration builds it, or `None` where
    /// the tests with real commands are skipped.
    fn mxc_router(ws: &Path, no_network: bool) -> Option<SandboxRouter> {
        if !mxc_works() {
            return None;
        }
        let config = SandboxConfig {
            no_network,
            ..mxc_config(SandboxMode::All)
        };
        Some(SandboxRouter::new(config, ws, vec![]))
    }

    #[tokio::test]
    async fn mxc_runs_normal_work_in_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let Some(router) = mxc_router(dir.path(), true) else {
            return;
        };
        let out = run(
            &router,
            dir.path(),
            "Set-Content in.txt 'a \"b\" c'; Get-Content in.txt; \
             Write-Output \"$env:PLAIN_MODE|$env:PLUGIN_API_KEY|$env:MXC_CONFIG_BASE64\"; exit 3",
        )
        .await;
        assert_eq!(out.exit_code, 3, "{}", out.stderr);
        let lines: Vec<&str> = out.stdout.lines().collect();
        assert_eq!(lines, ["a \"b\" c", "fast||"], "{}", out.stderr);
        assert!(dir.path().join("in.txt").exists());

        // The workspace is in the temp directory, which commands can write.
        let remove = format!(
            "'started'; Set-Location ..; Remove-Item -Recurse -Force '{}'",
            dir.path().display()
        );
        let out = run(&router, dir.path(), &remove).await;
        assert_eq!(out.stdout.trim(), "started", "{}", out.stderr);
        assert!(dir.path().is_dir());
        release(dir.path());
    }

    /// Paths outside the workspace stay unchanged and hidden files stay
    /// unreadable, also after a folder above them is renamed.
    #[tokio::test]
    async fn mxc_protects_files_outside_the_workspace_and_hidden_ones() {
        if !mxc_works() {
            return;
        }
        // Not in the temp directory: commands may write there.
        let base = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let (data, ws) = (base.path().join("data"), base.path().join("data/ws"));
        std::fs::create_dir_all(ws.join("inner")).unwrap();
        let outside = base.path().join("outside.txt");
        let config = data.join("config.yaml");
        let nested = ws.join("inner/hidden.txt");
        for file in [&outside, &config, &nested] {
            std::fs::write(file, "dummy-value").unwrap();
        }
        let policy = LocalPolicy {
            workspace: ws.clone(),
            writable_roots: Vec::new(),
            network: false,
            hidden: vec![data.clone(), nested.clone()],
            env_allowlist: Vec::new(),
        };
        let run = |command: String| {
            let shell = crate::engine::internal::tool_runtime::command_runner::shell_command;
            let spec = wrap(&policy, &shell(&command), &ws);
            let mut cmd = crate::engine::internal::tool_runtime::command_runner::build_command(
                &spec,
                Some(&ws),
            );
            spec.prepare(&mut cmd).unwrap();
            async move { cmd.output().await.unwrap() }
        };

        // Each command first prints `started`: it ran, and was then stopped.
        let written = run(format!(
            "'started'; Set-Content '{}' changed",
            outside.display()
        ))
        .await;
        assert!(!written.status.success());
        assert_eq!(String::from_utf8_lossy(&written.stdout).trim(), "started");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "dummy-value");
        // The workspace is usable although the directory around it is hidden.
        assert!(run("Set-Content new.txt x".into()).await.status.success());
        assert!(ws.join("new.txt").exists());

        for command in [
            format!("Get-Content '{}'", config.display()),
            "Get-Content inner\\hidden.txt".into(),
            "Rename-Item inner moved; Get-Content moved\\hidden.txt".into(),
        ] {
            let out = run(format!("'started'; {command}")).await;
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            assert_eq!(stdout.trim(), "started", "{command}");
        }
        assert!(nested.exists());
        release(&ws.join("inner"));
    }

    #[tokio::test]
    async fn mxc_blocks_the_network_only_when_it_is_off() {
        let dir = tempfile::tempdir().unwrap();
        for no_network in [true, false] {
            let Some(router) = mxc_router(dir.path(), no_network) else {
                return;
            };
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let command = format!(
                "$c = [Net.Sockets.TcpClient]::new(); \
                 if ($c.ConnectAsync('127.0.0.1', {}).Wait(5000)) {{ 'connected' }} else {{ 'blocked' }}",
                listener.local_addr().unwrap().port()
            );
            let out = run(&router, dir.path(), &command).await;
            let expected = if no_network { "blocked" } else { "connected" };
            assert_eq!(out.stdout.trim(), expected, "{}", out.stderr);
        }
        release(dir.path());
    }
}
