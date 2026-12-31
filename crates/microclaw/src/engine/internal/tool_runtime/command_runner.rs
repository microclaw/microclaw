use std::path::Path;

pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    /// Landlock rules applied to the child before `exec` (local sandbox
    /// fallback on Linux without bubblewrap).
    pub landlock: Option<std::sync::Arc<crate::engine::internal::tool_runtime::landlock::Ruleset>>,
    /// The command `wxc-exec` runs in place of `args` (MXC sandbox on
    /// Windows); see [`CommandSpec::prepare`].
    pub mxc: Option<std::sync::Arc<crate::engine::internal::tool_runtime::mxc::Launch>>,
    /// Set when the command runs under the local OS sandbox: credential-like
    /// variables are withheld from the child (see [`EnvFilter`]).
    pub env_filter: Option<std::sync::Arc<EnvFilter>>,
}

impl CommandSpec {
    /// Whether an explicitly passed variable (env file, per-call env) may be
    /// set on the child.
    pub fn env_allowed(&self, name: &str) -> bool {
        self.env_filter
            .as_ref()
            .is_none_or(|filter| !filter.withholds(name))
    }

    /// Last step before `cmd` (from [`build_command`]) is spawned, once its
    /// environment is complete. An error means the command must not run.
    pub fn prepare(&self, cmd: &mut tokio::process::Command) -> Result<(), String> {
        match &self.mxc {
            Some(launch) => launch.prepare(cmd),
            None => Ok(()),
        }
    }
}

/// Which environment variables a sandboxed command does not get: anything
/// that looks like a credential (`*API_KEY*`, `*TOKEN*`, `*SECRET*`, …, see
/// `sandbox::looks_like_credential_env`) and every `MICROCLAW_*` variable,
/// unless its exact name (case-insensitive) is in
/// `sandbox.credential_env_allowlist`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvFilter {
    allowlist: Vec<String>,
}

impl EnvFilter {
    pub fn new(allowlist: &[String]) -> Self {
        Self {
            allowlist: allowlist.to_vec(),
        }
    }

    pub fn withholds(&self, name: &str) -> bool {
        if self
            .allowlist
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
        {
            return false;
        }
        name.to_ascii_uppercase().starts_with("MICROCLAW_")
            || crate::engine::internal::tool_runtime::sandbox::looks_like_credential_env(name)
    }

    /// Names of the variables of this process that the child must not
    /// inherit.
    pub fn withheld_inherited(&self) -> Vec<std::ffi::OsString> {
        std::env::vars_os()
            .filter_map(|(name, _)| {
                let withheld = name.to_str().is_some_and(|n| self.withholds(n));
                withheld.then_some(name)
            })
            .collect()
    }
}

/// Whether `name` is one of MicroClaw's own secrets (`MICROCLAW_*` and
/// credential-like, e.g. `MICROCLAW_WEB_PASSWORD`). These are withheld from
/// every child process, sandboxed or not: no tool or MCP server needs the
/// Server's own credentials, and a prompt-injected `env` must not print them.
pub fn is_server_secret_env(name: &str) -> bool {
    name.to_ascii_uppercase().starts_with("MICROCLAW_")
        && crate::engine::internal::tool_runtime::sandbox::looks_like_credential_env(name)
}

/// Names of this process's variables that [`is_server_secret_env`] withholds.
pub fn inherited_server_secrets() -> Vec<std::ffi::OsString> {
    std::env::vars_os()
        .filter_map(|(name, _)| {
            name.to_str()
                .is_some_and(is_server_secret_env)
                .then_some(name)
        })
        .collect()
}

pub fn shell_command(command: &str) -> CommandSpec {
    if cfg!(target_os = "windows") {
        CommandSpec {
            program: "powershell".to_string(),
            args: vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                command.to_string(),
            ],
            landlock: None,
            mxc: None,
            env_filter: None,
        }
    } else {
        CommandSpec {
            program: unix_shell().to_string(),
            args: vec!["-c".to_string(), command.to_string()],
            landlock: None,
            mxc: None,
            env_filter: None,
        }
    }
}

/// The shell that runs commands on Unix.
///
/// The tool promises bash and models write bash, so bash is used whenever it
/// is installed. The user's `$SHELL` is not used unless it is bash: zsh (the
/// macOS default) aborts on an unmatched glob such as `--include=*.rs` and
/// splits words differently. Without bash, `$SHELL` or `/bin/sh` is used.
fn unix_shell() -> &'static str {
    static SHELL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SHELL.get_or_init(|| {
        let user_shell = std::env::var("SHELL").ok().filter(|s| !s.trim().is_empty());
        pick_unix_shell(
            user_shell.as_deref(),
            std::env::var_os("PATH").as_deref(),
            |p| p.is_file(),
        )
    })
}

fn pick_unix_shell(
    user_shell: Option<&str>,
    path: Option<&std::ffi::OsStr>,
    exists: impl Fn(&Path) -> bool,
) -> String {
    let user_bash = user_shell.filter(|shell| {
        Path::new(shell).file_name().and_then(|n| n.to_str()) == Some("bash")
            && exists(Path::new(shell))
    });
    if let Some(shell) = user_bash {
        return shell.to_string();
    }
    for candidate in ["/bin/bash", "/usr/bin/bash"] {
        if exists(Path::new(candidate)) {
            return candidate.to_string();
        }
    }
    if let Some(path) = path {
        for dir in std::env::split_paths(path) {
            let candidate = dir.join("bash");
            if exists(&candidate) {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    user_shell.unwrap_or("/bin/sh").to_string()
}

pub fn agent_browser_program() -> String {
    if cfg!(target_os = "windows") {
        "agent-browser.cmd".to_string()
    } else {
        "agent-browser".to_string()
    }
}

pub fn build_command(spec: &CommandSpec, working_dir: Option<&Path>) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(&spec.program);
    cmd.args(&spec.args);
    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }
    if let Some(filter) = &spec.env_filter {
        for name in filter.withheld_inherited() {
            cmd.env_remove(name);
        }
    } else {
        for name in inherited_server_secrets() {
            cmd.env_remove(name);
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(rules) = spec.landlock.clone() {
        // SAFETY: restrict_self only issues prctl/landlock system calls,
        // which are async-signal-safe between fork and exec.
        unsafe {
            cmd.pre_exec(move || rules.restrict_self());
        }
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_secrets_are_recognised() {
        assert!(is_server_secret_env("MICROCLAW_WEB_PASSWORD"));
        assert!(is_server_secret_env("microclaw_openai_api_key"));
        assert!(!is_server_secret_env("MICROCLAW_CONFIG"));
        assert!(!is_server_secret_env("GITHUB_TOKEN"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unsandboxed_children_do_not_inherit_server_secrets() {
        // A unique name so parallel tests cannot interfere.
        let name = format!("MICROCLAW_TEST_{}_TOKEN", std::process::id());
        std::env::set_var(&name, "s3cret-value");
        let spec = shell_command(&format!("printf '%s' \"${{{name}:-unset}}\""));
        assert!(spec.env_filter.is_none());
        let out = build_command(&spec, None).output().await.unwrap();
        std::env::remove_var(&name);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "unset");
    }

    #[test]
    fn test_shell_command_shape() {
        let spec = shell_command("echo hello");
        assert!(!spec.program.is_empty());
        assert!(!spec.args.is_empty());
    }

    #[test]
    fn test_pick_unix_shell_prefers_bash() {
        let only = |paths: &'static [&'static str]| {
            move |p: &Path| paths.iter().any(|x| Path::new(x) == p)
        };
        // zsh as the login shell still runs commands in bash.
        assert_eq!(
            pick_unix_shell(Some("/bin/zsh"), None, only(&["/bin/zsh", "/bin/bash"])),
            "/bin/bash"
        );
        // A bash login shell (e.g. a newer Homebrew bash) is kept.
        assert_eq!(
            pick_unix_shell(
                Some("/opt/homebrew/bin/bash"),
                None,
                only(&["/opt/homebrew/bin/bash", "/bin/bash"])
            ),
            "/opt/homebrew/bin/bash"
        );
        // NixOS-style: no /bin/bash, bash on PATH.
        let path = std::ffi::OsString::from("/run/current-system/sw/bin:/usr/bin");
        assert_eq!(
            pick_unix_shell(
                Some("/bin/zsh"),
                Some(&path),
                only(&["/run/current-system/sw/bin/bash"])
            ),
            "/run/current-system/sw/bin/bash"
        );
        // No bash at all: the login shell, then /bin/sh.
        assert_eq!(
            pick_unix_shell(Some("/bin/zsh"), None, only(&[])),
            "/bin/zsh"
        );
        assert_eq!(pick_unix_shell(None, None, only(&[])), "/bin/sh");
    }

    #[test]
    fn test_agent_browser_program_not_empty() {
        let p = agent_browser_program();
        assert!(!p.trim().is_empty());
    }
}
