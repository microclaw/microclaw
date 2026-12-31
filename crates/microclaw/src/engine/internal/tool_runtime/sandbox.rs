use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;

use crate::engine::internal::tool_runtime::command_runner::{build_command, shell_command};
use serde::{Deserialize, Serialize};

fn default_sandbox_mode() -> SandboxMode {
    SandboxMode::Auto
}

fn default_sandbox_backend() -> SandboxBackend {
    SandboxBackend::Auto
}

fn default_sandbox_image() -> String {
    "ubuntu:25.10".to_string()
}

fn default_sandbox_container_prefix() -> String {
    "microclaw-sandbox".to_string()
}

fn default_sandbox_no_network() -> bool {
    true
}

fn default_sandbox_require_runtime() -> bool {
    true
}

fn default_sandbox_mount_allowlist_path() -> Option<String> {
    None
}

fn default_sandbox_security_profile() -> SecurityProfile {
    SecurityProfile::Hardened
}

fn default_sandbox_cap_add() -> Vec<String> {
    Vec::new()
}

fn default_sandbox_credential_env_allowlist() -> Vec<String> {
    Vec::new()
}

/// Whether shell commands run in a sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    /// Never.
    Off,
    /// Always; when the configured backend cannot run, commands are refused
    /// (`require_runtime: true`) or run on the host with a notice.
    All,
    /// The default (1.4): the local OS sandbox (Seatbelt on macOS,
    /// bubblewrap or Landlock on Linux) when this machine has one, else
    /// commands run on the host and startup warns once. An explicit
    /// `backend: docker` / `podman` uses that runtime when it is available.
    Auto,
}

/// What a request to run one command outside the sandbox (`bash` with
/// `sandbox: false`) needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsandboxedRequests {
    /// The user approves each such command (the default).
    #[default]
    Approval,
    /// Allowed without asking.
    Allow,
    /// Refused.
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    Auto,
    Docker,
    Podman,
    /// The operating system's own sandbox: bubblewrap on Linux, Seatbelt on
    /// macOS (see [`crate::engine::internal::tool_runtime::local_sandbox`]).
    Local,
    /// Microsoft MXC on Windows (see
    /// [`crate::engine::internal::tool_runtime::mxc`]). Never chosen by
    /// `auto`, and never falls back to the host.
    Mxc,
}

/// Container security profile controlling Linux capabilities and privilege escalation.
///
/// - `Hardened`: `--cap-drop ALL --security-opt no-new-privileges` (most restrictive; apt/chown/su will fail)
/// - `Standard`: Docker default capabilities (apt/chown/su work normally)
/// - `Privileged`: `--privileged` flag (full host-level access; use for debugging only)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    Hardened,
    Standard,
    Privileged,
}

impl std::fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityProfile::Hardened => write!(f, "hardened"),
            SecurityProfile::Standard => write!(f, "standard"),
            SecurityProfile::Privileged => write!(f, "privileged"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SandboxConfig {
    #[serde(default = "default_sandbox_mode")]
    pub mode: SandboxMode,
    #[serde(default = "default_sandbox_backend")]
    pub backend: SandboxBackend,
    #[serde(default = "default_sandbox_image")]
    pub image: String,
    #[serde(default = "default_sandbox_container_prefix")]
    pub container_prefix: String,
    #[serde(default = "default_sandbox_no_network")]
    pub no_network: bool,
    #[serde(default = "default_sandbox_require_runtime")]
    pub require_runtime: bool,
    #[serde(default = "default_sandbox_mount_allowlist_path")]
    pub mount_allowlist_path: Option<String>,
    #[serde(default = "default_sandbox_security_profile")]
    pub security_profile: SecurityProfile,
    #[serde(default = "default_sandbox_cap_add")]
    pub cap_add: Vec<String>,
    #[serde(default)]
    pub memory_limit: Option<String>,
    #[serde(default)]
    pub cpu_quota: Option<f64>,
    #[serde(default)]
    pub pids_limit: Option<u32>,
    /// Credential-like environment variables are withheld from container
    /// processes unless their exact name appears here. Dotenv files are parsed
    /// on the host and are never mounted or passed wholesale to the container.
    #[serde(default = "default_sandbox_credential_env_allowlist")]
    pub credential_env_allowlist: Vec<String>,
    /// `local` backend: extra directories commands may write, besides the
    /// working directory, the temp directory and common tool caches.
    #[serde(default)]
    pub writable_roots: Vec<String>,
    /// A `bash` call with `sandbox: false` (and a chat where `/sandbox off`
    /// is not set): `approval` (default), `allow` or `deny`.
    #[serde(default)]
    pub unsandboxed_requests: UnsandboxedRequests,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: default_sandbox_mode(),
            backend: default_sandbox_backend(),
            image: default_sandbox_image(),
            container_prefix: default_sandbox_container_prefix(),
            no_network: default_sandbox_no_network(),
            require_runtime: default_sandbox_require_runtime(),
            mount_allowlist_path: default_sandbox_mount_allowlist_path(),
            security_profile: default_sandbox_security_profile(),
            cap_add: default_sandbox_cap_add(),
            memory_limit: None,
            cpu_quota: None,
            pids_limit: None,
            credential_env_allowlist: default_sandbox_credential_env_allowlist(),
            writable_roots: Vec::new(),
            unsandboxed_requests: UnsandboxedRequests::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxExecOptions {
    pub timeout: Duration,
    pub working_dir: Option<PathBuf>,
    #[allow(clippy::zero_sized_map_values)]
    pub envs: HashMap<String, String>,
    pub env_files: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct SandboxExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

#[async_trait]
pub trait Sandbox: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_real(&self) -> bool {
        true
    }
    async fn ensure_ready(&self, session_key: &str) -> Result<()>;
    async fn exec(
        &self,
        session_key: &str,
        command: &str,
        opts: &SandboxExecOptions,
    ) -> Result<SandboxExecResult>;
}

pub struct NoSandbox;

/// Runs commands on the host under the OS sandbox (`backend: local`).
pub struct LocalSandbox {
    kind: crate::engine::internal::tool_runtime::local_sandbox::LocalSandboxKind,
    policy: crate::engine::internal::tool_runtime::local_sandbox::LocalPolicy,
}

impl LocalSandbox {
    /// `None` when this machine has no working OS sandbox.
    pub fn detect(config: &SandboxConfig, working_dir: &Path) -> Option<Self> {
        let kind = crate::engine::internal::tool_runtime::local_sandbox::detect()?;
        Some(Self::new(kind, config, working_dir))
    }

    fn new(
        kind: crate::engine::internal::tool_runtime::local_sandbox::LocalSandboxKind,
        config: &SandboxConfig,
        working_dir: &Path,
    ) -> Self {
        use crate::engine::internal::tool_runtime::local_sandbox::LocalPolicy;
        let extra: Vec<PathBuf> = config
            .writable_roots
            .iter()
            .map(|p| PathBuf::from(shellexpand::tilde(p).into_owned()))
            .collect();
        Self {
            kind,
            policy: LocalPolicy::for_workspace(working_dir, &extra, !config.no_network)
                .with_env_allowlist(&config.credential_env_allowlist),
        }
    }

    /// The OS mechanism in use.
    pub fn kind(&self) -> crate::engine::internal::tool_runtime::local_sandbox::LocalSandboxKind {
        self.kind
    }

    /// The command line that runs `command` in `cwd` under this sandbox.
    pub fn command_spec(
        &self,
        command: &str,
        cwd: &Path,
    ) -> crate::engine::internal::tool_runtime::command_runner::CommandSpec {
        crate::engine::internal::tool_runtime::local_sandbox::wrap(
            self.kind,
            &self.policy,
            &shell_command(command),
            cwd,
        )
    }
}

#[async_trait]
impl Sandbox for LocalSandbox {
    fn backend_name(&self) -> &'static str {
        self.kind.name()
    }

    async fn ensure_ready(&self, _session_key: &str) -> Result<()> {
        Ok(())
    }

    async fn exec(
        &self,
        _session_key: &str,
        command: &str,
        opts: &SandboxExecOptions,
    ) -> Result<SandboxExecResult> {
        let cwd = opts
            .working_dir
            .clone()
            .unwrap_or_else(|| self.policy.workspace.clone());
        let opts = SandboxExecOptions {
            working_dir: Some(cwd.clone()),
            // Env files and per-call variables follow the same credential
            // rule as the inherited environment (and the container backend).
            envs: sandbox_environment(opts, &self.policy.env_allowlist),
            env_files: Vec::new(),
            ..opts.clone()
        };
        exec_host_spec(&self.command_spec(command, &cwd), &opts).await
    }
}

#[async_trait]
impl Sandbox for NoSandbox {
    fn backend_name(&self) -> &'static str {
        "none"
    }

    fn is_real(&self) -> bool {
        false
    }

    async fn ensure_ready(&self, _session_key: &str) -> Result<()> {
        Ok(())
    }

    async fn exec(
        &self,
        _session_key: &str,
        command: &str,
        opts: &SandboxExecOptions,
    ) -> Result<SandboxExecResult> {
        exec_host_command(command, opts).await
    }
}

/// An additional bind mount to expose inside the sandbox container.
#[derive(Debug, Clone)]
pub struct ExtraMount {
    pub host_path: PathBuf,
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContainerRuntime {
    Docker,
    Podman,
}

impl ContainerRuntime {
    fn cli(self) -> &'static str {
        match self {
            ContainerRuntime::Docker => "docker",
            ContainerRuntime::Podman => "podman",
        }
    }

    fn label(self) -> &'static str {
        match self {
            ContainerRuntime::Docker => "docker",
            ContainerRuntime::Podman => "podman",
        }
    }
}

fn pick_runtime(
    backend: SandboxBackend,
    docker_available: bool,
    podman_available: bool,
) -> Option<ContainerRuntime> {
    match backend {
        // Without Docker, `auto` uses the local OS sandbox (see
        // `SandboxRouter::new`).
        SandboxBackend::Auto => docker_available.then_some(ContainerRuntime::Docker),
        SandboxBackend::Docker => docker_available.then_some(ContainerRuntime::Docker),
        SandboxBackend::Podman => podman_available.then_some(ContainerRuntime::Podman),
        SandboxBackend::Local | SandboxBackend::Mxc => None,
    }
}

fn resolve_runtime(backend: SandboxBackend) -> Option<ContainerRuntime> {
    pick_runtime(
        backend,
        runtime_available("docker"),
        runtime_available("podman"),
    )
}

pub fn runtime_available_for_backend(backend: SandboxBackend) -> bool {
    match backend {
        SandboxBackend::Local => {
            crate::engine::internal::tool_runtime::local_sandbox::detect().is_some()
        }
        SandboxBackend::Mxc => crate::engine::internal::tool_runtime::mxc::status().is_ok(),
        SandboxBackend::Auto => {
            resolve_runtime(backend).is_some()
                || crate::engine::internal::tool_runtime::local_sandbox::detect().is_some()
        }
        _ => resolve_runtime(backend).is_some(),
    }
}

/// What a `mode: all` sandbox with `backend` needs and this machine lacks,
/// for error messages.
fn missing_sandbox_description(backend: SandboxBackend) -> String {
    let local = if cfg!(target_os = "macos") {
        "the macOS Seatbelt sandbox (/usr/bin/sandbox-exec)"
    } else if cfg!(target_os = "linux") {
        "a working local OS sandbox (bubblewrap with user namespaces, or Landlock)"
    } else {
        "a local OS sandbox (none exists for this operating system)"
    };
    match backend {
        SandboxBackend::Local => format!("sandbox.backend is `local` but {local} is not available"),
        SandboxBackend::Auto => format!(
            "sandbox.backend is `auto` but neither Docker (`docker info` failed) nor {local} is available"
        ),
        SandboxBackend::Docker => {
            "sandbox.backend is `docker` but Docker is not available (`docker info` failed)".into()
        }
        SandboxBackend::Podman => {
            "sandbox.backend is `podman` but Podman is not available (`podman info` failed)".into()
        }
        SandboxBackend::Mxc => format!(
            "sandbox.backend is `mxc` but {}",
            crate::engine::internal::tool_runtime::mxc::status()
                .err()
                .unwrap_or("MXC is not available")
        ),
    }
}

/// Startup check for the Server: Windows has no OS sandbox by default, so
/// `sandbox.mode: all` without a working container runtime is refused
/// instead of running shell commands unconfined.
pub fn startup_check(config: &SandboxConfig) -> Result<(), String> {
    if !cfg!(windows) || config.mode != SandboxMode::All {
        return Ok(());
    }
    if config.backend != SandboxBackend::Local && runtime_available_for_backend(config.backend) {
        return Ok(());
    }
    Err(windows_refusal(config.backend))
}

fn windows_refusal(backend: SandboxBackend) -> String {
    format!(
        "sandbox.mode is `all` but shell commands cannot be sandboxed on this Windows machine: {}. \
         MicroClaw uses no OS-level shell sandbox on Windows by default. Use the Docker backend \
         (`sandbox.backend: docker` with Docker Desktop running), run MicroClaw inside WSL2 \
         (where `sandbox.backend: local` uses bubblewrap), opt in to MXC \
         (`sandbox.backend: mxc`; a separate install that sends required telemetry to Microsoft, \
         see {}), or set `sandbox.mode: off` and keep \
         approval mode on (`high_risk_tool_user_confirmation_required: true`). \
         `microclaw doctor sandbox` shows what is available.",
        if backend == SandboxBackend::Local {
            "`sandbox.backend: local` is not available on Windows".to_string()
        } else {
            missing_sandbox_description(backend)
        },
        crate::engine::internal::tool_runtime::mxc::DOCS_URL
    )
}

pub fn selected_runtime_cli(backend: SandboxBackend) -> Option<&'static str> {
    resolve_runtime(backend).map(ContainerRuntime::cli)
}

pub struct DockerSandbox {
    runtime: ContainerRuntime,
    config: SandboxConfig,
    mount_dir: PathBuf,
    extra_mounts: Vec<ExtraMount>,
}

impl DockerSandbox {
    fn new(
        runtime: ContainerRuntime,
        config: SandboxConfig,
        mount_dir: PathBuf,
        extra_mounts: Vec<ExtraMount>,
    ) -> Self {
        Self {
            runtime,
            config,
            mount_dir,
            extra_mounts,
        }
    }

    fn container_name(&self, session_key: &str) -> String {
        format!(
            "{}-{}",
            self.config.container_prefix,
            sanitize_segment(session_key)
        )
    }

    fn resource_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(mem) = &self.config.memory_limit {
            args.extend(["--memory".to_string(), mem.clone()]);
        }
        if let Some(cpu) = self.config.cpu_quota {
            args.extend(["--cpus".to_string(), cpu.to_string()]);
        }
        if let Some(pids) = self.config.pids_limit {
            args.extend(["--pids-limit".to_string(), pids.to_string()]);
        }
        args
    }

    fn security_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        match self.config.security_profile {
            SecurityProfile::Hardened => {
                args.extend([
                    "--cap-drop".to_string(),
                    "ALL".to_string(),
                    "--security-opt".to_string(),
                    "no-new-privileges".to_string(),
                ]);
                for cap in &self.config.cap_add {
                    args.extend(["--cap-add".to_string(), cap.clone()]);
                }
            }
            SecurityProfile::Standard => {
                for cap in &self.config.cap_add {
                    args.extend(["--cap-add".to_string(), cap.clone()]);
                }
            }
            SecurityProfile::Privileged => {
                args.push("--privileged".to_string());
            }
        }
        args
    }
}

#[async_trait]
impl Sandbox for DockerSandbox {
    fn backend_name(&self) -> &'static str {
        self.runtime.label()
    }

    async fn ensure_ready(&self, session_key: &str) -> Result<()> {
        let name = self.container_name(session_key);
        let inspect = tokio::process::Command::new(self.runtime.cli())
            .args(["inspect", "--format", "{{.State.Running}}", &name])
            .output()
            .await;
        if let Ok(out) = inspect {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && stdout.trim() == "true" {
                return Ok(());
            }
        }

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--name".to_string(),
            name.clone(),
        ];
        args.extend(self.security_args());
        if self.config.no_network {
            args.push("--network=none".to_string());
        }
        args.extend(self.resource_args());
        let mount = self.mount_dir.display().to_string();
        args.extend(["-v".to_string(), format!("{mount}:{mount}:rw")]);
        for em in &self.extra_mounts {
            let p = em.host_path.display().to_string();
            let mode = if em.read_only { "ro" } else { "rw" };
            args.extend(["-v".to_string(), format!("{p}:{p}:{mode}")]);
        }
        args.push(self.config.image.clone());
        args.extend(["sleep".to_string(), "infinity".to_string()]);

        let out = tokio::process::Command::new(self.runtime.cli())
            .args(&args)
            .output()
            .await
            .with_context(|| format!("failed to run {}", self.runtime.cli()))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("{} run failed: {}", self.runtime.cli(), stderr.trim());
        }
        Ok(())
    }

    async fn exec(
        &self,
        session_key: &str,
        command: &str,
        opts: &SandboxExecOptions,
    ) -> Result<SandboxExecResult> {
        let name = self.container_name(session_key);
        let mut args = vec!["exec".to_string()];

        if let Some(dir) = &opts.working_dir {
            args.extend(["-w".to_string(), dir.display().to_string()]);
        }
        for (k, v) in sandbox_environment(opts, &self.config.credential_env_allowlist) {
            args.extend(["-e".to_string(), format!("{k}={v}")]);
        }
        args.push(name);
        args.extend(["sh".to_string(), "-c".to_string(), command.to_string()]);
        let child = tokio::process::Command::new(self.runtime.cli())
            .args(&args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdin(std::process::Stdio::null())
            .spawn()
            .with_context(|| format!("failed to spawn {} exec", self.runtime.cli()))?;
        match tokio::time::timeout(opts.timeout, child.wait_with_output()).await {
            Ok(Ok(output)) => Ok(SandboxExecResult {
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                exit_code: output.status.code().unwrap_or(-1),
            }),
            Ok(Err(e)) => bail!("{} exec failed: {e}", self.runtime.cli()),
            Err(_) => bail!(
                "{} exec timed out after {} seconds",
                self.runtime.cli(),
                opts.timeout.as_secs()
            ),
        }
    }
}

pub struct SandboxRouter {
    config: SandboxConfig,
    backend: Arc<dyn Sandbox>,
    /// Set when the backend is the local OS sandbox (also wraps background
    /// processes).
    local: Option<Arc<LocalSandbox>>,
    warned_missing_runtime: AtomicBool,
}

impl SandboxRouter {
    pub fn new(config: SandboxConfig, working_dir: &Path, extra_mounts: Vec<ExtraMount>) -> Self {
        let container = match (config.mode, config.backend) {
            (_, SandboxBackend::Local | SandboxBackend::Mxc) => None,
            // `mode: auto` with `backend: auto` uses the OS sandbox only: no
            // image pulls, the same files as the host.
            (SandboxMode::Auto, SandboxBackend::Auto) => None,
            (SandboxMode::Off, _) => None,
            (_, backend) => resolve_runtime(backend),
        };
        let router = if let Some(runtime) = container {
            let mount_dir = resolve_mount_dir(working_dir, &config);
            Self {
                backend: Arc::new(DockerSandbox::new(
                    runtime,
                    config.clone(),
                    mount_dir,
                    extra_mounts,
                )),
                config,
                local: None,
                warned_missing_runtime: AtomicBool::new(false),
            }
        } else {
            use crate::engine::internal::tool_runtime::local_sandbox::LocalSandboxKind;
            // `local`, or `auto` without a container runtime: the OS sandbox.
            // `mxc` stays selected when it cannot run, so that every path
            // refuses the command instead of using the host.
            let local = if config.mode == SandboxMode::Off
                || !matches!(
                    config.backend,
                    SandboxBackend::Local | SandboxBackend::Auto | SandboxBackend::Mxc
                ) {
                None
            } else if config.backend == SandboxBackend::Mxc {
                let mxc = LocalSandbox::new(LocalSandboxKind::Mxc, &config, working_dir);
                Some(Arc::new(mxc))
            } else {
                LocalSandbox::detect(&config, working_dir).map(Arc::new)
            };
            match (&local, config.mode) {
                (Some(_), _) if config.backend == SandboxBackend::Mxc => {
                    match crate::engine::internal::tool_runtime::mxc::status() {
                        Ok(_) => tracing::info!("sandbox.backend mxc: shell commands run in MXC"),
                        Err(_) => tracing::error!(
                            "{}; shell commands will be refused",
                            missing_sandbox_description(config.backend)
                        ),
                    }
                }
                (Some(local), SandboxMode::Auto) => tracing::info!(
                    backend = local.kind().name(),
                    "sandbox.mode auto: shell commands run in the local OS sandbox"
                ),
                (None, SandboxMode::Auto) => tracing::warn!(
                    "sandbox.mode auto: this machine has no OS sandbox ({}); shell commands \
                     run on the host",
                    if cfg!(windows) {
                        "Windows has none by default; use WSL2, the Docker backend, or opt in to \
                         `sandbox.backend: mxc`"
                    } else {
                        "install bubblewrap, or use a kernel with Landlock"
                    }
                ),
                (Some(local), _) if config.backend == SandboxBackend::Auto => tracing::info!(
                    backend = local.kind().name(),
                    "sandbox.backend auto: no container runtime, using the local OS sandbox"
                ),
                _ => {}
            }
            let backend: Arc<dyn Sandbox> = match &local {
                Some(local) => local.clone(),
                None => Arc::new(NoSandbox),
            };
            Self {
                config,
                backend,
                local,
                warned_missing_runtime: AtomicBool::new(false),
            }
        };
        if router.config.mode == SandboxMode::All && !router.backend.is_real() {
            let missing = missing_sandbox_description(router.config.backend);
            if router.config.require_runtime {
                tracing::error!(
                    "{missing}; shell commands will be refused (sandbox.require_runtime: true)"
                );
            } else {
                tracing::warn!(
                    "{missing}; shell commands will run on the host WITHOUT a sandbox \
                     (sandbox.require_runtime: false)"
                );
            }
        }
        router
    }

    #[cfg(test)]
    fn with_backend_for_tests(config: SandboxConfig, backend: Arc<dyn Sandbox>) -> Self {
        Self {
            config,
            backend,
            local: None,
            warned_missing_runtime: AtomicBool::new(false),
        }
    }

    /// The local OS sandbox, when that is the active backend. Background
    /// processes are spawned through it.
    pub fn local(&self) -> Option<&LocalSandbox> {
        self.local.as_deref()
    }

    pub fn mode(&self) -> SandboxMode {
        self.config.mode
    }

    /// Whether commands go through a sandbox instead of the host: the mode is
    /// not `off` and a sandbox backend can run here. Also true for `mxc` when
    /// it cannot run: it refuses the commands.
    pub fn is_active(&self) -> bool {
        self.config.mode != SandboxMode::Off && self.backend.is_real()
    }

    /// What a `sandbox: false` request needs.
    pub fn unsandboxed_requests(&self) -> UnsandboxedRequests {
        self.config.unsandboxed_requests
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }

    /// Whether the sandbox backend can run commands here.
    pub fn runtime_available(&self) -> bool {
        self.backend.is_real()
            && (self.config.backend != SandboxBackend::Mxc
                || runtime_available_for_backend(SandboxBackend::Mxc))
    }

    pub async fn exec(
        &self,
        session_key: &str,
        command: &str,
        opts: &SandboxExecOptions,
    ) -> Result<SandboxExecResult> {
        if self.config.mode == SandboxMode::Off {
            return exec_host_command(command, opts).await;
        }
        if !self.backend.is_real() {
            if self.config.mode == SandboxMode::Auto {
                // Startup already warned that this machine has no sandbox.
                return exec_host_command(command, opts).await;
            }
            let missing = missing_sandbox_description(self.config.backend);
            if self.config.require_runtime {
                bail!("sandbox is enabled but cannot run: {missing}");
            }
            if !self.warned_missing_runtime.swap(true, Ordering::Relaxed) {
                tracing::warn!("{missing}; running shell commands on the host without a sandbox");
            }
            let mut result = exec_host_command(command, opts).await?;
            // Tell the model (and the user reading the transcript) that this
            // command was not confined.
            if !result.stderr.is_empty() && !result.stderr.ends_with('\n') {
                result.stderr.push('\n');
            }
            result.stderr.push_str(UNSANDBOXED_NOTICE);
            return Ok(result);
        }
        self.backend.ensure_ready(session_key).await?;
        self.backend.exec(session_key, command, opts).await
    }
}

/// Appended to a command's stderr when `sandbox.mode: all` fell back to the
/// host (`sandbox.require_runtime: false`).
pub const UNSANDBOXED_NOTICE: &str =
    "[microclaw] note: the sandbox is unavailable; this command ran on the host without a sandbox (sandbox.require_runtime: false).";

fn sandbox_environment(
    opts: &SandboxExecOptions,
    credential_allowlist: &[String],
) -> HashMap<String, String> {
    let mut env = HashMap::new();
    for env_file in &opts.env_files {
        if let Ok(content) = std::fs::read_to_string(env_file) {
            for (key, value) in
                crate::engine::internal::tool_runtime::env_file::parse_dotenv(&content)
            {
                if sandbox_env_allowed(&key, credential_allowlist) {
                    env.insert(key, value);
                }
            }
        }
    }
    for (key, value) in &opts.envs {
        if sandbox_env_allowed(key, credential_allowlist) {
            env.insert(key.clone(), value.clone());
        }
    }
    env
}

fn sandbox_env_allowed(name: &str, credential_allowlist: &[String]) -> bool {
    if credential_allowlist
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(name))
    {
        return true;
    }
    !looks_like_credential_env(name)
}

pub(crate) fn looks_like_credential_env(name: &str) -> bool {
    let normalized = name.to_ascii_uppercase();
    normalized.ends_with("_KEY")
        || [
            "API_KEY",
            "ACCESS_KEY",
            "PRIVATE_KEY",
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PASSWD",
            "CREDENTIAL",
            "AUTHORIZATION",
        ]
        .iter()
        .any(|marker| normalized.contains(marker))
}

pub async fn exec_host_command(
    command: &str,
    opts: &SandboxExecOptions,
) -> Result<SandboxExecResult> {
    exec_host_spec(&shell_command(command), opts).await
}

async fn exec_host_spec(
    spec: &crate::engine::internal::tool_runtime::command_runner::CommandSpec,
    opts: &SandboxExecOptions,
) -> Result<SandboxExecResult> {
    let mut cmd = build_command(spec, opts.working_dir.as_deref());
    for env_file in &opts.env_files {
        if let Ok(content) = std::fs::read_to_string(env_file) {
            for (k, v) in crate::engine::internal::tool_runtime::env_file::parse_dotenv(&content) {
                cmd.env(k, v);
            }
        }
    }
    for (k, v) in &opts.envs {
        cmd.env(k, v);
    }
    spec.prepare(&mut cmd).map_err(anyhow::Error::msg)?;
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd.stdin(std::process::Stdio::null());
    let child = cmd.spawn().context("failed to start shell command")?;
    match tokio::time::timeout(opts.timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => Ok(SandboxExecResult {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            exit_code: output.status.code().unwrap_or(-1),
        }),
        Ok(Err(e)) => bail!("failed to run command: {e}"),
        Err(_) => bail!("command timed out after {} seconds", opts.timeout.as_secs()),
    }
}

/// How long a sandbox availability probe (`docker info`, a test `bwrap`
/// run) may take before it counts as unavailable.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Run a probe command with no input or output and report whether it exited
/// successfully within `timeout`. A probe that runs longer is killed and
/// counts as failed, so a stuck daemon never stalls a caller.
pub(crate) fn probe_succeeds(command: &mut std::process::Command, timeout: Duration) -> bool {
    let child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Whether `<cli> info` succeeds. Probed once per process and CLI: the
/// answer is needed at startup, by `doctor` and by every Web self-check.
fn runtime_available(cli: &str) -> bool {
    static PROBED: std::sync::OnceLock<std::sync::Mutex<HashMap<String, bool>>> =
        std::sync::OnceLock::new();
    let probed = PROBED.get_or_init(Default::default);
    if let Some(known) = probed.lock().ok().and_then(|m| m.get(cli).copied()) {
        return known;
    }
    let available = probe_succeeds(std::process::Command::new(cli).arg("info"), PROBE_TIMEOUT);
    if let Ok(mut m) = probed.lock() {
        m.insert(cli.to_string(), available);
    }
    available
}

fn resolve_mount_dir(working_dir: &Path, config: &SandboxConfig) -> PathBuf {
    let _ = std::fs::create_dir_all(working_dir);
    let canonical =
        std::fs::canonicalize(working_dir).unwrap_or_else(|_| working_dir.to_path_buf());
    if let Err(err) = validate_mount_dir(&canonical, config) {
        tracing::warn!(
            path = %canonical.display(),
            error = %err,
            "sandbox mount dir failed validation; falling back to raw working dir"
        );
        working_dir.to_path_buf()
    } else {
        canonical
    }
}

fn sanitize_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "default".into()
    } else {
        out
    }
}

const MOUNT_BLOCKED_COMPONENTS: &[&str] = &[
    ".ssh", ".gnupg", ".aws", ".azure", ".gcloud", ".kube", ".docker",
];

const MOUNT_BLOCKED_FILENAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".netrc",
    ".npmrc",
    "id_rsa",
    "id_ed25519",
    "credentials",
    "private_key",
];

fn validate_mount_dir(path: &Path, config: &SandboxConfig) -> Result<()> {
    if contains_symlink_component(path)? {
        bail!("mount path contains symlink component");
    }
    if has_sensitive_mount_component(path) {
        bail!("mount path contains sensitive component");
    }
    validate_mount_allowlist(path, config)
}

fn contains_symlink_component(path: &Path) -> Result<bool> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                cur.push(Path::new("/"));
            }
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::Normal(part) => {
                cur.push(part);
                let meta = std::fs::symlink_metadata(&cur)
                    .with_context(|| format!("failed to stat mount path '{}'", cur.display()))?;
                if meta.file_type().is_symlink() {
                    return Ok(true);
                }
            }
            Component::CurDir | Component::ParentDir => {}
        }
    }
    Ok(false)
}

fn has_sensitive_mount_component(path: &Path) -> bool {
    for component in path.components() {
        let Component::Normal(segment) = component else {
            continue;
        };
        let part = segment.to_string_lossy().to_string();
        if MOUNT_BLOCKED_COMPONENTS.contains(&part.as_str()) {
            return true;
        }
        if MOUNT_BLOCKED_FILENAMES.contains(&part.as_str()) {
            return true;
        }
    }
    false
}

fn default_allowlist_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(PathBuf::from))?;
    Some(home.join(".microclaw/sandbox-mount-allowlist.txt"))
}

fn validate_mount_allowlist(path: &Path, config: &SandboxConfig) -> Result<()> {
    let allowlist_path = config
        .mount_allowlist_path
        .as_ref()
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("MICROCLAW_SANDBOX_MOUNT_ALLOWLIST").map(PathBuf::from))
        .or_else(default_allowlist_path);
    let Some(file_path) = allowlist_path else {
        return Ok(());
    };
    if !file_path.exists() {
        return Ok(());
    }
    let content = std::fs::read_to_string(&file_path)
        .with_context(|| format!("failed reading mount allowlist '{}'", file_path.display()))?;
    let mut allowed_roots = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let candidate = PathBuf::from(line);
        let canonical = std::fs::canonicalize(&candidate).unwrap_or(candidate);
        allowed_roots.push(canonical);
    }
    if allowed_roots.is_empty() {
        // Keep compatibility: treat empty allowlist as disabled.
        return Ok(());
    }
    if allowed_roots.iter().any(|root| path.starts_with(root)) {
        Ok(())
    } else {
        bail!(
            "mount path '{}' is not allowed by '{}'",
            path.display(),
            file_path.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[cfg(unix)]
    #[test]
    fn a_probe_that_hangs_is_killed_and_counts_as_unavailable() {
        let started = std::time::Instant::now();
        assert!(!probe_succeeds(
            std::process::Command::new("sleep").arg("30"),
            Duration::from_millis(200),
        ));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(probe_succeeds(
            &mut std::process::Command::new("true"),
            Duration::from_secs(5)
        ));
        assert!(!probe_succeeds(
            &mut std::process::Command::new("false"),
            Duration::from_secs(5)
        ));
        assert!(!probe_succeeds(
            &mut std::process::Command::new("microclaw-no-such-binary"),
            Duration::from_secs(5)
        ));
    }

    #[test]
    fn test_sanitize_segment() {
        assert_eq!(sanitize_segment("Web:10001"), "web-10001");
    }

    #[test]
    fn test_router_default_backend_name() {
        // Default `mode: auto` uses the OS sandbox only.
        let router = SandboxRouter::new(SandboxConfig::default(), Path::new("./tmp"), vec![]);
        let expected = crate::engine::internal::tool_runtime::local_sandbox::detect()
            .map(|kind| kind.name())
            .unwrap_or("none");
        assert_eq!(router.backend_name(), expected);
    }

    #[tokio::test]
    async fn test_router_falls_back_to_host_when_runtime_missing_and_not_required() {
        let cfg = SandboxConfig {
            mode: SandboxMode::All,
            backend: SandboxBackend::Auto,
            require_runtime: false,
            ..SandboxConfig::default()
        };
        let router = SandboxRouter::with_backend_for_tests(cfg, Arc::new(NoSandbox));
        let opts = SandboxExecOptions {
            timeout: Duration::from_secs(2),
            working_dir: None,
            envs: HashMap::new(),
            env_files: Vec::new(),
        };
        #[cfg(target_os = "windows")]
        let command = "Write-Output -NoEnumerate microclaw-smoke";
        #[cfg(not(target_os = "windows"))]
        let command = "printf microclaw-smoke";

        let out = router.exec("chat-1", command, &opts).await;
        let out = out.expect("expected host fallback execution");
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.trim_end(), "microclaw-smoke");
        // The result says the command was not confined.
        assert!(out.stderr.contains(UNSANDBOXED_NOTICE), "{}", out.stderr);
    }

    #[tokio::test]
    async fn test_router_fails_closed_when_runtime_required_and_missing() {
        let cfg = SandboxConfig {
            mode: SandboxMode::All,
            backend: SandboxBackend::Auto,
            require_runtime: true,
            ..SandboxConfig::default()
        };
        let router = SandboxRouter::with_backend_for_tests(cfg, Arc::new(NoSandbox));
        let opts = SandboxExecOptions {
            timeout: Duration::from_secs(2),
            working_dir: None,
            envs: HashMap::new(),
            env_files: Vec::new(),
        };
        let err = router.exec("chat-1", "echo hi", &opts).await.unwrap_err();
        let err = err.to_string();
        assert!(err.contains("sandbox is enabled but cannot run"), "{err}");
        assert!(err.contains("sandbox.backend is `auto`"), "{err}");
    }

    #[test]
    fn missing_sandbox_text_names_what_is_missing() {
        assert!(missing_sandbox_description(SandboxBackend::Auto).contains("neither Docker"));
        assert!(missing_sandbox_description(SandboxBackend::Local).contains("`local`"));
        assert!(missing_sandbox_description(SandboxBackend::Podman).contains("Podman"));
        let refusal = windows_refusal(SandboxBackend::Local);
        assert!(refusal.contains("not available on Windows"), "{refusal}");
        assert!(
            refusal.contains("WSL2") && refusal.contains("Docker"),
            "{refusal}"
        );
        assert!(
            refusal.contains("`sandbox.backend: mxc`") && refusal.contains("telemetry"),
            "{refusal}"
        );
    }

    #[test]
    fn startup_check_only_refuses_on_windows() {
        let cfg = SandboxConfig {
            mode: SandboxMode::All,
            backend: SandboxBackend::Local,
            ..SandboxConfig::default()
        };
        assert_eq!(startup_check(&cfg).is_err(), cfg!(windows));
        let off = SandboxConfig::default();
        assert!(startup_check(&off).is_ok());
    }

    /// `auto` without a container runtime uses the local OS sandbox, and its
    /// commands run confined.
    #[tokio::test]
    async fn auto_backend_falls_back_to_the_local_sandbox() {
        if runtime_available("docker") {
            eprintln!("docker is running; auto picks it; skipping");
            return;
        }
        let Some(kind) = crate::engine::internal::tool_runtime::local_sandbox::detect() else {
            eprintln!("no local sandbox on this machine; skipping");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cfg = SandboxConfig {
            mode: SandboxMode::All,
            backend: SandboxBackend::Auto,
            require_runtime: true,
            ..SandboxConfig::default()
        };
        let router = SandboxRouter::new(cfg, &ws, vec![]);
        assert!(router.runtime_available());
        assert_eq!(router.backend_name(), kind.name());
        assert!(router.local().is_some());
        assert!(runtime_available_for_backend(SandboxBackend::Auto));
        let opts = SandboxExecOptions {
            timeout: Duration::from_secs(10),
            working_dir: Some(ws.clone()),
            envs: HashMap::from([
                ("PLAIN_MODE".to_string(), "fast".to_string()),
                ("PLUGIN_API_KEY".to_string(), "leaked".to_string()),
            ]),
            env_files: Vec::new(),
        };
        let out = router
            .exec(
                "chat-1",
                "echo \"$PLAIN_MODE|$PLUGIN_API_KEY\"; echo x > inside.txt",
                &opts,
            )
            .await
            .unwrap();
        assert_eq!(out.stdout.trim(), "fast|", "{}", out.stderr);
        assert!(ws.join("inside.txt").exists());
        assert!(!out.stderr.contains(UNSANDBOXED_NOTICE));
    }

    #[test]
    fn test_pick_runtime_matrix() {
        assert_eq!(
            pick_runtime(SandboxBackend::Auto, true, true),
            Some(ContainerRuntime::Docker)
        );
        assert_eq!(pick_runtime(SandboxBackend::Auto, false, true), None);
        assert_eq!(pick_runtime(SandboxBackend::Auto, false, false), None);
        assert_eq!(
            pick_runtime(SandboxBackend::Docker, true, false),
            Some(ContainerRuntime::Docker)
        );
        assert_eq!(pick_runtime(SandboxBackend::Docker, false, true), None);
        assert_eq!(
            pick_runtime(SandboxBackend::Podman, false, true),
            Some(ContainerRuntime::Podman)
        );
        assert_eq!(pick_runtime(SandboxBackend::Podman, true, false), None);
    }

    #[test]
    fn sandbox_environment_withholds_credentials_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join("plugin.env");
        std::fs::write(
            &env_file,
            "PUBLIC_MODE=fast\nSERVICE_API_KEY=do-not-forward\n",
        )
        .unwrap();
        let opts = SandboxExecOptions {
            timeout: Duration::from_secs(1),
            working_dir: None,
            envs: HashMap::from([
                ("LANG".to_string(), "C.UTF-8".to_string()),
                ("AUTH_TOKEN".to_string(), "secret".to_string()),
            ]),
            env_files: vec![env_file],
        };

        let env = sandbox_environment(&opts, &[]);

        assert_eq!(env.get("PUBLIC_MODE").map(String::as_str), Some("fast"));
        assert_eq!(env.get("LANG").map(String::as_str), Some("C.UTF-8"));
        assert!(!env.contains_key("SERVICE_API_KEY"));
        assert!(!env.contains_key("AUTH_TOKEN"));
    }

    #[test]
    fn sandbox_environment_forwards_explicitly_allowed_credential() {
        let opts = SandboxExecOptions {
            timeout: Duration::from_secs(1),
            working_dir: None,
            envs: HashMap::from([("PLUGIN_TOKEN".to_string(), "secret".to_string())]),
            env_files: Vec::new(),
        };

        let env = sandbox_environment(&opts, &["plugin_token".to_string()]);

        assert_eq!(env.get("PLUGIN_TOKEN").map(String::as_str), Some("secret"));
    }
}
