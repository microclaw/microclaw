//! Upgrade a MicroClaw 0.31.0 data directory to this version and back.
//!
//! The fixture under `tests/fixtures/upgrade-0.31/` is a config plus a
//! database whose schema was created by the real 0.31.0 binary
//! (`regenerate.sh`). The test copies it, previews the upgrade, migrates,
//! starts the server, reads the old session, history and task back over the
//! API, then rolls back and checks the files against the originals.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_microclaw");
const ENV_PASSWORD: &str = "upgrade-test-passw0rd";

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/upgrade-0.31")
}

struct Install {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    config: PathBuf,
    db: PathBuf,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Copy the fixture into a scratch directory, as a user's install would look.
fn install_fixture(port: u16) -> Install {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let runtime = root.join("microclaw.data").join("runtime");
    std::fs::create_dir_all(&runtime).unwrap();
    let config = root.join("microclaw.config.yaml");
    let text = std::fs::read_to_string(fixture_dir().join("microclaw.config.yaml"))
        .unwrap()
        .replace("web_port: 10961", &format!("web_port: {port}"));
    std::fs::write(&config, text).unwrap();
    let db = runtime.join("microclaw.db");
    std::fs::copy(fixture_dir().join("microclaw.db"), &db).unwrap();
    Install {
        _tmp: tmp,
        root,
        config,
        db,
    }
}

fn microclaw(install: &Install) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(&install.root)
        .env("MICROCLAW_CONFIG", &install.config)
        .env_remove("MICROCLAW_WEB_PASSWORD")
        .env("NO_COLOR", "1");
    cmd
}

fn run(install: &Install, args: &[&str]) -> (i32, String) {
    run_with(microclaw(install).args(args))
}

fn run_with(cmd: &mut Command) -> (i32, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = cmd.output().unwrap();
    (
        status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        ),
    )
}

/// Every table's rows plus the schema objects, as comparable text.
fn logical_dump(db: &Path) -> BTreeMap<String, Vec<String>> {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut out = BTreeMap::new();
    let mut schema: Vec<String> = conn
        .prepare("SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_master")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    schema.sort();
    out.insert("<schema>".to_string(), schema);
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name NOT LIKE 'sqlite_%' AND sql NOT LIKE 'CREATE VIRTUAL%'",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for table in tables {
        let mut stmt = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let columns = stmt.column_count();
        let mut rows: Vec<String> = stmt
            .query_map([], |row| {
                Ok((0..columns)
                    .map(|i| format!("{:?}", row.get_ref(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows.sort();
        out.insert(table, rows);
    }
    out
}

fn schema_version(db: &Path) -> i64 {
    rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row(
            "SELECT value FROM db_meta WHERE key = 'schema_version'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
        .parse()
        .unwrap()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_server(install: &Install, port: u16) -> Server {
    let child = microclaw(install)
        .arg("start")
        .env("MICROCLAW_WEB_PASSWORD", ENV_PASSWORD)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let server = Server(child);
    let client = reqwest::blocking::Client::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(resp) = client
            .get(format!("http://127.0.0.1:{port}/health"))
            .timeout(Duration::from_secs(2))
            .send()
        {
            if resp.status().is_success() {
                return server;
            }
        }
        assert!(
            Instant::now() < deadline,
            "server did not become healthy within 60s"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn fixture_is_a_real_031_data_directory() {
    assert_eq!(schema_version(&fixture_dir().join("microclaw.db")), 44);
    let config = std::fs::read_to_string(fixture_dir().join("microclaw.config.yaml")).unwrap();
    assert!(!config.contains("version:"));
    assert!(
        !config.contains("sk-"),
        "the fixture must not hold credentials"
    );
}

#[test]
fn upgrade_031_data_dir_dry_run_migrate_start_and_roll_back() {
    let port = free_port();
    let install = install_fixture(port);
    let original_config = std::fs::read(&install.config).unwrap();
    let original_db_bytes = std::fs::read(&install.db).unwrap();
    let original_dump = logical_dump(&install.db);

    // --- 1. dry run: every documented finding, and nothing changes ---------
    let (code, out) = run(&install, &["upgrade", "--dry-run"]);
    assert_eq!(code, 1, "action needed:\n{out}");
    for expected in [
        "database: schema v44 -> v50",
        "[database-migration]",
        "[config-keys] 3 config key(s) removed or renamed",
        "`timezone` (top level)",
        "renamed key `bot_username` (top level): moved to `channels.<name>.bot_username`",
        "override_timezone",
        "`web_auth_token` (top level)",
        "[config-version]",
        "[removed-channels] 1 configured channel(s) no longer exist: dingtalk",
        // The webhook account that replaces it, from the user's settings.
        "channels:\n            webhook:\n              accounts:\n                dingtalk:\n",
        "(was POST /dingtalk/messages with x-dingtalk-webhook-token)",
        "[default-password]",
        "web_host is 0.0.0.0 (not loopback)",
        "[api-clients]",
        "[scheduled-tasks]",
        "https://microclaw.org/docs/upgrade-1.0#config-keys",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }
    assert_eq!(std::fs::read(&install.config).unwrap(), original_config);
    assert_eq!(std::fs::read(&install.db).unwrap(), original_db_bytes);
    assert!(!install.root.join("microclaw.data/backups").exists());

    let (code, json) = run(&install, &["upgrade", "--dry-run", "--json"]);
    assert_eq!(code, 1);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["exit_code"], 1);
    assert_eq!(parsed["report"]["schema_from"], 44);

    // The un-migrated config is refused by a normal start, with the fix.
    let (code, out) = run(&install, &["config", "check"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("timezone") && out.contains("override_timezone"),
        "{out}"
    );

    // --- 2. migrate: backup first, then config and schema ------------------
    let (code, out) = run(&install, &["upgrade", "--migrate"]);
    assert_eq!(code, 1, "manual items remain:\n{out}");
    assert!(
        out.contains("Database: migrated schema v44 -> v50"),
        "{out}"
    );
    assert!(out.contains("Config: version: 1 added"), "{out}");
    assert!(
        out.contains("Config: bot_username: moved to channels.web.bot_username"),
        "{out}"
    );
    assert!(out.contains("[removed-channels]"), "{out}");
    assert!(!out.contains("[config-keys]"), "{out}");
    assert_eq!(schema_version(&install.db), 50);

    let backups: Vec<PathBuf> = std::fs::read_dir(install.root.join("microclaw.data/backups"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(backups.len(), 1);
    let backup_name = backups[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(backup_name.contains("-0.31.0-to-"), "{backup_name}");
    assert_eq!(
        std::fs::read(backups[0].join("config.yaml")).unwrap(),
        original_config
    );
    assert_eq!(
        logical_dump(&backups[0].join("microclaw.db")),
        original_dump
    );
    assert!(backups[0].join("manifest.json").is_file());

    // What the guide tells the user to do by hand for the removed channel.
    // `--migrate` keeps the file's line endings; on Windows the checkout gives
    // the fixture CRLF, so compare with LF line endings.
    let migrated = std::fs::read_to_string(&install.config)
        .unwrap()
        .replace("\r\n", "\n");
    assert!(migrated.contains("\nversion: 1\n"));
    assert!(migrated.contains("# timezone: \"Asia/Shanghai\""));
    assert!(
        migrated.contains("  web:\n    enabled: true\n    bot_username: fixture_bot\n"),
        "{migrated}"
    );
    assert!(!migrated.contains("\nbot_username:"), "{migrated}");
    let cut = migrated.find("  dingtalk:").unwrap();
    std::fs::write(&install.config, &migrated[..cut]).unwrap();

    // With a password supplied the way a container would, nothing is left.
    let (code, out) = run_with(
        microclaw(&install)
            .args(["upgrade", "--dry-run"])
            .env("MICROCLAW_WEB_PASSWORD", ENV_PASSWORD),
    );
    assert_eq!(code, 0, "nothing to do:\n{out}");
    assert!(out.contains("Result: nothing to do."), "{out}");
    let (code, out) = run(&install, &["config", "check"]);
    assert_eq!(code, 0, "{out}");

    // --- 3. start the runtime and read the 0.31 data back -------------------
    {
        let _server = start_server(&install, port);
        let base = format!("http://127.0.0.1:{port}");
        let client = reqwest::blocking::Client::new();

        // The default password is gone: the environment one was applied.
        let refused = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&serde_json::json!({ "password": "helloworld" }))
            .send()
            .unwrap();
        assert_eq!(refused.status().as_u16(), 401);
        let login: serde_json::Value = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&serde_json::json!({ "password": ENV_PASSWORD }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        let cookie = format!("mc_session={}", login["session_id"].as_str().unwrap());
        let get = |path: &str| -> serde_json::Value {
            let resp = client
                .get(format!("{base}{path}"))
                .header("cookie", &cookie)
                .send()
                .unwrap();
            assert!(resp.status().is_success(), "{path}: {}", resp.status());
            resp.json().unwrap()
        };

        let sessions = get("/api/v1/sessions");
        let keys: Vec<&str> = sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["session_key"].as_str())
            .collect();
        assert!(keys.contains(&"ops") && keys.contains(&"notes"), "{keys:?}");

        let history = get("/api/v1/sessions/history?session_key=ops");
        let texts: Vec<&str> = history["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["content"].as_str())
            .collect();
        assert!(
            texts.contains(&"Checklist from 0.31: build, smoke test, tag."),
            "{texts:?}"
        );

        let tasks = get("/api/v1/tasks");
        let task = tasks["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == 7)
            .expect("the 0.31 task survives");
        assert_eq!(task["prompt"], "Post the weekly deploy summary");
        assert_eq!(task["kind"], "agent");
        assert_eq!(task["status"], "active");
        assert_eq!(task["run_count"], 3);

        // Runs recorded by 0.31 gained a state from their old success flag.
        let runs = get("/api/v1/tasks/7/runs");
        let states: Vec<(&str, &str)> = runs["runs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["result_summary"].as_str().unwrap(),
                    r["status"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            states,
            vec![
                ("Weekly summary posted", "succeeded"),
                ("Error: provider timeout", "failed")
            ]
        );

        // The old unversioned path names the new API.
        let gone = client.get(format!("{base}/api/sessions")).send().unwrap();
        assert_eq!(gone.status().as_u16(), 410);
    }

    // --- 4. roll back: files equal the originals ----------------------------
    let (code, out) = run(&install, &["upgrade", "--rollback"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(&backup_name), "{out}");
    assert!(out.contains("MICROCLAW_VERSION"), "{out}");
    assert!(out.contains("0.31.0"), "{out}");
    assert_eq!(
        std::fs::read(&install.config).unwrap(),
        original_config,
        "the config is byte-identical to the 0.31 one"
    );
    assert_eq!(schema_version(&install.db), 44);
    assert_eq!(
        logical_dump(&install.db),
        original_dump,
        "every table and schema object equals the 0.31 original"
    );
    for side in ["microclaw.db-wal", "microclaw.db-shm"] {
        assert!(
            !install.db.with_file_name(side).exists(),
            "{side} left behind"
        );
    }

    // The restored directory is a 0.31 directory again: same preview.
    let (code, out) = run(&install, &["upgrade", "--dry-run"]);
    assert_eq!(code, 1);
    assert!(out.contains("database: schema v44 -> v50"), "{out}");
}

#[test]
fn starting_on_031_data_takes_a_backup_before_migrating() {
    // No `upgrade --migrate`: the user just starts the new binary. A config
    // without removed keys loads, and the first database open is preceded by
    // an automatic backup.
    let port = free_port();
    let install = install_fixture(port);
    let clean: String = std::fs::read_to_string(&install.config)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("timezone:") && !l.starts_with("web_auth_token:"))
        .map(|l| format!("{l}\n"))
        .collect();
    let cut = clean.find("  dingtalk:").unwrap();
    std::fs::write(&install.config, &clean[..cut]).unwrap();
    let before = logical_dump(&install.db);

    drop(start_server(&install, port));

    assert_eq!(schema_version(&install.db), 50);
    let backups: Vec<PathBuf> = std::fs::read_dir(install.root.join("microclaw.data/backups"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(backups.len(), 1, "exactly one automatic backup");
    assert_eq!(logical_dump(&backups[0].join("microclaw.db")), before);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(backups[0].join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schema_from"], 44);
    assert_eq!(manifest["app_from"], "0.31.0");

    // A second start has nothing to migrate and takes no second backup.
    drop(start_server(&install, port));
    assert_eq!(
        std::fs::read_dir(install.root.join("microclaw.data/backups"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn weixin_and_irc_sections_are_refused_and_dry_run_prints_the_webhook_replacement() {
    // Both channels were removed in 1.1.1; a 1.x config that still has them
    // (IRC with its old `experimental: true` opt-in) no longer loads.
    let port = free_port();
    let install = install_fixture(port);
    let config = format!(
        "version: 1\nllm_provider: anthropic\napi_key: fixture-placeholder-key\ndata_dir: \"./microclaw.data\"\nweb_port: {port}\nchannels:\n  web:\n    enabled: true\n  weixin:\n    enabled: true\n    webhook_token: wx-placeholder\n    allowed_user_ids: \"alice@im.wechat\"\n  irc:\n    enabled: true\n    experimental: true\n    server: irc.example.invalid\n    nick: claw\n    channels: \"#general\"\n"
    );
    std::fs::write(&install.config, config).unwrap();

    let (code, out) = run(&install, &["config", "check"]);
    assert_ne!(code, 0, "{out}");
    for expected in [
        "channels.weixin: the Weixin (WeChat) channel was removed in MicroClaw 1.1.1",
        "channels.irc: the IRC channel was removed in MicroClaw 1.1.1",
        "channels.webhook.accounts.weixin",
        "channels.webhook.accounts.irc",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }

    let (code, out) = run(&install, &["upgrade", "--dry-run"]);
    assert_eq!(code, 1, "action needed:\n{out}");
    for expected in [
        "[removed-channels] 2 configured channel(s) no longer exist: weixin, irc",
        "webhook:\n              accounts:\n                weixin:\n",
        "(was POST /weixin/messages with x-weixin-webhook-token)",
        "allowed_senders: [\"alice@im.wechat\"]",
        "webhook:\n              accounts:\n                irc:\n",
        "your bridge connects to irc.example.invalid:6667 (tls: false) as claw and joins #general",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }
    assert!(
        !out.contains("wx-placeholder"),
        "secrets are not printed:\n{out}"
    );
}

#[test]
fn data_directory_older_than_031_is_refused_with_the_install_command() {
    let port = free_port();
    let install = install_fixture(port);
    let conn = rusqlite::Connection::open(&install.db).unwrap();
    conn.execute(
        "UPDATE db_meta SET value = '43' WHERE key = 'schema_version'",
        [],
    )
    .unwrap();
    drop(conn);
    let before = logical_dump(&install.db);

    let (code, out) = run(&install, &["upgrade", "--dry-run"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("[below-baseline]"), "{out}");
    assert!(
        out.contains("MICROCLAW_VERSION=0.31.0") || out.contains("MICROCLAW_VERSION='0.31.0'"),
        "{out}"
    );

    let (code, out) = run(&install, &["upgrade", "--migrate"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("0.31.0"), "{out}");
    assert_eq!(logical_dump(&install.db), before, "nothing was changed");
    assert!(!install.root.join("microclaw.data/backups").exists());
}

#[test]
fn schema_built_by_031_then_migrated_equals_a_fresh_database() {
    // The proof that the pre-baseline migration text is only needed to build
    // new databases: a database created by 0.31.0 and migrated by this
    // version has exactly the schema objects of one created by this version.
    let install = install_fixture(free_port());
    let (code, out) = run(&install, &["upgrade", "--migrate"]);
    assert_ne!(code, 2, "{out}");

    let fresh = tempfile::tempdir().unwrap();
    drop(microclaw_server::db::Database::new(fresh.path().to_str().unwrap()).unwrap());

    let normalize = |db: &Path| -> Vec<String> {
        logical_dump(db)
            .remove("<schema>")
            .unwrap()
            .into_iter()
            .map(|sql| sql.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    };
    assert_eq!(
        normalize(&install.db),
        normalize(&fresh.path().join("microclaw.db"))
    );
}

#[test]
fn a_feishu_section_is_refused_and_dry_run_prints_the_webhook_replacement() {
    // The Feishu / Lark channel was removed in 1.8.0.
    let port = free_port();
    let install = install_fixture(port);
    let config = format!(
        "version: 1\nllm_provider: anthropic\napi_key: fixture-placeholder-key\ndata_dir: \"./microclaw.data\"\nweb_port: {port}\nchannels:\n  web:\n    enabled: true\n  feishu:\n    enabled: true\n    app_id: cli_placeholder\n    app_secret: fs-placeholder\n    domain: lark\n    allowed_chats: [oc_1]\n"
    );
    std::fs::write(&install.config, config).unwrap();

    let (code, out) = run(&install, &["config", "check"]);
    assert_ne!(code, 0, "{out}");
    for expected in [
        "channels.feishu: the Feishu / Lark channel was removed in MicroClaw 1.8.0",
        "channels.webhook.accounts.feishu",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }

    let (code, out) = run(&install, &["upgrade", "--dry-run"]);
    assert_eq!(code, 1, "action needed:\n{out}");
    for expected in [
        "[removed-channels] 1 configured channel(s) no longer exist: feishu",
        "accounts:\n                feishu:\n",
        "(was a direct connection from MicroClaw to feishu)",
        "(domain: lark)",
        "allowed_chats has no equivalent",
        "no approval buttons",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }
    assert!(
        !out.contains("fs-placeholder"),
        "secrets are not printed:\n{out}"
    );
}
