//! Timestamped copies of the config file, taken before setup rewrites it.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use microclaw::protocol::error::MicroClawError;

pub(crate) const CONFIG_BACKUP_DIR_NAME: &str = "microclaw.config.backups";

pub(crate) const MAX_CONFIG_BACKUPS: usize = 50;

pub(crate) fn config_backup_dir_for(path: &Path) -> PathBuf {
    path.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(CONFIG_BACKUP_DIR_NAME)
}

pub(crate) fn prune_old_config_backups(
    backup_dir: &Path,
    file_name: &str,
    keep_latest: usize,
) -> Result<(), MicroClawError> {
    let prefix = format!("{file_name}.bak.");
    let mut entries = Vec::new();
    for entry in fs::read_dir(backup_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(&prefix) {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        entries.push((modified, entry.path()));
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    for (_, path) in entries.into_iter().skip(keep_latest) {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

pub(crate) fn create_config_backup(path: &Path) -> Result<Option<String>, MicroClawError> {
    if !path.exists() {
        return Ok(None);
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("microclaw.config.yaml");
    let backup_dir = config_backup_dir_for(path);
    fs::create_dir_all(&backup_dir).map_err(|e| {
        MicroClawError::Config(format!(
            "Failed to create config backup dir {}: {}",
            backup_dir.display(),
            e
        ))
    })?;
    let ts = Utc::now().format("%Y%m%d%H%M%S").to_string();
    let backup_path = backup_dir.join(format!("{file_name}.bak.{ts}"));
    fs::copy(path, &backup_path).map_err(|e| {
        MicroClawError::Config(format!(
            "Failed to write config backup {}: {}",
            backup_path.display(),
            e
        ))
    })?;
    let _ = prune_old_config_backups(&backup_dir, file_name, MAX_CONFIG_BACKUPS);
    Ok(Some(backup_path.display().to_string()))
}
