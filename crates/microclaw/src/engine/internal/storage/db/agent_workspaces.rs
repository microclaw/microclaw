use super::*;

/// One external-agent run's git worktree (schema v50).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentWorkspaceRecord {
    pub run_id: String,
    pub chat_id: i64,
    pub target: String,
    pub repo: String,
    pub worktree: String,
    pub branch: String,
    pub base_commit: String,
    pub head_commit: Option<String>,
    pub scope: Vec<String>,
    pub read_only: bool,
    pub session_id: Option<String>,
    /// `active` (the run is going), `finished` (branch ready), `merged`,
    /// `discarded`.
    pub state: String,
    pub files: Vec<String>,
    pub insertions: i64,
    pub deletions: i64,
    pub out_of_scope: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

fn list_from_json(text: String) -> Vec<String> {
    serde_json::from_str(&text).unwrap_or_default()
}

const COLUMNS: &str = "run_id, chat_id, target, repo, worktree, branch, base_commit, head_commit, \
     scope_json, read_only, session_id, state, files_json, insertions, deletions, \
     out_of_scope_json, created_at, updated_at";

fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentWorkspaceRecord> {
    Ok(AgentWorkspaceRecord {
        run_id: row.get(0)?,
        chat_id: row.get(1)?,
        target: row.get(2)?,
        repo: row.get(3)?,
        worktree: row.get(4)?,
        branch: row.get(5)?,
        base_commit: row.get(6)?,
        head_commit: row.get(7)?,
        scope: list_from_json(row.get(8)?),
        read_only: row.get::<_, i64>(9)? != 0,
        session_id: row.get(10)?,
        state: row.get(11)?,
        files: list_from_json(row.get(12)?),
        insertions: row.get(13)?,
        deletions: row.get(14)?,
        out_of_scope: list_from_json(row.get(15)?),
        created_at: row.get(16)?,
        updated_at: row.get(17)?,
    })
}

impl Database {
    /// Record a run's workspace as `active`. A row with an empty `repo` is a
    /// run without a worktree that still wants its session id kept.
    pub fn insert_agent_workspace(&self, rec: &AgentWorkspaceRecord) -> Result<(), MicroClawError> {
        let conn = self.lock_conn();
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR REPLACE INTO agent_workspaces(run_id, chat_id, target, repo, worktree, branch,
                base_commit, scope_json, read_only, session_id, state, created_at, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active', ?11, ?11)",
            params![
                rec.run_id,
                rec.chat_id,
                rec.target,
                rec.repo,
                rec.worktree,
                rec.branch,
                rec.base_commit,
                serde_json::to_string(&rec.scope).unwrap_or_else(|_| "[]".into()),
                rec.read_only as i64,
                rec.session_id,
                now
            ],
        )?;
        Ok(())
    }

    pub fn set_agent_workspace_session(
        &self,
        run_id: &str,
        session_id: &str,
    ) -> Result<(), MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE agent_workspaces SET session_id=?2, updated_at=?3 WHERE run_id=?1",
            params![run_id, session_id, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Close an active workspace with what the run left on its branch.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_agent_workspace(
        &self,
        run_id: &str,
        state: &str,
        head_commit: Option<&str>,
        files: &[String],
        insertions: i64,
        deletions: i64,
        out_of_scope: &[String],
    ) -> Result<(), MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE agent_workspaces SET state=?2, head_commit=?3, files_json=?4, insertions=?5,
                deletions=?6, out_of_scope_json=?7, updated_at=?8 WHERE run_id=?1",
            params![
                run_id,
                state,
                head_commit,
                serde_json::to_string(files).unwrap_or_else(|_| "[]".into()),
                insertions,
                deletions,
                serde_json::to_string(out_of_scope).unwrap_or_else(|_| "[]".into()),
                chrono::Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn set_agent_workspace_state(
        &self,
        run_id: &str,
        state: &str,
    ) -> Result<(), MicroClawError> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE agent_workspaces SET state=?2, updated_at=?3 WHERE run_id=?1",
            params![run_id, state, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_agent_workspace(
        &self,
        run_id: &str,
    ) -> Result<Option<AgentWorkspaceRecord>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM agent_workspaces WHERE run_id=?1"
        ))?;
        let mut rows = stmt.query_map(params![run_id], from_row)?;
        Ok(rows.next().transpose()?)
    }

    /// A chat's workspaces, newest first.
    pub fn list_agent_workspaces_for_chat(
        &self,
        chat_id: i64,
        limit: usize,
    ) -> Result<Vec<AgentWorkspaceRecord>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM agent_workspaces WHERE chat_id=?1
             ORDER BY created_at DESC, rowid DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![chat_id, limit as i64], from_row)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Writers still running in a repository (any chat).
    pub fn list_active_writers_in_repo(
        &self,
        repo: &str,
    ) -> Result<Vec<AgentWorkspaceRecord>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM agent_workspaces
             WHERE repo=?1 AND state='active' AND read_only=0 ORDER BY created_at"
        ))?;
        let rows = stmt.query_map(params![repo], from_row)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Unanswered external-agent permission requests of a chat, per run.
    pub fn pending_approval_counts(
        &self,
        chat_id: i64,
    ) -> Result<std::collections::HashMap<String, i64>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT run_id, COUNT(*) FROM pending_approvals
             WHERE chat_id=?1 AND status='pending' AND run_id IS NOT NULL GROUP BY run_id",
        )?;
        let rows = stmt.query_map(params![chat_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Workspaces still `active` (after a restart: runs the restart cut off).
    pub fn list_active_agent_workspaces(
        &self,
    ) -> Result<Vec<AgentWorkspaceRecord>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM agent_workspaces WHERE state='active' ORDER BY created_at"
        ))?;
        let rows = stmt.query_map([], from_row)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_goes_from_active_to_finished_and_keeps_its_scope() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(dir.path().to_str().unwrap()).unwrap();
        let rec = AgentWorkspaceRecord {
            run_id: "subrun-1".into(),
            chat_id: 7,
            target: "claude".into(),
            repo: "/r".into(),
            worktree: "/w/1".into(),
            branch: "microclaw/1".into(),
            base_commit: "abc".into(),
            head_commit: None,
            scope: vec!["src/web".into()],
            read_only: false,
            session_id: None,
            state: String::new(),
            files: vec![],
            insertions: 0,
            deletions: 0,
            out_of_scope: vec![],
            created_at: String::new(),
            updated_at: String::new(),
        };
        db.insert_agent_workspace(&rec).unwrap();
        db.set_agent_workspace_session("subrun-1", "sess-9")
            .unwrap();
        assert_eq!(db.list_active_writers_in_repo("/r").unwrap().len(), 1);
        assert_eq!(db.list_active_agent_workspaces().unwrap().len(), 1);
        db.finish_agent_workspace(
            "subrun-1",
            "finished",
            Some("def"),
            &["src/web/a.rs".into(), "README.md".into()],
            5,
            2,
            &["README.md".into()],
        )
        .unwrap();
        let got = db.get_agent_workspace("subrun-1").unwrap().unwrap();
        assert_eq!(got.state, "finished");
        assert_eq!(got.session_id.as_deref(), Some("sess-9"));
        assert_eq!(got.scope, vec!["src/web".to_string()]);
        assert_eq!(got.out_of_scope, vec!["README.md".to_string()]);
        assert_eq!((got.insertions, got.deletions), (5, 2));
        assert!(db.list_active_writers_in_repo("/r").unwrap().is_empty());
        assert_eq!(db.list_agent_workspaces_for_chat(7, 10).unwrap().len(), 1);
    }
}
