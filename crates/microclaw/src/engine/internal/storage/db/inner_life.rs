//! Inner life (schema v48): dream runs, agenda items and the proactive log.

use super::memstore::{query_value, sqlp, MemExec, SqlRow};
use super::*;
use serde::{Deserialize, Serialize};

/// One change a dreaming pass made, kept with what it replaced so the run
/// can be undone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DreamChange {
    /// A memory was archived (a duplicate, a lost conflict or a weak memory).
    Archive {
        memory_id: i64,
        content: String,
        reason: String,
    },
    /// A memory's text was rewritten (the survivor of a merge).
    Rewrite {
        memory_id: i64,
        before: String,
        after: String,
        reason: String,
    },
    /// An open loop was added to the agenda.
    OpenLoop {
        agenda_id: i64,
        content: String,
        reason: String,
    },
    /// An open loop was closed (it was answered or done).
    CloseLoop { agenda_id: i64, reason: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct DreamRun {
    pub id: i64,
    pub chat_id: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
    /// `running`, `applied`, `nothing`, `refused`, `failed`, `skipped_budget`.
    pub status: String,
    pub model: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub memories_seen: i64,
    pub summary: Option<String>,
    pub changes: Vec<DreamChange>,
    pub error: Option<String>,
    pub undone_at: Option<String>,
}

/// Agenda item kinds.
pub const AGENDA_OPEN_LOOP: &str = "open_loop";
pub const AGENDA_INTENT: &str = "intent";
pub const AGENDA_WATCH: &str = "watch";

#[derive(Debug, Clone, Serialize)]
pub struct AgendaItem {
    pub id: i64,
    pub chat_id: i64,
    /// `open_loop`, `intent` or `watch`.
    pub kind: String,
    pub content: String,
    pub sender: Option<String>,
    /// For a watch: the word or phrase that fires it.
    pub watch_pattern: Option<String>,
    pub due_at: Option<String>,
    /// `open`, `done` or `dropped`.
    pub status: String,
    /// `dream:<run>`, `tool`, `user`, `api`.
    pub origin: String,
    pub source_message_id: Option<String>,
    pub last_triggered_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct NewAgendaItem {
    pub chat_id: i64,
    pub kind: String,
    pub content: String,
    pub sender: Option<String>,
    pub watch_pattern: Option<String>,
    pub due_at: Option<String>,
    pub origin: String,
    pub source_message_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProactiveLog {
    pub id: i64,
    pub chat_id: i64,
    pub created_at: String,
    /// `agenda_due`, `watch`, `group`, `idle`.
    pub trigger: String,
    /// `spoke`, `silent`, `skipped_budget`, `skipped_quiet`, `skipped_rate`,
    /// `failed`.
    pub decision: String,
    pub motive: Option<f64>,
    pub reason: Option<String>,
    pub agenda_item_id: Option<i64>,
    pub tokens: i64,
}

const AGENDA_COLUMNS: &str = "id, chat_id, kind, content, sender, watch_pattern, due_at, status, \
     origin, source_message_id, last_triggered_at, created_at, updated_at";

fn agenda_from_row(row: &SqlRow) -> Result<AgendaItem, MicroClawError> {
    Ok(AgendaItem {
        id: row.get(0)?,
        chat_id: row.get(1)?,
        kind: row.get(2)?,
        content: row.get(3)?,
        sender: row.get(4)?,
        watch_pattern: row.get(5)?,
        due_at: row.get(6)?,
        status: row.get(7)?,
        origin: row.get(8)?,
        source_message_id: row.get(9)?,
        last_triggered_at: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

const DREAM_COLUMNS: &str = "id, chat_id, started_at, finished_at, status, model, input_tokens, \
     output_tokens, memories_seen, summary, changes_json, error, undone_at";

fn dream_from_row(row: &SqlRow) -> Result<DreamRun, MicroClawError> {
    let changes_json: String = row.get(10)?;
    Ok(DreamRun {
        id: row.get(0)?,
        chat_id: row.get(1)?,
        started_at: row.get(2)?,
        finished_at: row.get(3)?,
        status: row.get(4)?,
        model: row.get(5)?,
        input_tokens: row.get(6)?,
        output_tokens: row.get(7)?,
        memories_seen: row.get(8)?,
        summary: row.get(9)?,
        changes: serde_json::from_str(&changes_json).unwrap_or_default(),
        error: row.get(11)?,
        undone_at: row.get(12)?,
    })
}

fn insert_agenda(
    tx: &mut dyn MemExec,
    item: &NewAgendaItem,
    now: &str,
) -> Result<i64, MicroClawError> {
    tx.insert_id(
        "INSERT INTO agenda_items (chat_id, kind, content, sender, watch_pattern, due_at,
             status, origin, source_message_id, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', ?7, ?8, ?9, ?9)
         RETURNING id",
        sqlp![
            item.chat_id,
            &item.kind,
            &item.content,
            &item.sender,
            &item.watch_pattern,
            &item.due_at,
            &item.origin,
            &item.source_message_id,
            now
        ],
    )
}

/// A planned dreaming change, before it has an agenda id.
#[derive(Debug, Clone, PartialEq)]
pub enum PlannedDreamChange {
    Archive {
        memory_id: i64,
        reason: String,
    },
    Rewrite {
        memory_id: i64,
        after: String,
        reason: String,
    },
    OpenLoop {
        item: NewAgendaItem,
        reason: String,
    },
    CloseLoop {
        agenda_id: i64,
        reason: String,
    },
}

impl PartialEq for NewAgendaItem {
    fn eq(&self, other: &Self) -> bool {
        self.chat_id == other.chat_id
            && self.kind == other.kind
            && self.content == other.content
            && self.sender == other.sender
            && self.due_at == other.due_at
    }
}

impl Database {
    // ---------------------------------------------------------------- dreams

    /// Open a dream run with the snapshot of the memories it read.
    pub fn start_dream_run(
        &self,
        chat_id: i64,
        snapshot_json: &str,
        memories_seen: usize,
    ) -> Result<i64, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        self.memory(|tx| {
            tx.insert_id(
                "INSERT INTO dream_runs (chat_id, started_at, status, memories_seen, snapshot_json)
                 VALUES (?1, ?2, 'running', ?3, ?4)
                 RETURNING id",
                sqlp![chat_id, &now, memories_seen as i64, snapshot_json],
            )
        })
    }

    /// Close a dream run without applying anything.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_dream_run(
        &self,
        id: i64,
        status: &str,
        model: Option<&str>,
        input_tokens: i64,
        output_tokens: i64,
        summary: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        self.memory(|tx| {
            tx.execute(
                "UPDATE dream_runs SET finished_at = ?1, status = ?2, model = ?3,
                     input_tokens = ?4, output_tokens = ?5, summary = ?6, error = ?7
                 WHERE id = ?8",
                sqlp![
                    &now,
                    status,
                    model,
                    input_tokens,
                    output_tokens,
                    summary,
                    error,
                    id
                ],
            )?;
            Ok(())
        })
    }

    /// Apply a dream plan in one transaction (all or nothing) and record
    /// what changed on the run. Memories touched get
    /// `origin_detail = dream:<run>`. Returns the recorded changes.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_dream_run(
        &self,
        run_id: i64,
        chat_id: i64,
        plan: &[PlannedDreamChange],
        model: Option<&str>,
        input_tokens: i64,
        output_tokens: i64,
        summary: &str,
    ) -> Result<Vec<DreamChange>, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        let origin = format!("dream:{run_id}");
        self.memory(|tx| {
            let mut changes = Vec::new();
            for step in plan {
                match step {
                    PlannedDreamChange::Archive { memory_id, reason } => {
                        let content: Option<String> = query_value(
                            tx,
                            "SELECT content FROM memories
                             WHERE id = ?1 AND chat_id = ?2 AND is_archived = 0",
                            sqlp![*memory_id, chat_id],
                        )?;
                        let Some(content) = content else { continue };
                        tx.execute(
                            "UPDATE memories SET is_archived = 1, archived_at = ?1, updated_at = ?1,
                                 origin_detail = ?2
                             WHERE id = ?3",
                            sqlp![&now, &origin, *memory_id],
                        )?;
                        changes.push(DreamChange::Archive {
                            memory_id: *memory_id,
                            content,
                            reason: reason.clone(),
                        });
                    }
                    PlannedDreamChange::Rewrite {
                        memory_id,
                        after,
                        reason,
                    } => {
                        let before: Option<String> = query_value(
                            tx,
                            "SELECT content FROM memories
                             WHERE id = ?1 AND chat_id = ?2 AND is_archived = 0",
                            sqlp![*memory_id, chat_id],
                        )?;
                        let Some(before) = before else { continue };
                        if before == *after {
                            continue;
                        }
                        tx.execute(
                            "UPDATE memories SET content = ?1, updated_at = ?2,
                                 embedding_model = NULL, origin_detail = ?3
                             WHERE id = ?4",
                            sqlp![after, &now, &origin, *memory_id],
                        )?;
                        changes.push(DreamChange::Rewrite {
                            memory_id: *memory_id,
                            before,
                            after: after.clone(),
                            reason: reason.clone(),
                        });
                    }
                    PlannedDreamChange::OpenLoop { item, reason } => {
                        let mut item = item.clone();
                        item.origin = origin.clone();
                        let agenda_id = insert_agenda(tx, &item, &now)?;
                        changes.push(DreamChange::OpenLoop {
                            agenda_id,
                            content: item.content.clone(),
                            reason: reason.clone(),
                        });
                    }
                    PlannedDreamChange::CloseLoop { agenda_id, reason } => {
                        let n = tx.execute(
                            "UPDATE agenda_items SET status = 'done', updated_at = ?1
                             WHERE id = ?2 AND chat_id = ?3 AND status = 'open'",
                            sqlp![&now, *agenda_id, chat_id],
                        )?;
                        if n > 0 {
                            changes.push(DreamChange::CloseLoop {
                                agenda_id: *agenda_id,
                                reason: reason.clone(),
                            });
                        }
                    }
                }
            }
            let status = if changes.is_empty() {
                "nothing"
            } else {
                "applied"
            };
            let changes_json = serde_json::to_string(&changes)?;
            tx.execute(
                "UPDATE dream_runs SET finished_at = ?1, status = ?2, model = ?3,
                     input_tokens = ?4, output_tokens = ?5, summary = ?6, changes_json = ?7
                 WHERE id = ?8",
                sqlp![
                    &now,
                    status,
                    model,
                    input_tokens,
                    output_tokens,
                    summary,
                    changes_json,
                    run_id
                ],
            )?;
            Ok(changes)
        })
    }

    /// Reverse an applied dream run: archived memories come back, rewritten
    /// ones get their old text, opened loops are dropped and closed ones
    /// reopened. A memory edited after the dream keeps the newer edit.
    /// Returns how many changes were reversed, or `None` when the run does
    /// not exist, belongs to another chat or was already undone.
    pub fn undo_dream_run(
        &self,
        run_id: i64,
        chat_id: Option<i64>,
    ) -> Result<Option<usize>, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        let origin = format!("dream:{run_id}");
        let undo_origin = format!("dream_undo:{run_id}");
        self.memory(|tx| {
            let Some(row) = tx.query_opt(
                "SELECT chat_id, changes_json, undone_at FROM dream_runs WHERE id = ?1",
                sqlp![run_id],
            )?
            else {
                return Ok(None);
            };
            let run_chat: i64 = row.get(0)?;
            let changes_json: String = row.get(1)?;
            let undone_at: Option<String> = row.get(2)?;
            if undone_at.is_some() || chat_id.is_some_and(|c| c != run_chat) {
                return Ok(None);
            }
            let changes: Vec<DreamChange> = serde_json::from_str(&changes_json).unwrap_or_default();
            let mut reversed = 0usize;
            for change in changes.iter().rev() {
                let n = match change {
                    DreamChange::Archive { memory_id, .. } => tx.execute(
                        "UPDATE memories SET is_archived = 0, archived_at = NULL, updated_at = ?1,
                             origin_detail = ?2
                         WHERE id = ?3 AND is_archived = 1 AND origin_detail = ?4",
                        sqlp![&now, &undo_origin, *memory_id, &origin],
                    )?,
                    DreamChange::Rewrite {
                        memory_id,
                        before,
                        after,
                        ..
                    } => tx.execute(
                        "UPDATE memories SET content = ?1, updated_at = ?2, embedding_model = NULL,
                             origin_detail = ?3
                         WHERE id = ?4 AND content = ?5",
                        sqlp![before, &now, &undo_origin, *memory_id, after],
                    )?,
                    DreamChange::OpenLoop { agenda_id, .. } => tx.execute(
                        "UPDATE agenda_items SET status = 'dropped', updated_at = ?1
                         WHERE id = ?2 AND status = 'open'",
                        sqlp![&now, *agenda_id],
                    )?,
                    DreamChange::CloseLoop { agenda_id, .. } => tx.execute(
                        "UPDATE agenda_items SET status = 'open', updated_at = ?1
                         WHERE id = ?2 AND status = 'done'",
                        sqlp![&now, *agenda_id],
                    )?,
                };
                reversed += n;
            }
            tx.execute(
                "UPDATE dream_runs SET undone_at = ?1 WHERE id = ?2",
                sqlp![&now, run_id],
            )?;
            Ok(Some(reversed))
        })
    }

    pub fn list_dream_runs(
        &self,
        chat_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<DreamRun>, MicroClawError> {
        let sql = format!(
            "SELECT {DREAM_COLUMNS} FROM dream_runs
             WHERE (CAST(?1 AS BIGINT) IS NULL OR chat_id = ?1)
             ORDER BY id DESC LIMIT ?2"
        );
        self.memory(|tx| {
            tx.query(&sql, sqlp![chat_id, limit as i64])?
                .iter()
                .map(dream_from_row)
                .collect()
        })
    }

    pub fn get_dream_run(&self, id: i64) -> Result<Option<DreamRun>, MicroClawError> {
        let sql = format!("SELECT {DREAM_COLUMNS} FROM dream_runs WHERE id = ?1");
        self.memory(|tx| {
            tx.query_opt(&sql, sqlp![id])?
                .as_ref()
                .map(dream_from_row)
                .transpose()
        })
    }

    /// When the last dream run for the chat started (any status but
    /// `skipped_budget`).
    pub fn last_dream_run_at(&self, chat_id: i64) -> Result<Option<String>, MicroClawError> {
        self.memory(|tx| {
            Ok(query_value::<Option<String>>(
                tx,
                "SELECT MAX(started_at) FROM dream_runs
                 WHERE chat_id = ?1 AND status != 'skipped_budget'",
                sqlp![chat_id],
            )?
            .flatten())
        })
    }

    // ---------------------------------------------------------------- agenda

    pub fn insert_agenda_item(&self, item: &NewAgendaItem) -> Result<i64, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        self.memory(|tx| insert_agenda(tx, item, &now))
    }

    pub fn get_agenda_item(&self, id: i64) -> Result<Option<AgendaItem>, MicroClawError> {
        let sql = format!("SELECT {AGENDA_COLUMNS} FROM agenda_items WHERE id = ?1");
        self.memory(|tx| {
            tx.query_opt(&sql, sqlp![id])?
                .as_ref()
                .map(agenda_from_row)
                .transpose()
        })
    }

    /// A chat's agenda (or every chat's with `None`), open items first.
    pub fn list_agenda_items(
        &self,
        chat_id: Option<i64>,
        include_closed: bool,
        limit: usize,
    ) -> Result<Vec<AgendaItem>, MicroClawError> {
        let sql = format!(
            "SELECT {AGENDA_COLUMNS} FROM agenda_items
             WHERE (CAST(?1 AS BIGINT) IS NULL OR chat_id = ?1)
               AND (CAST(?2 AS BIGINT) = 1 OR status = 'open')
             ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, id DESC LIMIT ?3"
        );
        self.memory(|tx| {
            tx.query(&sql, sqlp![chat_id, include_closed as i64, limit as i64])?
                .iter()
                .map(agenda_from_row)
                .collect()
        })
    }

    /// Set an item's status (`open`, `done`, `dropped`). With `chat_id` the
    /// item must belong to that chat.
    pub fn set_agenda_status(
        &self,
        id: i64,
        chat_id: Option<i64>,
        status: &str,
    ) -> Result<bool, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        let n = self.memory(|tx| {
            tx.execute(
                "UPDATE agenda_items SET status = ?1, updated_at = ?2
                 WHERE id = ?3 AND (CAST(?4 AS BIGINT) IS NULL OR chat_id = ?4)",
                sqlp![status, &now, id, chat_id],
            )
        })?;
        Ok(n > 0)
    }

    /// Edit an item's text or due time. With `chat_id` the item must belong
    /// to that chat.
    pub fn update_agenda_item(
        &self,
        id: i64,
        chat_id: Option<i64>,
        content: Option<&str>,
        due_at: Option<Option<&str>>,
    ) -> Result<bool, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        let n = self.memory(|tx| {
            let mut n = 0;
            if let Some(content) = content {
                n += tx.execute(
                    "UPDATE agenda_items SET content = ?1, updated_at = ?2
                     WHERE id = ?3 AND (CAST(?4 AS BIGINT) IS NULL OR chat_id = ?4)",
                    sqlp![content, &now, id, chat_id],
                )?;
            }
            if let Some(due) = due_at {
                n += tx.execute(
                    "UPDATE agenda_items SET due_at = ?1, last_triggered_at = NULL, updated_at = ?2
                     WHERE id = ?3 AND (CAST(?4 AS BIGINT) IS NULL OR chat_id = ?4)",
                    sqlp![due, &now, id, chat_id],
                )?;
            }
            Ok(n)
        })?;
        Ok(n > 0)
    }

    /// Open non-watch items that are due and have not fired since they
    /// became due.
    pub fn due_agenda_items(
        &self,
        now: &str,
        limit: usize,
    ) -> Result<Vec<AgendaItem>, MicroClawError> {
        let sql = format!(
            "SELECT {AGENDA_COLUMNS} FROM agenda_items
             WHERE status = 'open' AND kind != 'watch' AND due_at IS NOT NULL AND due_at <= ?1
               AND (last_triggered_at IS NULL OR last_triggered_at < due_at)
             ORDER BY due_at LIMIT ?2"
        );
        self.memory(|tx| {
            tx.query(&sql, sqlp![now, limit as i64])?
                .iter()
                .map(agenda_from_row)
                .collect()
        })
    }

    /// Every open watch.
    pub fn open_watches(&self) -> Result<Vec<AgendaItem>, MicroClawError> {
        let sql = format!(
            "SELECT {AGENDA_COLUMNS} FROM agenda_items
             WHERE status = 'open' AND kind = 'watch' AND watch_pattern IS NOT NULL
             ORDER BY id LIMIT 500"
        );
        self.memory(|tx| tx.query(&sql, &[])?.iter().map(agenda_from_row).collect())
    }

    pub fn mark_agenda_triggered(&self, id: i64, at: &str) -> Result<(), MicroClawError> {
        self.memory(|tx| {
            tx.execute(
                "UPDATE agenda_items SET last_triggered_at = ?1 WHERE id = ?2",
                sqlp![at, id],
            )?;
            Ok(())
        })
    }

    // ------------------------------------------------------- proactive log

    #[allow(clippy::too_many_arguments)]
    pub fn log_proactive(
        &self,
        chat_id: i64,
        trigger: &str,
        decision: &str,
        motive: Option<f64>,
        reason: Option<&str>,
        agenda_item_id: Option<i64>,
        tokens: i64,
    ) -> Result<i64, MicroClawError> {
        let now = chrono::Utc::now().to_rfc3339();
        self.memory(|tx| {
            tx.insert_id(
                "INSERT INTO proactive_logs (chat_id, created_at, trigger, decision, motive,
                     reason, agenda_item_id, tokens)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 RETURNING id",
                sqlp![
                    chat_id,
                    &now,
                    trigger,
                    decision,
                    motive,
                    reason,
                    agenda_item_id,
                    tokens
                ],
            )
        })
    }

    /// Tokens proactive work spent in a chat since `since`.
    pub fn proactive_tokens_since(&self, chat_id: i64, since: &str) -> Result<i64, MicroClawError> {
        self.memory(|tx| {
            Ok(query_value::<i64>(
                tx,
                "SELECT COALESCE(SUM(tokens), 0) FROM proactive_logs
                 WHERE chat_id = ?1 AND created_at >= ?2",
                sqlp![chat_id, since],
            )?
            .unwrap_or(0))
        })
    }

    /// When the bot last spoke unprompted in the chat.
    pub fn last_proactive_spoke_at(&self, chat_id: i64) -> Result<Option<String>, MicroClawError> {
        self.memory(|tx| {
            Ok(query_value::<Option<String>>(
                tx,
                "SELECT MAX(created_at) FROM proactive_logs
                 WHERE chat_id = ?1 AND decision = 'spoke'",
                sqlp![chat_id],
            )?
            .flatten())
        })
    }

    pub fn list_proactive_logs(
        &self,
        chat_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ProactiveLog>, MicroClawError> {
        self.memory(|tx| {
            tx.query(
                "SELECT id, chat_id, created_at, trigger, decision, motive, reason,
                     agenda_item_id, tokens
                 FROM proactive_logs WHERE (CAST(?1 AS BIGINT) IS NULL OR chat_id = ?1)
                 ORDER BY id DESC LIMIT ?2",
                sqlp![chat_id, limit as i64],
            )?
            .iter()
            .map(|r| {
                Ok(ProactiveLog {
                    id: r.get(0)?,
                    chat_id: r.get(1)?,
                    created_at: r.get(2)?,
                    trigger: r.get(3)?,
                    decision: r.get(4)?,
                    motive: r.get(5)?,
                    reason: r.get(6)?,
                    agenda_item_id: r.get(7)?,
                    tokens: r.get(8)?,
                })
            })
            .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::internal::storage::db::test_support::{cleanup, test_db};

    fn mem(db: &Database, chat: i64, text: &str) -> i64 {
        db.insert_memory(Some(chat), text, "KNOWLEDGE").unwrap()
    }

    #[test]
    fn apply_then_undo_restores_memories_and_agenda() {
        let (db, _dir) = test_db();
        let a = mem(&db, 7, "likes tea");
        let b = mem(&db, 7, "likes tea a lot");
        let other = mem(&db, 8, "other chat");
        let run = db.start_dream_run(7, "[]", 2).unwrap();
        let plan = vec![
            PlannedDreamChange::Archive {
                memory_id: b,
                reason: "duplicate".into(),
            },
            PlannedDreamChange::Rewrite {
                memory_id: a,
                after: "likes tea, a lot".into(),
                reason: "merge".into(),
            },
            // Another chat's memory is never touched.
            PlannedDreamChange::Archive {
                memory_id: other,
                reason: "x".into(),
            },
            PlannedDreamChange::OpenLoop {
                item: NewAgendaItem {
                    chat_id: 7,
                    kind: AGENDA_OPEN_LOOP.into(),
                    content: "send the slides".into(),
                    ..Default::default()
                },
                reason: "promised".into(),
            },
        ];
        let changes = db
            .apply_dream_run(run, 7, &plan, Some("m"), 10, 5, "s")
            .unwrap();
        assert_eq!(changes.len(), 3);
        let all = db.get_all_memories_for_chat(Some(7)).unwrap();
        let ma = all.iter().find(|m| m.id == a).unwrap();
        assert_eq!(ma.content, "likes tea, a lot");
        assert_eq!(ma.origin_detail.as_deref(), Some(&*format!("dream:{run}")));
        assert!(all.iter().find(|m| m.id == b).unwrap().is_archived);
        let other_mem = db.get_all_memories_for_chat(Some(8)).unwrap();
        assert!(!other_mem[0].is_archived);
        let agenda = db.list_agenda_items(Some(7), false, 10).unwrap();
        assert_eq!(agenda.len(), 1);
        assert_eq!(agenda[0].origin, format!("dream:{run}"));

        assert_eq!(db.undo_dream_run(run, Some(8)).unwrap(), None);
        assert_eq!(db.undo_dream_run(run, Some(7)).unwrap(), Some(3));
        let all = db.get_all_memories_for_chat(Some(7)).unwrap();
        assert_eq!(all.iter().find(|m| m.id == a).unwrap().content, "likes tea");
        assert!(!all.iter().find(|m| m.id == b).unwrap().is_archived);
        assert!(db.list_agenda_items(Some(7), false, 10).unwrap().is_empty());
        // Twice is a no-op.
        assert_eq!(db.undo_dream_run(run, None).unwrap(), None);
        cleanup(&_dir);
    }

    #[test]
    fn due_items_fire_once_and_logs_sum_tokens() {
        let (db, _dir) = test_db();
        let id = db
            .insert_agenda_item(&NewAgendaItem {
                chat_id: 3,
                kind: AGENDA_INTENT.into(),
                content: "ask how the launch went".into(),
                due_at: Some("2026-01-01T00:00:00+00:00".into()),
                origin: "tool".into(),
                ..Default::default()
            })
            .unwrap();
        let now = "2026-01-02T00:00:00+00:00";
        assert_eq!(db.due_agenda_items(now, 10).unwrap().len(), 1);
        db.mark_agenda_triggered(id, now).unwrap();
        assert!(db.due_agenda_items(now, 10).unwrap().is_empty());

        db.log_proactive(
            3,
            "agenda_due",
            "silent",
            Some(0.2),
            Some("nothing new"),
            Some(id),
            120,
        )
        .unwrap();
        db.log_proactive(3, "agenda_due", "spoke", Some(0.9), None, Some(id), 300)
            .unwrap();
        assert_eq!(
            db.proactive_tokens_since(3, "2000-01-01T00:00:00Z")
                .unwrap(),
            420
        );
        assert!(db.last_proactive_spoke_at(3).unwrap().is_some());
        assert_eq!(db.list_proactive_logs(Some(3), 10).unwrap().len(), 2);
        cleanup(&_dir);
    }

    #[cfg(feature = "memory-postgres")]
    #[test]
    fn inner_life_round_trips_on_postgres() {
        use crate::engine::internal::storage::db::memstore::tests::postgres_test_db;
        let Some((_dir, db)) = postgres_test_db() else {
            return;
        };
        let pg_mem = |chat: i64, text: &str| -> i64 {
            db.memory(|tx| {
                tx.insert_id(
                    "INSERT INTO memories (chat_id, content, category, created_at, updated_at,
                         source, last_seen_at)
                     VALUES (?1, ?2, 'KNOWLEDGE', ?3, ?3, 'test', ?3) RETURNING id",
                    sqlp![chat, text, "2026-12-02T00:00:00Z"],
                )
            })
            .unwrap()
        };
        let mem_state = |id: i64| -> (String, bool, Option<String>) {
            db.memory(|tx| {
                let row = tx
                    .query_opt(
                        "SELECT content, is_archived, origin_detail FROM memories WHERE id = ?1",
                        sqlp![id],
                    )?
                    .expect("memory row");
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .unwrap()
        };
        let a = pg_mem(7, "likes tea");
        let b = pg_mem(7, "likes tea a lot");
        let other = pg_mem(8, "other chat");

        // A finished run with nothing applied.
        let idle = db.start_dream_run(7, "[]", 0).unwrap();
        db.finish_dream_run(idle, "nothing", Some("m"), 1, 2, None, None)
            .unwrap();
        let idle_run = db.get_dream_run(idle).unwrap().unwrap();
        assert_eq!(idle_run.status, "nothing");
        assert_eq!(idle_run.output_tokens, 2);
        assert!(idle_run.finished_at.is_some());

        let closable = db
            .insert_agenda_item(&NewAgendaItem {
                chat_id: 7,
                kind: AGENDA_OPEN_LOOP.into(),
                content: "reply to Bo".into(),
                origin: "tool".into(),
                ..Default::default()
            })
            .unwrap();
        let run = db.start_dream_run(7, "[]", 2).unwrap();
        let plan = vec![
            PlannedDreamChange::Archive {
                memory_id: b,
                reason: "duplicate".into(),
            },
            PlannedDreamChange::Rewrite {
                memory_id: a,
                after: "likes tea, a lot".into(),
                reason: "merge".into(),
            },
            PlannedDreamChange::Archive {
                memory_id: other,
                reason: "x".into(),
            },
            PlannedDreamChange::OpenLoop {
                item: NewAgendaItem {
                    chat_id: 7,
                    kind: AGENDA_OPEN_LOOP.into(),
                    content: "send the slides".into(),
                    ..Default::default()
                },
                reason: "promised".into(),
            },
            PlannedDreamChange::CloseLoop {
                agenda_id: closable,
                reason: "answered".into(),
            },
        ];
        let changes = db
            .apply_dream_run(run, 7, &plan, Some("m"), 10, 5, "s")
            .unwrap();
        assert_eq!(changes.len(), 4);
        let origin = format!("dream:{run}");
        assert_eq!(
            mem_state(a),
            ("likes tea, a lot".into(), false, Some(origin.clone()))
        );
        assert!(mem_state(b).1);
        assert!(!mem_state(other).1);
        let open = db.list_agenda_items(Some(7), false, 10).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].origin, origin);
        assert_eq!(db.list_agenda_items(Some(7), true, 10).unwrap().len(), 2);
        assert_eq!(db.list_agenda_items(None, true, 10).unwrap().len(), 2);
        let runs = db.list_dream_runs(Some(7), 10).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].id, run);
        assert_eq!(runs[0].status, "applied");
        assert_eq!(runs[0].changes, changes);
        assert!(db.list_dream_runs(None, 10).unwrap().len() == 2);
        assert!(db.last_dream_run_at(7).unwrap().is_some());
        assert!(db.last_dream_run_at(9).unwrap().is_none());

        assert_eq!(db.undo_dream_run(run, Some(8)).unwrap(), None);
        assert_eq!(db.undo_dream_run(run, Some(7)).unwrap(), Some(4));
        assert_eq!(mem_state(a).0, "likes tea");
        assert!(!mem_state(b).1);
        let open = db.list_agenda_items(Some(7), false, 10).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].id, closable);
        assert_eq!(db.undo_dream_run(run, None).unwrap(), None);
        assert_eq!(db.undo_dream_run(9999, None).unwrap(), None);

        // Agenda: due, trigger, status, edit.
        let id = db
            .insert_agenda_item(&NewAgendaItem {
                chat_id: 3,
                kind: AGENDA_INTENT.into(),
                content: "ask how the launch went".into(),
                due_at: Some("2026-01-01T00:00:00+00:00".into()),
                origin: "tool".into(),
                ..Default::default()
            })
            .unwrap();
        let now = "2026-01-02T00:00:00+00:00";
        assert_eq!(db.due_agenda_items(now, 10).unwrap().len(), 1);
        db.mark_agenda_triggered(id, now).unwrap();
        assert!(db.due_agenda_items(now, 10).unwrap().is_empty());
        assert!(db
            .update_agenda_item(
                id,
                Some(3),
                Some("ask again"),
                Some(Some("2026-01-03T00:00:00+00:00"))
            )
            .unwrap());
        assert!(!db.update_agenda_item(id, Some(4), Some("x"), None).unwrap());
        let item = db.get_agenda_item(id).unwrap().unwrap();
        assert_eq!(item.content, "ask again");
        assert!(item.last_triggered_at.is_none());
        assert!(!db.set_agenda_status(id, Some(4), "done").unwrap());
        assert!(db.set_agenda_status(id, None, "done").unwrap());
        assert_eq!(db.get_agenda_item(id).unwrap().unwrap().status, "done");
        assert!(db.get_agenda_item(424242).unwrap().is_none());
        db.insert_agenda_item(&NewAgendaItem {
            chat_id: 3,
            kind: AGENDA_WATCH.into(),
            content: "launch news".into(),
            watch_pattern: Some("launch".into()),
            origin: "tool".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(db.open_watches().unwrap().len(), 1);

        // Proactive log.
        assert_eq!(
            db.proactive_tokens_since(3, "2000-01-01T00:00:00Z")
                .unwrap(),
            0
        );
        db.log_proactive(
            3,
            "agenda_due",
            "silent",
            Some(0.2),
            Some("nothing new"),
            Some(id),
            120,
        )
        .unwrap();
        let spoke = db
            .log_proactive(3, "agenda_due", "spoke", Some(0.9), None, None, 300)
            .unwrap();
        assert!(spoke > 0);
        assert_eq!(
            db.proactive_tokens_since(3, "2000-01-01T00:00:00Z")
                .unwrap(),
            420
        );
        assert_eq!(
            db.proactive_tokens_since(3, "2999-01-01T00:00:00Z")
                .unwrap(),
            0
        );
        assert!(db.last_proactive_spoke_at(3).unwrap().is_some());
        assert!(db.last_proactive_spoke_at(4).unwrap().is_none());
        let logs = db.list_proactive_logs(Some(3), 10).unwrap();
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].id, spoke);
        assert_eq!(logs[1].motive, Some(0.2));
        assert_eq!(logs[1].agenda_item_id, Some(id));
        assert_eq!(db.list_proactive_logs(None, 10).unwrap().len(), 2);
    }
}
