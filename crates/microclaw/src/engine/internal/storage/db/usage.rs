use super::*;

#[derive(Debug, Clone)]
pub struct LlmUsageSummary {
    pub requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub total_tokens: i64,
    pub last_request_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LlmModelUsageSummary {
    pub model: String,
    pub requests: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub total_tokens: i64,
}

/// Token totals of one `(provider, model)` pair inside a usage window. Cost
/// is computed from these by the caller (prices live in the config).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageBucket {
    pub provider: String,
    pub model: String,
    pub requests: i64,
    /// Whole prompt, cached part included.
    pub input_tokens: i64,
    pub output_tokens: i64,
    /// The part of `input_tokens` served from the provider's prompt cache.
    pub cache_read_tokens: i64,
}

/// One chat's usage total inside a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatUsage {
    pub chat_id: i64,
    pub total_tokens: i64,
    pub title: Option<String>,
    pub channel: Option<String>,
}

/// Which usage rows to add up. Every field narrows the window; all `None`
/// means every row.
#[derive(Debug, Clone, Default)]
pub struct UsageWindow {
    pub chat_id: Option<i64>,
    /// Inclusive RFC 3339 lower bound on `created_at`.
    pub since: Option<String>,
    /// Only rows with `id` greater than this (a watermark taken before a
    /// turn or task run started).
    pub after_id: Option<i64>,
}

impl Database {
    #[allow(clippy::too_many_arguments)]
    pub fn log_llm_usage(
        &self,
        chat_id: i64,
        caller_channel: &str,
        provider: &str,
        model: &str,
        input_tokens: i64,
        output_tokens: i64,
        request_kind: &str,
    ) -> Result<i64, MicroClawError> {
        self.log_llm_usage_with_cache(
            chat_id,
            caller_channel,
            provider,
            model,
            input_tokens,
            output_tokens,
            0,
            request_kind,
        )
    }

    /// [`Self::log_llm_usage`] with the cached part of the prompt, which the
    /// usage footer and the cost estimate price separately.
    #[allow(clippy::too_many_arguments)]
    pub fn log_llm_usage_with_cache(
        &self,
        chat_id: i64,
        caller_channel: &str,
        provider: &str,
        model: &str,
        input_tokens: i64,
        output_tokens: i64,
        cache_read_tokens: i64,
        request_kind: &str,
    ) -> Result<i64, MicroClawError> {
        let conn = self.lock_conn();
        let now = chrono::Utc::now().to_rfc3339();
        let total_tokens = input_tokens.saturating_add(output_tokens);
        conn.execute(
            "INSERT INTO llm_usage_logs
                (chat_id, caller_channel, provider, model, input_tokens, output_tokens, total_tokens, request_kind, created_at, cache_read_tokens)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                chat_id,
                caller_channel,
                provider,
                model,
                input_tokens,
                output_tokens,
                total_tokens,
                request_kind,
                now,
                cache_read_tokens.max(0),
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Usage inside a window, one bucket per `(provider, model)`.
    pub fn usage_buckets(&self, window: &UsageWindow) -> Result<Vec<UsageBucket>, MicroClawError> {
        let conn = self.lock_conn();
        let mut sql = String::from(
            "SELECT provider, model, COUNT(*),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(cache_read_tokens), 0)
               FROM llm_usage_logs WHERE 1 = 1",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(chat_id) = window.chat_id {
            args.push(chat_id.into());
            sql.push_str(&format!(" AND chat_id = ?{}", args.len()));
        }
        if let Some(since) = &window.since {
            args.push(since.clone().into());
            sql.push_str(&format!(" AND created_at >= ?{}", args.len()));
        }
        if let Some(after_id) = window.after_id {
            args.push(after_id.into());
            sql.push_str(&format!(" AND id > ?{}", args.len()));
        }
        sql.push_str(" GROUP BY provider, model ORDER BY provider, model");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), |row| {
            Ok(UsageBucket {
                provider: row.get(0)?,
                model: row.get(1)?,
                requests: row.get(2)?,
                input_tokens: row.get(3)?,
                output_tokens: row.get(4)?,
                cache_read_tokens: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Whether a chat has a stored session (a per-session budget restarts
    /// when it does not).
    pub fn session_exists(&self, chat_id: i64) -> Result<bool, MicroClawError> {
        let conn = self.lock_conn();
        Ok(conn
            .query_row(
                "SELECT 1 FROM sessions WHERE chat_id = ?1",
                params![chat_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Chats with usage inside a window, busiest first.
    pub fn usage_top_chats(
        &self,
        since: &str,
        limit: usize,
    ) -> Result<Vec<ChatUsage>, MicroClawError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT u.chat_id, COALESCE(SUM(u.total_tokens), 0) AS tokens,
                    MAX(c.chat_title), MAX(c.channel)
               FROM llm_usage_logs u LEFT JOIN chats c ON c.chat_id = u.chat_id
              WHERE u.created_at >= ?1
              GROUP BY u.chat_id ORDER BY tokens DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since, limit as i64], |row| {
            Ok(ChatUsage {
                chat_id: row.get(0)?,
                total_tokens: row.get(1)?,
                title: row.get(2)?,
                channel: row.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Input tokens and model of the most recent main-loop request of a chat.
    pub fn latest_agent_request(
        &self,
        chat_id: i64,
    ) -> Result<Option<(i64, String)>, MicroClawError> {
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT input_tokens, model FROM llm_usage_logs
                 WHERE chat_id = ?1 AND request_kind = 'agent_loop'
                 ORDER BY id DESC LIMIT 1",
                params![chat_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn get_llm_usage_summary(
        &self,
        chat_id: Option<i64>,
    ) -> Result<LlmUsageSummary, MicroClawError> {
        self.get_llm_usage_summary_since(chat_id, None)
    }

    pub fn get_llm_usage_summary_since(
        &self,
        chat_id: Option<i64>,
        since: Option<&str>,
    ) -> Result<LlmUsageSummary, MicroClawError> {
        let conn = self.lock_conn();
        let (requests, input_tokens, output_tokens, total_tokens, last_request_at) =
            match (chat_id, since) {
                (Some(id), Some(since_ts)) => conn.query_row(
                    "SELECT
                    COUNT(*),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(total_tokens), 0),
                    MAX(created_at)
                 FROM llm_usage_logs
                 WHERE chat_id = ?1 AND created_at >= ?2",
                    params![id, since_ts],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    },
                )?,
                (Some(id), None) => conn.query_row(
                    "SELECT
                    COUNT(*),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(total_tokens), 0),
                    MAX(created_at)
                 FROM llm_usage_logs
                 WHERE chat_id = ?1",
                    params![id],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    },
                )?,
                (None, Some(since_ts)) => conn.query_row(
                    "SELECT
                    COUNT(*),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(total_tokens), 0),
                    MAX(created_at)
                 FROM llm_usage_logs
                 WHERE created_at >= ?1",
                    params![since_ts],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    },
                )?,
                (None, None) => conn.query_row(
                    "SELECT
                    COUNT(*),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(total_tokens), 0),
                    MAX(created_at)
                 FROM llm_usage_logs",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<String>>(4)?,
                        ))
                    },
                )?,
            };

        Ok(LlmUsageSummary {
            requests,
            input_tokens,
            output_tokens,
            total_tokens,
            last_request_at,
        })
    }

    pub fn get_llm_usage_by_model(
        &self,
        chat_id: Option<i64>,
        since: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<LlmModelUsageSummary>, MicroClawError> {
        let conn = self.lock_conn();
        let mut query = String::from(
            "SELECT
                model,
                COUNT(*) AS requests,
                COALESCE(SUM(input_tokens), 0) AS input_tokens,
                COALESCE(SUM(output_tokens), 0) AS output_tokens,
                COALESCE(SUM(total_tokens), 0) AS total_tokens
             FROM llm_usage_logs",
        );

        let mut has_where = false;
        if chat_id.is_some() {
            query.push_str(" WHERE chat_id = ?1");
            has_where = true;
        }
        if since.is_some() {
            if has_where {
                if chat_id.is_some() {
                    query.push_str(" AND created_at >= ?2");
                } else {
                    query.push_str(" AND created_at >= ?1");
                }
            } else {
                query.push_str(" WHERE created_at >= ?1");
            }
        }
        query.push_str(" GROUP BY model ORDER BY total_tokens DESC");
        if limit.is_some() {
            match (chat_id.is_some(), since.is_some()) {
                (true, true) => query.push_str(" LIMIT ?3"),
                (true, false) | (false, true) => query.push_str(" LIMIT ?2"),
                (false, false) => query.push_str(" LIMIT ?1"),
            }
        }

        let mut stmt = conn.prepare(&query)?;
        let mapper = |row: &rusqlite::Row<'_>| {
            Ok(LlmModelUsageSummary {
                model: row.get(0)?,
                requests: row.get(1)?,
                input_tokens: row.get(2)?,
                output_tokens: row.get(3)?,
                total_tokens: row.get(4)?,
            })
        };

        let rows = match (chat_id, since, limit) {
            (Some(id), Some(since_ts), Some(limit_n)) => {
                stmt.query_map(params![id, since_ts, limit_n as i64], mapper)?
            }
            (Some(id), Some(since_ts), None) => stmt.query_map(params![id, since_ts], mapper)?,
            (Some(id), None, Some(limit_n)) => {
                stmt.query_map(params![id, limit_n as i64], mapper)?
            }
            (Some(id), None, None) => stmt.query_map(params![id], mapper)?,
            (None, Some(since_ts), Some(limit_n)) => {
                stmt.query_map(params![since_ts, limit_n as i64], mapper)?
            }
            (None, Some(since_ts), None) => stmt.query_map(params![since_ts], mapper)?,
            (None, None, Some(limit_n)) => stmt.query_map(params![limit_n as i64], mapper)?,
            (None, None, None) => stmt.query_map([], mapper)?,
        };
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // --- Memories ---
}

#[cfg(test)]
mod tests {
    use crate::engine::internal::storage::db::test_support::*;

    #[test]
    fn test_log_llm_usage_and_summary() {
        let (db, dir) = test_db();
        db.log_llm_usage(
            100,
            "telegram",
            "anthropic",
            "claude-test",
            10,
            5,
            "agent_loop",
        )
        .unwrap();
        db.log_llm_usage(
            100,
            "telegram",
            "anthropic",
            "claude-test",
            20,
            8,
            "agent_loop",
        )
        .unwrap();
        db.log_llm_usage(200, "discord", "openai", "gpt-test", 30, 7, "agent_loop")
            .unwrap();

        let chat_100 = db.get_llm_usage_summary(Some(100)).unwrap();
        assert_eq!(chat_100.requests, 2);
        assert_eq!(chat_100.input_tokens, 30);
        assert_eq!(chat_100.output_tokens, 13);
        assert_eq!(chat_100.total_tokens, 43);
        assert!(chat_100.last_request_at.is_some());

        let all = db.get_llm_usage_summary(None).unwrap();
        assert_eq!(all.requests, 3);
        assert_eq!(all.input_tokens, 60);
        assert_eq!(all.output_tokens, 20);
        assert_eq!(all.total_tokens, 80);
        assert!(all.last_request_at.is_some());

        cleanup(&dir);
    }

    #[test]
    fn test_delete_chat_data_cleans_llm_usage() {
        let (db, dir) = test_db();
        db.upsert_chat(100, Some("chat-100"), "private").unwrap();
        db.log_llm_usage(
            100,
            "telegram",
            "anthropic",
            "claude-test",
            11,
            9,
            "agent_loop",
        )
        .unwrap();
        db.log_llm_usage(
            200,
            "telegram",
            "anthropic",
            "claude-test",
            3,
            4,
            "agent_loop",
        )
        .unwrap();

        assert!(db.delete_chat_data(100).unwrap());

        let chat_100 = db.get_llm_usage_summary(Some(100)).unwrap();
        assert_eq!(chat_100.requests, 0);
        let chat_200 = db.get_llm_usage_summary(Some(200)).unwrap();
        assert_eq!(chat_200.requests, 1);

        cleanup(&dir);
    }

    #[test]
    fn test_get_llm_usage_summary_since_and_by_model() {
        let (db, dir) = test_db();
        db.log_llm_usage(
            100,
            "telegram",
            "anthropic",
            "claude-a",
            10,
            5,
            "agent_loop",
        )
        .unwrap();
        db.log_llm_usage(
            100,
            "telegram",
            "anthropic",
            "claude-a",
            20,
            10,
            "agent_loop",
        )
        .unwrap();
        db.log_llm_usage(100, "telegram", "anthropic", "claude-b", 3, 7, "agent_loop")
            .unwrap();

        let all = db.get_llm_usage_summary_since(Some(100), None).unwrap();
        assert_eq!(all.requests, 3);
        assert_eq!(all.input_tokens, 33);
        assert_eq!(all.output_tokens, 22);

        let future = db
            .get_llm_usage_summary_since(Some(100), Some("2100-01-01T00:00:00Z"))
            .unwrap();
        assert_eq!(future.requests, 0);

        let by_model = db
            .get_llm_usage_by_model(Some(100), None, Some(10))
            .unwrap();
        assert_eq!(by_model.len(), 2);
        assert_eq!(by_model[0].model, "claude-a");
        assert_eq!(by_model[0].requests, 2);
        assert_eq!(by_model[0].total_tokens, 45);
        assert_eq!(by_model[1].model, "claude-b");
        assert_eq!(by_model[1].requests, 1);
        assert_eq!(by_model[1].total_tokens, 10);

        cleanup(&dir);
    }

    #[test]
    fn usage_buckets_split_by_model_and_honour_the_window() {
        let (db, dir) = test_db();
        let before = db
            .log_llm_usage_with_cache(
                1,
                "web",
                "deepseek",
                "deepseek-chat",
                100,
                10,
                60,
                "agent_loop",
            )
            .unwrap();
        db.log_llm_usage_with_cache(
            1,
            "web",
            "deepseek",
            "deepseek-chat",
            200,
            20,
            150,
            "agent_loop",
        )
        .unwrap();
        db.log_llm_usage(1, "web", "openai", "gpt-x", 5, 5, "subagent")
            .unwrap();
        db.log_llm_usage(2, "web", "openai", "gpt-x", 7, 7, "agent_loop")
            .unwrap();

        let chat_1 = db
            .usage_buckets(&super::UsageWindow {
                chat_id: Some(1),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(chat_1.len(), 2);
        let ds = &chat_1[0];
        assert_eq!(ds.model, "deepseek-chat");
        assert_eq!(ds.requests, 2);
        assert_eq!(ds.input_tokens, 300);
        assert_eq!(ds.cache_read_tokens, 210);

        let after = db
            .usage_buckets(&super::UsageWindow {
                chat_id: Some(1),
                after_id: Some(before),
                ..Default::default()
            })
            .unwrap();
        let total_in: i64 = after.iter().map(|b| b.input_tokens).sum();
        assert_eq!(total_in, 205);

        let all = db.usage_buckets(&super::UsageWindow::default()).unwrap();
        let total: i64 = all.iter().map(|b| b.input_tokens + b.output_tokens).sum();
        assert_eq!(total, 354);

        let top = db.usage_top_chats("2000-01-01T00:00:00Z", 5).unwrap();
        assert_eq!(top[0].chat_id, 1);
        cleanup(&dir);
    }
}
