//! Cross-channel identity (schema v49): `persons` / `person_links` tie the
//! stable sender keys (`<channel>:<sender id>`) of one person together, so
//! their memories follow them from one channel to another.

use super::*;

impl Database {
    /// Every sender key linked to the same person as `sender_key`, the key
    /// itself first. A key that is not linked gives just itself.
    pub fn person_keys_for(&self, sender_key: &str) -> Result<Vec<String>, MicroClawError> {
        let key = sender_key.to_string();
        self.memory(move |tx| {
            let mut keys = vec![key.clone()];
            let rows = tx.query(
                "SELECT l2.sender_key FROM person_links l1
                 JOIN person_links l2 ON l2.person_id = l1.person_id
                 WHERE l1.sender_key = ?1 AND l2.sender_key <> ?1
                 ORDER BY l2.linked_at, l2.sender_key",
                sqlp![key],
            )?;
            for row in rows {
                keys.push(row.get(0)?);
            }
            Ok(keys)
        })
    }

    /// Link two sender keys to one person and return the person id. When
    /// both already belong to different persons, `other`'s person is merged
    /// into `key`'s.
    pub fn link_sender_keys(&self, key: &str, other: &str) -> Result<i64, MicroClawError> {
        if key == other {
            return Err(MicroClawError::ToolExecution(
                "cannot link an identity to itself".into(),
            ));
        }
        let (key, other) = (key.to_string(), other.to_string());
        let now = chrono::Utc::now().to_rfc3339();
        self.memory(move |tx| {
            let person_of =
                |tx: &mut dyn MemExec, k: &str| -> Result<Option<i64>, MicroClawError> {
                    query_value(
                        tx,
                        "SELECT person_id FROM person_links WHERE sender_key = ?1",
                        sqlp![k],
                    )
                };
            let mine = person_of(tx, &key)?;
            let theirs = person_of(tx, &other)?;
            let person = match (mine, theirs) {
                (Some(p), _) => p,
                (None, Some(p)) => p,
                (None, None) => tx.insert_id(
                    "INSERT INTO persons (display_name, created_at) VALUES (NULL, ?1) RETURNING id",
                    sqlp![now.clone()],
                )?,
            };
            if let Some(old) = theirs.filter(|p| *p != person) {
                tx.execute(
                    "UPDATE person_links SET person_id = ?1 WHERE person_id = ?2",
                    sqlp![person, old],
                )?;
                tx.execute("DELETE FROM persons WHERE id = ?1", sqlp![old])?;
            }
            for k in [&key, &other] {
                tx.execute(
                    "INSERT INTO person_links (sender_key, person_id, linked_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT (sender_key) DO NOTHING",
                    sqlp![k.as_str(), person, now.clone()],
                )?;
            }
            Ok(person)
        })
    }

    /// Remove `sender_key` from its person. The person is removed when one
    /// key or none is left. Returns whether the key was linked.
    pub fn unlink_sender_key(&self, sender_key: &str) -> Result<bool, MicroClawError> {
        let key = sender_key.to_string();
        self.memory(move |tx| {
            let person: Option<i64> = query_value(
                tx,
                "SELECT person_id FROM person_links WHERE sender_key = ?1",
                sqlp![key.as_str()],
            )?;
            let Some(person) = person else {
                return Ok(false);
            };
            tx.execute(
                "DELETE FROM person_links WHERE sender_key = ?1",
                sqlp![key.as_str()],
            )?;
            let left: i64 = query_value(
                tx,
                "SELECT COUNT(*) FROM person_links WHERE person_id = ?1",
                sqlp![person],
            )?
            .unwrap_or(0);
            if left <= 1 {
                tx.execute(
                    "DELETE FROM person_links WHERE person_id = ?1",
                    sqlp![person],
                )?;
                tx.execute("DELETE FROM persons WHERE id = ?1", sqlp![person])?;
            }
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(db: &Database) {
        assert_eq!(
            db.person_keys_for("telegram:1").unwrap(),
            vec!["telegram:1"]
        );
        let p = db.link_sender_keys("telegram:1", "slack:U1").unwrap();
        assert_eq!(
            db.person_keys_for("slack:U1").unwrap(),
            vec!["slack:U1", "telegram:1"]
        );
        // A third identity joins the same person.
        assert_eq!(db.link_sender_keys("discord:9", "telegram:1").unwrap(), p);
        assert_eq!(db.person_keys_for("telegram:1").unwrap().len(), 3);
        // Two persons merge.
        db.link_sender_keys("discord:a", "discord:b").unwrap();
        db.link_sender_keys("telegram:1", "discord:a").unwrap();
        assert_eq!(db.person_keys_for("discord:b").unwrap().len(), 5);
        assert!(db.link_sender_keys("x:1", "x:1").is_err());

        assert!(db.unlink_sender_key("discord:9").unwrap());
        assert!(!db.unlink_sender_key("discord:9").unwrap());
        assert_eq!(db.person_keys_for("discord:9").unwrap(), vec!["discord:9"]);
        assert_eq!(db.person_keys_for("telegram:1").unwrap().len(), 4);
        for k in ["slack:U1", "discord:a", "discord:b"] {
            db.unlink_sender_key(k).unwrap();
        }
        // The last key left alone is no longer linked to anyone.
        assert_eq!(
            db.person_keys_for("telegram:1").unwrap(),
            vec!["telegram:1"]
        );
        let persons: Option<i64> = db
            .memory(|tx| query_value(tx, "SELECT COUNT(*) FROM persons", &[]))
            .unwrap();
        assert_eq!(persons, Some(0));
    }

    #[test]
    fn linking_merging_and_unlinking_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        check(&Database::new(dir.path().to_str().unwrap()).unwrap());
    }

    #[cfg(feature = "memory-postgres")]
    #[test]
    fn linking_merging_and_unlinking_postgres() {
        if let Some((_dir, db)) = super::super::memstore::tests::postgres_test_db() {
            check(&db);
        }
    }
}
