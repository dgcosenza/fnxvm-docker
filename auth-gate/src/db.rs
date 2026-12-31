use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthProfile {
    pub email: Option<String>,
    pub totp_secret_enc: Option<String>,
    pub totp_pending_secret_enc: Option<String>,
    pub totp_enabled: bool,
    pub totp_last_step: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMfaRow {
    pub requested_ttl_secs: i64,
    pub next_url: Option<String>,
    pub failed_count: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingMfaFailure {
    Remaining(i64),
    LockedOut,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWebauthnCredential {
    pub id: String,
    pub credential_json: String,
    pub name: String,
    pub aaguid: String,
    pub transports: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
pub struct NewWebauthnChallenge<'a> {
    pub id: &'a str,
    pub kind: &'a str,
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub state_json: &'a str,
    pub duration: Option<&'a str>,
    pub next_url: Option<&'a str>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedWebauthnChallenge {
    pub rp_id: String,
    pub origin: String,
    pub state_json: String,
    pub duration: Option<String>,
    pub next_url: Option<String>,
}

#[derive(Debug)]
pub struct StateDb {
    conn: Mutex<Connection>,
    path: PathBuf,
    rate_limit_max: i64,
    rate_limit_window_secs: i64,
}

impl StateDb {
    pub fn open(
        path: &Path,
        rate_limit_max: i64,
        rate_limit_window_secs: i64,
    ) -> rusqlite::Result<Self> {
        match Self::open_exact(path, rate_limit_max, rate_limit_window_secs) {
            Ok(db) => Ok(db),
            Err(primary_err) => {
                let fallback = fallback_db_path();
                if fallback == path {
                    return Err(primary_err);
                }
                eprintln!(
                    "fnxvm-auth-gate: warning: could not open writable state database at {} ({primary_err}); falling back to {}",
                    path.display(),
                    fallback.display()
                );
                Self::open_exact(&fallback, rate_limit_max, rate_limit_window_secs)
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open_exact(
        path: &Path,
        rate_limit_max: i64,
        rate_limit_window_secs: i64,
    ) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            let _ = fs::create_dir_all(parent);
        }

        let conn = Connection::open(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        conn.busy_timeout(Duration::from_millis(3000))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS rate_limits (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ip TEXT NOT NULL,
                 ts INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_rate_limits_ip_ts ON rate_limits (ip, ts);

             CREATE TABLE IF NOT EXISTS revoked_sessions (
                 jti TEXT PRIMARY KEY,
                 exp INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions (exp);

             CREATE TABLE IF NOT EXISTS auth_profile (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 email TEXT,
                 totp_secret_enc TEXT,
                 totp_pending_secret_enc TEXT,
                 totp_enabled INTEGER NOT NULL DEFAULT 0,
                 totp_last_step INTEGER
             );

             CREATE TABLE IF NOT EXISTS recovery_codes (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 code_hash TEXT NOT NULL,
                 used_at INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_recovery_codes_hash ON recovery_codes (code_hash);

             CREATE TABLE IF NOT EXISTS pending_mfa (
                 token_hash TEXT PRIMARY KEY,
                 requested_ttl_secs INTEGER NOT NULL,
                 next_url TEXT,
                 failed_count INTEGER NOT NULL DEFAULT 0,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_pending_mfa_exp ON pending_mfa (expires_at);

             CREATE TABLE IF NOT EXISTS webauthn_credentials (
                 id TEXT PRIMARY KEY,
                 credential_json TEXT NOT NULL,
                 name TEXT NOT NULL,
                 aaguid TEXT NOT NULL DEFAULT '',
                 transports TEXT NOT NULL DEFAULT '[]',
                 created_at INTEGER NOT NULL,
                 last_used_at INTEGER
             );

             CREATE TABLE IF NOT EXISTS webauthn_challenges (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 rp_id TEXT NOT NULL DEFAULT '',
                 origin TEXT NOT NULL DEFAULT '',
                 state_json TEXT NOT NULL,
                 duration TEXT,
                 next_url TEXT,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_exp ON webauthn_challenges (expires_at);",
        )?;

        // Idempotent column check for upgrades of webauthn_challenges without data loss.
        let mut chal_stmt = conn.prepare("PRAGMA table_info(webauthn_challenges)")?;
        let chal_cols: Vec<String> = chal_stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        drop(chal_stmt);
        if !chal_cols.iter().any(|c| c == "rp_id") {
            conn.execute_batch(
                "ALTER TABLE webauthn_challenges ADD COLUMN rp_id TEXT NOT NULL DEFAULT '';",
            )?;
        }
        if !chal_cols.iter().any(|c| c == "origin") {
            conn.execute_batch(
                "ALTER TABLE webauthn_challenges ADD COLUMN origin TEXT NOT NULL DEFAULT '';",
            )?;
        }

        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", path.display()));
            if p.exists() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            }
        }

        Ok(Self {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
            rate_limit_max,
            rate_limit_window_secs,
        })
    }

    pub fn is_session_revoked(&self, jti: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM revoked_sessions WHERE jti = ?1 LIMIT 1",
                params![jti],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn revoke_session(&self, jti: &str, exp: i64, now: i64) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM revoked_sessions WHERE exp <= ?1", params![now])?;
        tx.execute(
            "INSERT OR REPLACE INTO revoked_sessions (jti, exp) VALUES (?1, ?2)",
            params![jti, exp],
        )?;
        tx.commit()
    }

    pub fn count_recent_failures(
        &self,
        ip_key: &str,
        now: i64,
    ) -> rusqlite::Result<(i64, Option<i64>)> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let cutoff = now.saturating_sub(self.rate_limit_window_secs);
        conn.query_row(
            "SELECT COUNT(*), MIN(ts) FROM rate_limits WHERE ip = ?1 AND ts > ?2",
            params![ip_key, cutoff],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
    }

    pub fn check_rate_limit(&self, ip_key: &str, now: i64) -> rusqlite::Result<Option<i64>> {
        let (count, oldest) = self.count_recent_failures(ip_key, now)?;
        if count >= self.rate_limit_max {
            let oldest_ts = oldest.unwrap_or(now);
            let retry_after = (oldest_ts + self.rate_limit_window_secs - now)
                .clamp(1, self.rate_limit_window_secs);
            return Ok(Some(retry_after));
        }
        Ok(None)
    }

    pub fn record_failed_attempt(&self, ip_key: &str, now: i64) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let cutoff = now.saturating_sub(self.rate_limit_window_secs);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM rate_limits WHERE ts <= ?1", params![cutoff])?;
        tx.execute(
            "INSERT INTO rate_limits (ip, ts) VALUES (?1, ?2)",
            params![ip_key, now],
        )?;
        tx.commit()
    }

    pub fn clear_rate_limit(&self, ip_key: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute("DELETE FROM rate_limits WHERE ip = ?1", params![ip_key])?;
        Ok(())
    }

    pub fn get_auth_profile(&self) -> rusqlite::Result<AuthProfile> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let row = conn
            .query_row(
                "SELECT email, totp_secret_enc, totp_pending_secret_enc, totp_enabled, totp_last_step
                 FROM auth_profile WHERE id = 1",
                [],
                |r| {
                    let enabled: i64 = r.get(3)?;
                    Ok(AuthProfile {
                        email: r.get(0)?,
                        totp_secret_enc: r.get(1)?,
                        totp_pending_secret_enc: r.get(2)?,
                        totp_enabled: enabled != 0,
                        totp_last_step: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or_default())
    }

    pub fn set_profile_email(&self, email: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "INSERT INTO auth_profile (id, email) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET email = excluded.email",
            params![email],
        )?;
        Ok(())
    }

    pub fn set_totp_pending_secret(&self, secret_enc: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "INSERT INTO auth_profile (id, totp_pending_secret_enc) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET totp_pending_secret_enc = excluded.totp_pending_secret_enc",
            params![secret_enc],
        )?;
        Ok(())
    }

    pub fn enable_totp_with_recovery_codes(
        &self,
        secret_enc: &str,
        last_step: i64,
        code_hashes: &[String],
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO auth_profile (id, totp_secret_enc, totp_pending_secret_enc, totp_enabled, totp_last_step)
             VALUES (1, ?1, NULL, 1, ?2)
             ON CONFLICT(id) DO UPDATE SET
                 totp_secret_enc = excluded.totp_secret_enc,
                 totp_pending_secret_enc = NULL,
                 totp_enabled = 1,
                 totp_last_step = excluded.totp_last_step",
            params![secret_enc, last_step],
        )?;
        tx.execute("DELETE FROM recovery_codes", [])?;
        for hash in code_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (code_hash, used_at) VALUES (?1, NULL)",
                params![hash],
            )?;
        }
        tx.commit()
    }

    pub fn replace_recovery_codes(&self, code_hashes: &[String]) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM recovery_codes", [])?;
        for hash in code_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (code_hash, used_at) VALUES (?1, NULL)",
                params![hash],
            )?;
        }
        tx.commit()
    }

    pub fn disable_totp(&self) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO auth_profile (id, totp_secret_enc, totp_pending_secret_enc, totp_enabled, totp_last_step)
             VALUES (1, NULL, NULL, 0, NULL)
             ON CONFLICT(id) DO UPDATE SET
                 totp_secret_enc = NULL,
                 totp_pending_secret_enc = NULL,
                 totp_enabled = 0,
                 totp_last_step = NULL",
            [],
        )?;
        tx.execute("DELETE FROM recovery_codes", [])?;
        tx.execute("DELETE FROM pending_mfa", [])?;
        tx.commit()
    }

    /// Atomically verifies `matched_step > totp_last_step` and records `matched_step` inside a
    /// `BEGIN IMMEDIATE` transaction so a 30-second TOTP code cannot be replayed.
    pub fn consume_totp_step(&self, matched_step: i64) -> rusqlite::Result<bool> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE auth_profile
             SET totp_last_step = ?1
             WHERE id = 1 AND totp_enabled = 1 AND (totp_last_step IS NULL OR totp_last_step < ?1)",
            params![matched_step],
        )?;
        tx.commit()?;
        Ok(updated == 1)
    }

    pub fn consume_recovery_code(&self, code_hash: &str, now: i64) -> rusqlite::Result<bool> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE recovery_codes SET used_at = ?1 WHERE code_hash = ?2 AND used_at IS NULL",
            params![now, code_hash],
        )?;
        tx.commit()?;
        Ok(updated == 1)
    }

    pub fn count_remaining_recovery_codes(&self) -> rusqlite::Result<i64> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row(
            "SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NULL",
            [],
            |r| r.get(0),
        )
    }

    pub fn create_pending_mfa(
        &self,
        token_hash: &str,
        requested_ttl_secs: i64,
        next_url: &str,
        expires_at: i64,
        now: i64,
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM pending_mfa WHERE expires_at <= ?1", params![now])?;
        tx.execute(
            "INSERT INTO pending_mfa (token_hash, requested_ttl_secs, next_url, failed_count, expires_at)
             VALUES (?1, ?2, ?3, 0, ?4)",
            params![token_hash, requested_ttl_secs, next_url, expires_at],
        )?;
        tx.commit()
    }

    pub fn get_pending_mfa(
        &self,
        token_hash: &str,
        now: i64,
    ) -> rusqlite::Result<Option<PendingMfaRow>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row(
            "SELECT requested_ttl_secs, next_url, failed_count, expires_at
             FROM pending_mfa
             WHERE token_hash = ?1 AND expires_at > ?2",
            params![token_hash, now],
            |r| {
                Ok(PendingMfaRow {
                    requested_ttl_secs: r.get(0)?,
                    next_url: r.get(1)?,
                    failed_count: r.get(2)?,
                    expires_at: r.get(3)?,
                })
            },
        )
        .optional()
    }

    pub fn record_pending_mfa_failure(
        &self,
        token_hash: &str,
        max_attempts: i64,
        now: i64,
    ) -> rusqlite::Result<PendingMfaFailure> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM pending_mfa WHERE expires_at <= ?1", params![now])?;
        let new_count: Option<i64> = tx
            .query_row(
                "UPDATE pending_mfa
                 SET failed_count = failed_count + 1
                 WHERE token_hash = ?1 AND expires_at > ?2
                 RETURNING failed_count",
                params![token_hash, now],
                |r| r.get(0),
            )
            .optional()?;
        let outcome = match new_count {
            None => PendingMfaFailure::NotFound,
            Some(c) if c >= max_attempts => {
                tx.execute(
                    "DELETE FROM pending_mfa WHERE token_hash = ?1",
                    params![token_hash],
                )?;
                PendingMfaFailure::LockedOut
            }
            Some(c) => PendingMfaFailure::Remaining(max_attempts - c),
        };
        tx.commit()?;
        Ok(outcome)
    }

    pub fn delete_pending_mfa(&self, token_hash: &str) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "DELETE FROM pending_mfa WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    pub fn store_webauthn_challenge(
        &self,
        challenge: NewWebauthnChallenge<'_>,
        now: i64,
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM webauthn_challenges WHERE expires_at <= ?1",
            params![now],
        )?;
        tx.execute(
            "INSERT INTO webauthn_challenges (id, kind, rp_id, origin, state_json, duration, next_url, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                challenge.id,
                challenge.kind,
                challenge.rp_id,
                challenge.origin,
                challenge.state_json,
                challenge.duration,
                challenge.next_url,
                challenge.expires_at
            ],
        )?;
        tx.commit()
    }

    pub fn consume_webauthn_challenge(
        &self,
        id: &str,
        expected_kind: &str,
        now: i64,
    ) -> rusqlite::Result<Option<ConsumedWebauthnChallenge>> {
        let mut conn = self.conn.lock().expect("state db mutex poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM webauthn_challenges WHERE expires_at <= ?1",
            params![now],
        )?;
        let row = tx
            .query_row(
                "DELETE FROM webauthn_challenges
                 WHERE id = ?1 AND kind = ?2 AND expires_at > ?3
                 RETURNING rp_id, origin, state_json, duration, next_url",
                params![id, expected_kind, now],
                |r| {
                    Ok(ConsumedWebauthnChallenge {
                        rp_id: r.get(0)?,
                        origin: r.get(1)?,
                        state_json: r.get(2)?,
                        duration: r.get(3)?,
                        next_url: r.get(4)?,
                    })
                },
            )
            .optional()?;
        tx.commit()?;
        Ok(row)
    }

    pub fn insert_webauthn_credential(
        &self,
        cred: &StoredWebauthnCredential,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "INSERT INTO webauthn_credentials (id, credential_json, name, aaguid, transports, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                cred.id,
                cred.credential_json,
                cred.name,
                cred.aaguid,
                cred.transports,
                cred.created_at,
                cred.last_used_at
            ],
        )?;
        Ok(())
    }

    pub fn list_webauthn_credentials(&self) -> rusqlite::Result<Vec<StoredWebauthnCredential>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, credential_json, name, aaguid, transports, created_at, last_used_at
             FROM webauthn_credentials
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(StoredWebauthnCredential {
                id: r.get(0)?,
                credential_json: r.get(1)?,
                name: r.get(2)?,
                aaguid: r.get(3)?,
                transports: r.get(4)?,
                created_at: r.get(5)?,
                last_used_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn count_webauthn_credentials(&self) -> rusqlite::Result<i64> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row("SELECT COUNT(*) FROM webauthn_credentials", [], |r| {
            r.get(0)
        })
    }

    pub fn get_webauthn_credential(
        &self,
        id: &str,
    ) -> rusqlite::Result<Option<StoredWebauthnCredential>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.query_row(
            "SELECT id, credential_json, name, aaguid, transports, created_at, last_used_at
             FROM webauthn_credentials
             WHERE id = ?1",
            params![id],
            |r| {
                Ok(StoredWebauthnCredential {
                    id: r.get(0)?,
                    credential_json: r.get(1)?,
                    name: r.get(2)?,
                    aaguid: r.get(3)?,
                    transports: r.get(4)?,
                    created_at: r.get(5)?,
                    last_used_at: r.get(6)?,
                })
            },
        )
        .optional()
    }

    pub fn update_webauthn_credential_after_login(
        &self,
        id: &str,
        credential_json: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "UPDATE webauthn_credentials SET credential_json = ?1, last_used_at = ?2 WHERE id = ?3",
            params![credential_json, now, id],
        )?;
        Ok(())
    }

    pub fn rename_webauthn_credential(&self, id: &str, name: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let updated = conn.execute(
            "UPDATE webauthn_credentials SET name = ?1 WHERE id = ?2",
            params![name, id],
        )?;
        Ok(updated == 1)
    }

    pub fn delete_webauthn_credential(&self, id: &str) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let deleted = conn.execute(
            "DELETE FROM webauthn_credentials WHERE id = ?1",
            params![id],
        )?;
        Ok(deleted == 1)
    }
}

fn fallback_db_path() -> PathBuf {
    if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.trim().is_empty()
    {
        return PathBuf::from(runtime_dir.trim()).join("fnxvm-auth-state.sqlite");
    }
    env::temp_dir().join("fnxvm-auth-state.sqlite")
}
