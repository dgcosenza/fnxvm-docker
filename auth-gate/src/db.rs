use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug)]
pub struct StateDb {
    conn: Mutex<Connection>,
    rate_limit_max: i64,
    rate_limit_window_secs: i64,
}

impl StateDb {
    pub fn open(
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
             CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions (exp);",
        )?;

        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", path.display()));
            if p.exists() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            }
        }

        Ok(Self {
            conn: Mutex::new(conn),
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
}
