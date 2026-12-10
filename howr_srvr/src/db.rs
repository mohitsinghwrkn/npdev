use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::sync::Mutex;
use uuid::Uuid;

pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub full_name: String,
    pub role: String,
    pub quota_mb: i64,
    pub is_active: bool,
}

pub struct ActiveSessionRow {
    pub username: String,
    pub pc_hostname: String,
    pub logged_in_at: String,
}

pub struct AuditRow {
    pub actor: String,
    pub event_type: String,
    pub pc_hostname: String,
    pub details: String,
    pub created_at: String,
}

pub struct Db {
    pub conn: Mutex<Connection>,
}

impl Db {
    pub fn init(db_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open(db_path)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                username        TEXT NOT NULL UNIQUE,
                full_name       TEXT NOT NULL,
                role            TEXT NOT NULL DEFAULT 'student',
                password_hash   TEXT NOT NULL,
                quota_mb        INTEGER NOT NULL DEFAULT 500,
                is_active       INTEGER NOT NULL DEFAULT 1,
                recovery_notice TEXT NOT NULL DEFAULT '',
                created_at      TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token        TEXT PRIMARY KEY,
                user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                pc_hostname  TEXT NOT NULL DEFAULT 'unknown',
                logged_in_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                file_count  INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                action      TEXT NOT NULL,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                actor       TEXT NOT NULL,
                event_type  TEXT NOT NULL,
                pc_hostname TEXT NOT NULL DEFAULT 'unknown',
                details     TEXT NOT NULL DEFAULT '',
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );",
        )?;

        // Safe migration for existing howr.db files created prior to recovery_notice column
        let _ = conn.execute(
            "ALTER TABLE users ADD COLUMN recovery_notice TEXT NOT NULL DEFAULT ''",
            [],
        );

        let db = Self {
            conn: Mutex::new(conn),
        };

        db.seed_defaults()?;
        Ok(db)
    }

    fn seed_defaults(&self) -> Result<(), Box<dyn std::error::Error>> {
        let count: i64 = {
            let conn = self.conn.lock().unwrap();
            conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?
        };

        if count == 0 {
            self.create_user("admin", "Lab Administrator", "admin", "admin", 2048)?;
            self.create_user("stud", "Student One", "student", "stud", 500)?;
            println!("Seeded default SQLite users: 'admin' and 'student1'");
        }
        Ok(())
    }

    pub fn hash_password(plain: &str) -> Result<String, String> {
        Argon2::default()
            .hash_password(plain.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| format!("Hash error: {}", e))
    }

    pub fn user_exists(&self, username: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM users WHERE username = ?1",
            params![username],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
            > 0
    }

    pub fn get_user_quota_mb(&self, user_id: i64) -> i64 {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT quota_mb FROM users WHERE id = ?1",
            params![user_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(500)
    }

    pub fn set_user_recovery_notice(&self, username: &str, notice: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "UPDATE users SET recovery_notice = ?1 WHERE username = ?2",
            params![notice, username],
        );
    }

    /// Reads and immediately clears the one-time recovery banner so it shows only on first login
    pub fn take_user_recovery_notice(&self, username: &str) -> String {
        let conn = self.conn.lock().unwrap();
        let notice: String = conn
            .query_row(
                "SELECT recovery_notice FROM users WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .unwrap_or_default();

        if !notice.is_empty() {
            let _ = conn.execute(
                "UPDATE users SET recovery_notice = '' WHERE username = ?1",
                params![username],
            );
        }
        notice
    }

    pub fn create_user(
        &self,
        username: &str,
        full_name: &str,
        role: &str,
        plain_password: &str,
        quota_mb: i64,
    ) -> Result<(), String> {
        let hash = Self::hash_password(plain_password)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO users (username, full_name, role, password_hash, quota_mb)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![username, full_name, role, hash, quota_mb],
        )
        .map_err(|e| format!("DB insert user failed: {}", e))?;

        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
             VALUES ('admin', 'USER_CREATED', 'admin-web', ?1)",
            params![format!("Created {} ({})", username, role)],
        );
        Ok(())
    }

    pub fn authenticate_and_create_session(
        &self,
        username: &str,
        plain_password: &str,
        pc_hostname: &str,
    ) -> Result<String, &'static str> {
        let conn = self.conn.lock().unwrap();

        let row: Option<(i64, String, i64)> = conn
            .query_row(
                "SELECT id, password_hash, is_active FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| "Database error")?;

        let (user_id, stored_hash, is_active) = match row {
            Some(data) => data,
            None => {
                let _ = conn.execute(
                    "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
                     VALUES (?1, 'LOGIN_FAIL', ?2, 'Unknown username')",
                    params![username, pc_hostname],
                );
                return Err("Invalid credentials");
            }
        };

        if is_active == 0 {
            return Err("Account suspended by administrator");
        }

        let parsed_hash = PasswordHash::new(&stored_hash).map_err(|_| "Corrupt password hash")?;
        if Argon2::default()
            .verify_password(plain_password.as_bytes(), &parsed_hash)
            .is_err()
        {
            let _ = conn.execute(
                "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
                 VALUES (?1, 'LOGIN_FAIL', ?2, 'Wrong password')",
                params![username, pc_hostname],
            );
            return Err("Invalid credentials");
        }

        let token = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sessions (token, user_id, pc_hostname) VALUES (?1, ?2, ?3)",
            params![token, user_id, pc_hostname],
        )
        .map_err(|_| "Failed to create session")?;

        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
             VALUES (?1, 'LOGIN_OK', ?2, 'Session unlocked')",
            params![username, pc_hostname],
        );

        Ok(token)
    }

    pub fn authenticate_admin(
        &self,
        username: &str,
        plain_password: &str,
    ) -> Result<String, &'static str> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(i64, String, String, i64)> = conn
            .query_row(
                "SELECT id, password_hash, role, is_active FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|_| "Database error")?;

        let (user_id, stored_hash, role, is_active) = row.ok_or("Invalid admin credentials")?;
        if role != "admin" || is_active == 0 {
            return Err("Admin privileges required");
        }

        let parsed_hash = PasswordHash::new(&stored_hash).map_err(|_| "Corrupt hash")?;
        if Argon2::default()
            .verify_password(plain_password.as_bytes(), &parsed_hash)
            .is_err()
        {
            return Err("Invalid admin credentials");
        }

        let token = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO sessions (token, user_id, pc_hostname) VALUES (?1, ?2, 'admin-web')",
            params![token, user_id],
        )
        .map_err(|_| "Session error")?;

        Ok(token)
    }

    pub fn verify_admin_token(&self, token: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token = ?1 AND u.role = 'admin' AND u.is_active = 1",
            params![token],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
            > 0
    }

    pub fn delete_session(&self, token: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("DELETE FROM sessions WHERE token = ?1", params![token]);
    }

    pub fn resolve_session(&self, token: &str) -> Option<(i64, String, String)> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT u.id, u.username, s.pc_hostname
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token = ?1",
            params![token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn complete_logout(
        &self,
        token: &str,
        user_id: i64,
        username: &str,
        pc_hostname: &str,
        file_count: i64,
        total_bytes: i64,
    ) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("DELETE FROM sessions WHERE token = ?1", params![token]);
        let _ = conn.execute(
            "INSERT INTO snapshots (user_id, file_count, total_bytes, action)
             VALUES (?1, ?2, ?3, 'save_logout')",
            params![user_id, file_count, total_bytes],
        );
        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
             VALUES (?1, 'SYNC_SAVED', ?2, ?3)",
            params![
                username,
                pc_hostname,
                format!("{} files ({} bytes)", file_count, total_bytes)
            ],
        );
    }

    pub fn log_recovery_event(&self, username: &str, pc_hostname: &str, details: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
             VALUES (?1, 'POWER_CUT_RECOVERY', ?2, ?3)",
            params![username, pc_hostname, details],
        );
    }

    pub fn log_quota_exceeded(&self, username: &str, pc_hostname: &str, used_mb: f64, quota_mb: i64) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
             VALUES (?1, 'QUOTA_EXCEEDED', ?2, ?3)",
            params![
                username,
                pc_hostname,
                format!("Blocked sync: {:.1} MB / {} MB limit", used_mb, quota_mb)
            ],
        );
    }

    pub fn list_users(&self) -> Vec<UserRow> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, username, full_name, role, quota_mb, is_active
                 FROM users ORDER BY role ASC, username ASC",
            )
            .unwrap();
        stmt.query_map([], |r| {
            Ok(UserRow {
                id: r.get(0)?,
                username: r.get(1)?,
                full_name: r.get(2)?,
                role: r.get(3)?,
                quota_mb: r.get(4)?,
                is_active: r.get::<_, i64>(5)? == 1,
            })
        })
        .unwrap()
        .filter_map(|res| res.ok())
        .collect()
    }

    pub fn list_active_sessions(&self) -> Vec<ActiveSessionRow> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT u.username, s.pc_hostname, s.logged_in_at
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.pc_hostname != 'admin-web'
                 ORDER BY s.logged_in_at DESC",
            )
            .unwrap();
        stmt.query_map([], |r| {
            Ok(ActiveSessionRow {
                username: r.get(0)?,
                pc_hostname: r.get(1)?,
                logged_in_at: r.get(2)?,
            })
        })
        .unwrap()
        .filter_map(|res| res.ok())
        .collect()
    }

    pub fn list_recent_audits(&self) -> Vec<AuditRow> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT actor, event_type, pc_hostname, details, created_at
                 FROM audit_logs ORDER BY id DESC LIMIT 15",
            )
            .unwrap();
        stmt.query_map([], |r| {
            Ok(AuditRow {
                actor: r.get(0)?,
                event_type: r.get(1)?,
                pc_hostname: r.get(2)?,
                details: r.get(3)?,
                created_at: r.get(4)?,
            })
        })
        .unwrap()
        .filter_map(|res| res.ok())
        .collect()
    }

    pub fn update_user(
        &self,
        user_id: i64,
        full_name: &str,
        quota_mb: i64,
        is_active: bool,
        new_password: Option<&str>,
    ) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE users SET full_name = ?1, quota_mb = ?2, is_active = ?3 WHERE id = ?4",
            params![full_name, quota_mb, if is_active { 1 } else { 0 }, user_id],
        )
        .map_err(|e| format!("Update failed: {}", e))?;

        if let Some(pw) = new_password {
            if !pw.trim().is_empty() {
                let hash = Self::hash_password(pw.trim())?;
                conn.execute(
                    "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                    params![hash, user_id],
                )
                .map_err(|e| format!("Password update failed: {}", e))?;
            }
        }

        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
             VALUES ('admin', 'USER_UPDATED', 'admin-web', ?1)",
            params![format!("Updated user_id={}", user_id)],
        );
        Ok(())
    }

    pub fn delete_user_and_get_username(&self, user_id: i64) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        let username: Option<String> = conn
            .query_row(
                "SELECT username FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();

        if let Some(ref uname) = username {
            if uname == "admin" {
                return None;
            }
            let _ = conn.execute("DELETE FROM users WHERE id = ?1", params![user_id]);
            let _ = conn.execute(
                "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
                 VALUES ('admin', 'USER_DELETED', 'admin-web', ?1)",
                params![format!("Deleted user '{}'", uname)],
            );
        }
        username
    }

    pub fn log_admin_event(&self, event_type: &str, details: &str) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO audit_logs (actor, event_type, pc_hostname, details)
             VALUES ('admin', ?1, 'admin-web', ?2)",
            params![event_type, details],
        );
    }
}