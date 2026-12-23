//! SQLite persistence for DeskVNC Lane 3 (`lane3.db`).
//!
//! Kept in its own database file inside the app data directory so DeskVNC's
//! existing `hosts.db` schema is never risked or coupled to Lane 3 migrations.

use std::path::Path;

use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, Row};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::{
    hash_password, hash_token, mint_opaque_token, validate_email, validate_non_empty,
    verify_password, DEFAULT_QR_TTL_SECS, DEFAULT_SESSION_TTL_SECS,
};
use crate::error::{Lane3Error, Result};
use crate::models::{
    now_unix_secs, AuditEvent, AuthSessionInfo, ConsentRecord, ConsentSource, ConsentStatusSummary,
    DeletionRequest, DeletionStatus, Lane3Settings, LoginResponse, MonitoringNotice,
    NoticeJurisdiction, NotificationItem, PauseState, QrNoticeView, RecorderKind, RecorderRunState,
    RecorderStatus, RecordingSegment, RecordingSession, Role, WorkerProfile,
};
use crate::notices::{default_notice_templates, sha256_hex, LEGAL_REVIEW_BANNER};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const MIGRATIONS: &[&str] = &[r#"
    CREATE TABLE workers (
        id            TEXT PRIMARY KEY,
        email         TEXT NOT NULL UNIQUE,
        display_name  TEXT NOT NULL,
        role          TEXT NOT NULL,
        jurisdiction  TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        active        INTEGER NOT NULL DEFAULT 1,
        created_at    INTEGER NOT NULL,
        updated_at    INTEGER NOT NULL
    );

    CREATE TABLE auth_sessions (
        token_hash TEXT PRIMARY KEY,
        worker_id  TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER
    );
    CREATE INDEX idx_auth_sessions_worker ON auth_sessions(worker_id);

    CREATE TABLE notice_templates (
        id                    TEXT PRIMARY KEY,
        jurisdiction          TEXT NOT NULL,
        version               TEXT NOT NULL,
        title                 TEXT NOT NULL,
        body                  TEXT NOT NULL,
        content_hash          TEXT NOT NULL,
        requires_legal_review INTEGER NOT NULL DEFAULT 1,
        is_active             INTEGER NOT NULL DEFAULT 1,
        created_at            INTEGER NOT NULL,
        UNIQUE(jurisdiction, version)
    );

    CREATE TABLE consents (
        id                         TEXT PRIMARY KEY,
        worker_id                  TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
        notice_id                  TEXT NOT NULL REFERENCES notice_templates(id),
        jurisdiction               TEXT NOT NULL,
        notice_version             TEXT NOT NULL,
        notice_hash                TEXT NOT NULL,
        acknowledged_posted_notice INTEGER NOT NULL,
        typed_signature            TEXT NOT NULL,
        source                     TEXT NOT NULL,
        qr_token_id                TEXT,
        signed_at                  INTEGER NOT NULL,
        revoked_at                 INTEGER
    );
    CREATE INDEX idx_consents_worker ON consents(worker_id, signed_at DESC);

    CREATE TABLE qr_tokens (
        token_hash     TEXT PRIMARY KEY,
        id             TEXT NOT NULL UNIQUE,
        worker_id      TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
        notice_id      TEXT NOT NULL REFERENCES notice_templates(id),
        jurisdiction   TEXT NOT NULL,
        notice_version TEXT NOT NULL,
        created_at     INTEGER NOT NULL,
        expires_at     INTEGER NOT NULL,
        consumed_at    INTEGER
    );

    CREATE TABLE pause_state (
        id                     INTEGER PRIMARY KEY CHECK (id = 1),
        paused                 INTEGER NOT NULL DEFAULT 0,
        reason                 TEXT,
        requested_by_worker_id TEXT,
        paused_at              INTEGER,
        resume_at              INTEGER,
        duration_minutes       INTEGER,
        updated_at             INTEGER NOT NULL
    );

    CREATE TABLE recorders (
        recorder_id       TEXT PRIMARY KEY,
        kind              TEXT NOT NULL,
        worker_id         TEXT,
        state             TEXT NOT NULL,
        last_heartbeat_at INTEGER,
        detail            TEXT NOT NULL,
        last_error        TEXT
    );

    CREATE TABLE recording_sessions (
        id                TEXT PRIMARY KEY,
        worker_id         TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
        source            TEXT NOT NULL,
        started_at        INTEGER NOT NULL,
        ended_at          INTEGER,
        status            TEXT NOT NULL,
        segments_json     TEXT NOT NULL,
        synced_from_lane4 INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX idx_recording_sessions_worker ON recording_sessions(worker_id, started_at DESC);

    CREATE TABLE deletion_requests (
        id            TEXT PRIMARY KEY,
        worker_id     TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
        scope         TEXT NOT NULL,
        reason        TEXT NOT NULL,
        status        TEXT NOT NULL,
        requested_at  INTEGER NOT NULL,
        updated_at    INTEGER NOT NULL,
        confirmed_at  INTEGER,
        confirmed_by  TEXT,
        lane4_ref     TEXT,
        error_message TEXT
    );
    CREATE INDEX idx_deletions_worker ON deletion_requests(worker_id, requested_at DESC);

    CREATE TABLE audit_log (
        seq             INTEGER PRIMARY KEY AUTOINCREMENT,
        id              TEXT NOT NULL UNIQUE,
        actor_worker_id TEXT,
        actor_role      TEXT,
        action          TEXT NOT NULL,
        target_type     TEXT NOT NULL,
        target_id       TEXT NOT NULL,
        details_json    TEXT NOT NULL,
        created_at      INTEGER NOT NULL,
        prev_hash       TEXT NOT NULL,
        entry_hash      TEXT NOT NULL
    );

    CREATE TABLE notifications (
        id         TEXT PRIMARY KEY,
        worker_id  TEXT,
        kind       TEXT NOT NULL,
        title      TEXT NOT NULL,
        message    TEXT NOT NULL,
        read_at    INTEGER,
        created_at INTEGER NOT NULL
    );
    CREATE INDEX idx_notifications_worker ON notifications(worker_id, created_at DESC);

    CREATE TABLE lane3_settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    "#];

pub struct Lane3Store {
    conn: Mutex<Connection>,
}

impl Lane3Store {
    /// Open (or create) `lane3.db` at `path`, run migrations, and seed versioned draft notice templates.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Lane3Error::Internal(format!("create lane3 dir: {e}")))?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// Open an isolated in-memory database (for unit & integration tests).
    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;

        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let start = version.max(0) as usize;
        for (idx, sql) in MIGRATIONS.iter().enumerate().skip(start) {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", (idx + 1) as i64)?;
            tx.commit()?;
        }

        let now = now_unix_secs();
        conn.execute(
            "INSERT OR IGNORE INTO pause_state (id, paused, updated_at) VALUES (1, 0, ?1)",
            params![now],
        )?;

        for tpl in default_notice_templates(now) {
            conn.execute(
                "INSERT OR IGNORE INTO notice_templates
                 (id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    tpl.id,
                    tpl.jurisdiction,
                    tpl.version,
                    tpl.title,
                    tpl.body,
                    tpl.content_hash,
                    tpl.requires_legal_review as i64,
                    tpl.is_active as i64,
                    tpl.created_at
                ],
            )?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    // ------------------------------------------------------------------ Audit

    fn append_audit_locked(
        conn: &Connection,
        actor: Option<&WorkerProfile>,
        action: &str,
        target_type: &str,
        target_id: &str,
        details: &serde_json::Value,
    ) -> Result<AuditEvent> {
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let id = Uuid::new_v4().to_string();
        let created_at = now_unix_secs();
        let actor_worker_id = actor.map(|a| a.id.clone());
        let actor_role = actor.map(|a| a.role.as_str().to_string());
        let details_json = serde_json::to_string(details)?;
        let entry_hash = compute_audit_hash(
            &prev_hash,
            &id,
            actor_worker_id.as_deref().unwrap_or(""),
            actor_role.as_deref().unwrap_or(""),
            action,
            target_type,
            target_id,
            &details_json,
            created_at,
        );

        conn.execute(
            "INSERT INTO audit_log
             (id, actor_worker_id, actor_role, action, target_type, target_id, details_json, created_at, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                actor_worker_id,
                actor_role,
                action,
                target_type,
                target_id,
                details_json,
                created_at,
                prev_hash,
                entry_hash
            ],
        )?;
        let seq = conn.last_insert_rowid();
        Ok(AuditEvent {
            seq,
            id,
            actor_worker_id,
            actor_role,
            action: action.to_string(),
            target_type: target_type.to_string(),
            target_id: target_id.to_string(),
            details_json,
            created_at,
            prev_hash,
            entry_hash,
        })
    }

    pub fn append_audit(
        &self,
        actor: Option<&WorkerProfile>,
        action: &str,
        target_type: &str,
        target_id: &str,
        details: &serde_json::Value,
    ) -> Result<AuditEvent> {
        let conn = self.conn.lock();
        Self::append_audit_locked(&conn, actor, action, target_type, target_id, details)
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        let conn = self.conn.lock();
        let cap = limit.clamp(1, 500) as i64;
        let mut stmt = conn.prepare(
            "SELECT seq, id, actor_worker_id, actor_role, action, target_type, target_id, details_json, created_at, prev_hash, entry_hash
             FROM audit_log ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![cap], row_to_audit)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Verify every hash link in the audit log from genesis forward.
    pub fn verify_audit_chain(&self) -> Result<bool> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT seq, id, actor_worker_id, actor_role, action, target_type, target_id, details_json, created_at, prev_hash, entry_hash
             FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_audit)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut expected_prev = GENESIS_HASH.to_string();
        for ev in rows {
            if ev.prev_hash != expected_prev {
                return Ok(false);
            }
            let recomputed = compute_audit_hash(
                &ev.prev_hash,
                &ev.id,
                ev.actor_worker_id.as_deref().unwrap_or(""),
                ev.actor_role.as_deref().unwrap_or(""),
                &ev.action,
                &ev.target_type,
                &ev.target_id,
                &ev.details_json,
                ev.created_at,
            );
            if recomputed != ev.entry_hash {
                return Ok(false);
            }
            expected_prev = ev.entry_hash;
        }
        Ok(true)
    }

    // ---------------------------------------------------------- Notifications

    fn push_notification_locked(
        conn: &Connection,
        worker_id: Option<&str>,
        kind: &str,
        title: &str,
        message: &str,
    ) -> Result<NotificationItem> {
        let id = Uuid::new_v4().to_string();
        let created_at = now_unix_secs();
        conn.execute(
            "INSERT INTO notifications (id, worker_id, kind, title, message, read_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
            params![id, worker_id, kind, title, message, created_at],
        )?;
        Ok(NotificationItem {
            id,
            worker_id: worker_id.map(str::to_string),
            kind: kind.to_string(),
            title: title.to_string(),
            message: message.to_string(),
            read_at: None,
            created_at,
        })
    }

    pub fn push_notification(
        &self,
        worker_id: Option<&str>,
        kind: &str,
        title: &str,
        message: &str,
    ) -> Result<NotificationItem> {
        let conn = self.conn.lock();
        Self::push_notification_locked(&conn, worker_id, kind, title, message)
    }

    pub fn list_notifications(&self, worker_id: Option<&str>) -> Result<Vec<NotificationItem>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, worker_id, kind, title, message, read_at, created_at
             FROM notifications
             WHERE worker_id IS NULL OR (?1 IS NOT NULL AND worker_id = ?1)
             ORDER BY created_at DESC LIMIT 100",
        )?;
        let rows = stmt
            .query_map(params![worker_id], |r| {
                Ok(NotificationItem {
                    id: r.get(0)?,
                    worker_id: r.get(1)?,
                    kind: r.get(2)?,
                    title: r.get(3)?,
                    message: r.get(4)?,
                    read_at: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn count_unread_notifications(&self, worker_id: Option<&str>) -> Result<usize> {
        let conn = self.conn.lock();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM notifications
             WHERE read_at IS NULL AND (worker_id IS NULL OR (?1 IS NOT NULL AND worker_id = ?1))",
            params![worker_id],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    pub fn mark_notification_read(&self, id: &str, worker_id: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        let updated = conn.execute(
            "UPDATE notifications SET read_at = ?1
             WHERE id = ?2 AND (worker_id IS NULL OR (?3 IS NOT NULL AND worker_id = ?3))",
            params![now_unix_secs(), id, worker_id],
        )?;
        if updated == 0 {
            return Err(Lane3Error::NotFound("notification not found".into()));
        }
        Ok(())
    }

    // --------------------------------------------------- Workers & Sessions

    pub fn register_worker(
        &self,
        email: &str,
        display_name: &str,
        password: &str,
        jurisdiction: &str,
        role: Role,
    ) -> Result<LoginResponse> {
        let email = validate_email(email)?;
        let display_name = validate_non_empty(display_name, "display name", 120)?;
        let jur = NoticeJurisdiction::parse(jurisdiction).ok_or_else(|| {
            Lane3Error::Validation(format!("unsupported jurisdiction: {jurisdiction}"))
        })?;
        let password_hash = hash_password(password)?;
        let id = Uuid::new_v4().to_string();
        let now = now_unix_secs();

        let conn = self.conn.lock();
        let exists: Option<String> = conn
            .query_row(
                "SELECT id FROM workers WHERE email = ?1",
                params![email],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(Lane3Error::Conflict(
                "an account with this email already exists".into(),
            ));
        }

        conn.execute(
            "INSERT INTO workers (id, email, display_name, role, jurisdiction, password_hash, active, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?7)",
            params![id, email, display_name, role.as_str(), jur.code(), password_hash, now],
        )?;

        let worker = WorkerProfile {
            id: id.clone(),
            email,
            display_name: display_name.clone(),
            role,
            jurisdiction: jur.code().to_string(),
            active: true,
            created_at: now,
            updated_at: now,
        };

        let token = mint_opaque_token();
        let expires_at = now + DEFAULT_SESSION_TTL_SECS;
        conn.execute(
            "INSERT INTO auth_sessions (token_hash, worker_id, created_at, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![hash_token(&token), id, now, expires_at],
        )?;

        Self::append_audit_locked(
            &conn,
            Some(&worker),
            "worker.registered",
            "worker",
            &id,
            &serde_json::json!({ "jurisdiction": jur.code(), "role": role.as_str() }),
        )?;
        Self::push_notification_locked(
            &conn,
            Some(&id),
            "consent",
            "Review monitoring notice",
            "Recording stays blocked until you review and sign your jurisdiction's monitoring notice.",
        )?;

        Ok(LoginResponse {
            token,
            session: AuthSessionInfo { worker, expires_at },
        })
    }

    pub fn login(&self, email: &str, password: &str) -> Result<LoginResponse> {
        let email = validate_email(email)?;
        if password.is_empty() {
            return Err(Lane3Error::InvalidCredentials);
        }
        let conn = self.conn.lock();
        let row: Option<(WorkerProfile, String)> = conn
            .query_row(
                "SELECT id, email, display_name, role, jurisdiction, active, created_at, updated_at, password_hash
                 FROM workers WHERE email = ?1",
                params![email],
                |r| {
                    let wp = row_to_worker(r)?;
                    let hash: String = r.get(8)?;
                    Ok((wp, hash))
                },
            )
            .optional()?;

        let Some((worker, password_hash)) = row else {
            return Err(Lane3Error::InvalidCredentials);
        };
        if !worker.active || !verify_password(password, &password_hash) {
            let _ = Self::append_audit_locked(
                &conn,
                None,
                "auth.login_failed",
                "worker",
                &worker.id,
                &serde_json::json!({ "email": worker.email }),
            );
            return Err(Lane3Error::InvalidCredentials);
        }

        let now = now_unix_secs();
        let token = mint_opaque_token();
        let expires_at = now + DEFAULT_SESSION_TTL_SECS;
        conn.execute(
            "INSERT INTO auth_sessions (token_hash, worker_id, created_at, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![hash_token(&token), worker.id, now, expires_at],
        )?;
        Self::append_audit_locked(
            &conn,
            Some(&worker),
            "auth.login",
            "worker",
            &worker.id,
            &serde_json::json!({ "expiresAt": expires_at }),
        )?;
        Ok(LoginResponse {
            token,
            session: AuthSessionInfo { worker, expires_at },
        })
    }

    pub fn validate_session(&self, raw_token: &str) -> Result<AuthSessionInfo> {
        let token_hash = hash_token(raw_token);
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let row: Option<(WorkerProfile, i64, Option<i64>)> = conn
            .query_row(
                "SELECT w.id, w.email, w.display_name, w.role, w.jurisdiction, w.active, w.created_at, w.updated_at,
                        s.expires_at, s.revoked_at
                 FROM auth_sessions s
                 JOIN workers w ON w.id = s.worker_id
                 WHERE s.token_hash = ?1",
                params![token_hash],
                |r| {
                    let wp = row_to_worker(r)?;
                    let expires_at: i64 = r.get(8)?;
                    let revoked_at: Option<i64> = r.get(9)?;
                    Ok((wp, expires_at, revoked_at))
                },
            )
            .optional()?;

        let Some((worker, expires_at, revoked_at)) = row else {
            return Err(Lane3Error::Unauthenticated);
        };
        if revoked_at.is_some() || expires_at <= now || !worker.active {
            return Err(Lane3Error::SessionExpired);
        }
        Ok(AuthSessionInfo { worker, expires_at })
    }

    pub fn logout(&self, raw_token: &str) -> Result<()> {
        let token_hash = hash_token(raw_token);
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let worker_id: Option<String> = conn
            .query_row(
                "SELECT worker_id FROM auth_sessions WHERE token_hash = ?1",
                params![token_hash],
                |r| r.get(0),
            )
            .optional()?;
        conn.execute(
            "UPDATE auth_sessions SET revoked_at = ?1 WHERE token_hash = ?2 AND revoked_at IS NULL",
            params![now, token_hash],
        )?;
        if let Some(wid) = worker_id {
            if let Ok(wp) = Self::get_worker_locked(&conn, &wid) {
                let _ = Self::append_audit_locked(
                    &conn,
                    Some(&wp),
                    "auth.logout",
                    "worker",
                    &wid,
                    &serde_json::json!({}),
                );
            }
        }
        Ok(())
    }

    pub fn update_worker_jurisdiction(
        &self,
        actor: &WorkerProfile,
        jurisdiction: &str,
    ) -> Result<WorkerProfile> {
        let jur = NoticeJurisdiction::parse(jurisdiction).ok_or_else(|| {
            Lane3Error::Validation(format!("unsupported jurisdiction: {jurisdiction}"))
        })?;
        let now = now_unix_secs();
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE workers SET jurisdiction = ?1, updated_at = ?2 WHERE id = ?3",
            params![jur.code(), now, actor.id],
        )?;
        let updated = Self::get_worker_locked(&conn, &actor.id)?;
        Self::append_audit_locked(
            &conn,
            Some(&updated),
            "worker.jurisdiction_updated",
            "worker",
            &actor.id,
            &serde_json::json!({ "jurisdiction": jur.code() }),
        )?;
        Ok(updated)
    }

    pub fn count_workers(&self) -> Result<usize> {
        let conn = self.conn.lock();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM workers", [], |r| r.get(0))?;
        Ok(count.max(0) as usize)
    }

    pub fn get_worker_by_id(&self, id: &str) -> Result<WorkerProfile> {
        let conn = self.conn.lock();
        Self::get_worker_locked(&conn, id)
    }

    fn get_worker_locked(conn: &Connection, id: &str) -> Result<WorkerProfile> {
        conn.query_row(
            "SELECT id, email, display_name, role, jurisdiction, active, created_at, updated_at
             FROM workers WHERE id = ?1",
            params![id],
            row_to_worker,
        )
        .optional()?
        .ok_or_else(|| Lane3Error::NotFound("worker not found".into()))
    }

    // --------------------------------------------------- Notices & Consent

    pub fn list_notices(&self) -> Result<Vec<MonitoringNotice>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at
             FROM notice_templates
             ORDER BY jurisdiction ASC, created_at DESC",
        )?;
        let rows = stmt
            .query_map([], row_to_notice)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_active_notice_for_jurisdiction(
        &self,
        jurisdiction: &str,
    ) -> Result<MonitoringNotice> {
        let jur = NoticeJurisdiction::parse(jurisdiction).ok_or_else(|| {
            Lane3Error::Validation(format!("unsupported jurisdiction: {jurisdiction}"))
        })?;
        let conn = self.conn.lock();
        Self::get_active_notice_locked(&conn, jur.code())
    }

    fn get_active_notice_locked(conn: &Connection, jur_code: &str) -> Result<MonitoringNotice> {
        conn.query_row(
            "SELECT id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at
             FROM notice_templates
             WHERE jurisdiction = ?1 AND is_active = 1
             ORDER BY created_at DESC LIMIT 1",
            params![jur_code],
            row_to_notice,
        )
        .optional()?
        .ok_or_else(|| Lane3Error::NotFound(format!("no active notice template for {jur_code}")))
    }

    /// Save a new version of a monitoring notice template (Owner / IT Admin only).
    /// Deactivates previous active version for that jurisdiction so workers must re-sign the new version.
    pub fn publish_notice_version(
        &self,
        actor: &WorkerProfile,
        jurisdiction: &str,
        version: &str,
        title: &str,
        body: &str,
        requires_legal_review: bool,
    ) -> Result<MonitoringNotice> {
        let jur = NoticeJurisdiction::parse(jurisdiction).ok_or_else(|| {
            Lane3Error::Validation(format!("unsupported jurisdiction: {jurisdiction}"))
        })?;
        let version = validate_non_empty(version, "version", 40)?;
        let title = validate_non_empty(title, "title", 200)?;
        let body = validate_non_empty(body, "notice body", 20_000)?;
        let content_hash = sha256_hex(&format!("{}|{}|{}|{}", jur.code(), version, title, body));
        let id = format!(
            "notice-{}-{}-{}",
            jur.code().to_ascii_lowercase(),
            version.replace(
                |c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-',
                "-"
            ),
            &Uuid::new_v4().to_string()[..8]
        );
        let now = now_unix_secs();

        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE notice_templates SET is_active = 0 WHERE jurisdiction = ?1",
            params![jur.code()],
        )?;
        tx.execute(
            "INSERT INTO notice_templates
             (id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
            params![id, jur.code(), version, title, body, content_hash, requires_legal_review as i64, now],
        )?;
        Self::append_audit_locked(
            &tx,
            Some(actor),
            "notice.published",
            "notice_template",
            &id,
            &serde_json::json!({
                "jurisdiction": jur.code(),
                "version": version,
                "contentHash": content_hash,
                "requiresLegalReview": requires_legal_review
            }),
        )?;
        tx.commit()?;

        Ok(MonitoringNotice {
            id,
            jurisdiction: jur.code().to_string(),
            jurisdiction_label: jur.display_name().to_string(),
            version,
            title,
            body,
            content_hash,
            requires_legal_review,
            legal_review_banner: if requires_legal_review {
                LEGAL_REVIEW_BANNER.to_string()
            } else {
                String::new()
            },
            is_active: true,
            created_at: now,
        })
    }

    pub fn sign_notice(
        &self,
        worker: &WorkerProfile,
        notice_id: &str,
        acknowledged_posted_notice: bool,
        typed_signature: &str,
        source: ConsentSource,
        qr_token_id: Option<&str>,
    ) -> Result<ConsentRecord> {
        if !acknowledged_posted_notice {
            return Err(Lane3Error::Validation(
                "you must acknowledge that you have seen the posted monitoring notice".into(),
            ));
        }
        let signature = validate_non_empty(typed_signature, "typed signature", 120)?;
        if signature.chars().count() < 2 {
            return Err(Lane3Error::Validation(
                "enter your full name as your electronic signature".into(),
            ));
        }
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let notice: MonitoringNotice = conn
            .query_row(
                "SELECT id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at
                 FROM notice_templates WHERE id = ?1",
                params![notice_id],
                row_to_notice,
            )
            .optional()?
            .ok_or_else(|| Lane3Error::NotFound("notice template not found".into()))?;

        let id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO consents
             (id, worker_id, notice_id, jurisdiction, notice_version, notice_hash, acknowledged_posted_notice, typed_signature, source, qr_token_id, signed_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, ?10, NULL)",
            params![
                id,
                worker.id,
                notice.id,
                notice.jurisdiction,
                notice.version,
                notice.content_hash,
                signature,
                source.as_str(),
                qr_token_id,
                now
            ],
        )?;
        Self::append_audit_locked(
            &conn,
            Some(worker),
            "consent.signed",
            "consent",
            &id,
            &serde_json::json!({
                "noticeId": notice.id,
                "jurisdiction": notice.jurisdiction,
                "noticeVersion": notice.version,
                "noticeHash": notice.content_hash,
                "source": source.as_str(),
                "qrTokenId": qr_token_id
            }),
        )?;
        Self::push_notification_locked(
            &conn,
            Some(&worker.id),
            "consent",
            "Monitoring notice signed",
            &format!(
                "Signed {} (version {}) via {}.",
                notice.jurisdiction,
                notice.version,
                source.as_str()
            ),
        )?;

        Ok(ConsentRecord {
            id,
            worker_id: worker.id.clone(),
            notice_id: notice.id,
            jurisdiction: notice.jurisdiction,
            notice_version: notice.version,
            notice_hash: notice.content_hash,
            acknowledged_posted_notice: true,
            typed_signature: signature,
            source,
            qr_token_id: qr_token_id.map(str::to_string),
            signed_at: now,
            revoked_at: None,
        })
    }

    pub fn revoke_consent(&self, worker: &WorkerProfile, consent_id: &str) -> Result<()> {
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let updated = conn.execute(
            "UPDATE consents SET revoked_at = ?1 WHERE id = ?2 AND worker_id = ?3 AND revoked_at IS NULL",
            params![now, consent_id, worker.id],
        )?;
        if updated == 0 {
            return Err(Lane3Error::NotFound(
                "active consent record not found".into(),
            ));
        }
        Self::append_audit_locked(
            &conn,
            Some(worker),
            "consent.revoked",
            "consent",
            consent_id,
            &serde_json::json!({}),
        )?;
        Self::push_notification_locked(
            &conn,
            Some(&worker.id),
            "consent",
            "Consent revoked — recording stopped",
            "You revoked your monitoring notice acknowledgement. Recording is now blocked.",
        )?;
        Ok(())
    }

    pub fn list_consents_for_worker(&self, worker_id: &str) -> Result<Vec<ConsentRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, worker_id, notice_id, jurisdiction, notice_version, notice_hash,
                    acknowledged_posted_notice, typed_signature, source, qr_token_id, signed_at, revoked_at
             FROM consents WHERE worker_id = ?1 ORDER BY rowid DESC",
        )?;
        let rows = stmt
            .query_map(params![worker_id], row_to_consent)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn consent_status_for_worker(
        &self,
        worker: &WorkerProfile,
    ) -> Result<ConsentStatusSummary> {
        let conn = self.conn.lock();
        let active_notice = Self::get_active_notice_locked(&conn, &worker.jurisdiction)?;
        let latest: Option<ConsentRecord> = conn
            .query_row(
                "SELECT id, worker_id, notice_id, jurisdiction, notice_version, notice_hash,
                        acknowledged_posted_notice, typed_signature, source, qr_token_id, signed_at, revoked_at
                 FROM consents
                 WHERE worker_id = ?1 AND notice_id = ?2
                 ORDER BY rowid DESC LIMIT 1",
                params![worker.id, active_notice.id],
                row_to_consent,
            )
            .optional()?;

        let (valid, reason) = match &latest {
            None => (
                false,
                format!(
                    "Monitoring notice {} ({}) has not been signed yet",
                    active_notice.jurisdiction, active_notice.version
                ),
            ),
            Some(c) if c.revoked_at.is_some() => (
                false,
                "Consent was revoked; re-acknowledgement is required before recording".into(),
            ),
            Some(c) if !c.acknowledged_posted_notice => (
                false,
                "Posted monitoring notice acknowledgement is missing".into(),
            ),
            Some(c) if c.notice_hash != active_notice.content_hash => (
                false,
                "Monitoring notice template has changed; please review and re-sign".into(),
            ),
            Some(_) => (
                true,
                "Valid consent recorded for current notice version".into(),
            ),
        };

        Ok(ConsentStatusSummary {
            valid,
            jurisdiction: active_notice.jurisdiction,
            required_notice_id: active_notice.id,
            required_notice_version: active_notice.version,
            latest_consent: latest,
            reason,
        })
    }

    // -------------------------------------------------------------- QR Tokens

    pub fn create_qr_token(
        &self,
        worker: &WorkerProfile,
        notice_id: &str,
    ) -> Result<(String, String, MonitoringNotice, i64)> {
        let conn = self.conn.lock();
        let notice: MonitoringNotice = conn
            .query_row(
                "SELECT id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at
                 FROM notice_templates WHERE id = ?1",
                params![notice_id],
                row_to_notice,
            )
            .optional()?
            .ok_or_else(|| Lane3Error::NotFound("notice template not found".into()))?;

        let raw_token = mint_opaque_token();
        let token_hash = hash_token(&raw_token);
        let id = Uuid::new_v4().to_string();
        let now = now_unix_secs();
        let expires_at = now + DEFAULT_QR_TTL_SECS;

        conn.execute(
            "INSERT INTO qr_tokens (token_hash, id, worker_id, notice_id, jurisdiction, notice_version, created_at, expires_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
            params![token_hash, id, worker.id, notice.id, notice.jurisdiction, notice.version, now, expires_at],
        )?;
        Self::append_audit_locked(
            &conn,
            Some(worker),
            "consent.qr_created",
            "qr_token",
            &id,
            &serde_json::json!({
                "noticeId": notice.id,
                "jurisdiction": notice.jurisdiction,
                "noticeVersion": notice.version,
                "expiresAt": expires_at
            }),
        )?;
        Ok((id, raw_token, notice, expires_at))
    }

    pub fn inspect_qr_token(&self, raw_token: &str) -> Result<QrNoticeView> {
        let token_hash = hash_token(raw_token);
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let row: Option<(String, String, String, String, i64, Option<i64>)> = conn
            .query_row(
                "SELECT q.id, q.worker_id, w.display_name, q.notice_id, q.expires_at, q.consumed_at
                 FROM qr_tokens q
                 JOIN workers w ON w.id = q.worker_id
                 WHERE q.token_hash = ?1",
                params![token_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((token_id, worker_id, worker_display_name, notice_id, expires_at, consumed_at)) =
            row
        else {
            return Err(Lane3Error::InvalidQrToken("token not recognized".into()));
        };
        if expires_at <= now {
            return Err(Lane3Error::InvalidQrToken(
                "QR signing link has expired".into(),
            ));
        }
        let notice: MonitoringNotice = conn
            .query_row(
                "SELECT id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at
                 FROM notice_templates WHERE id = ?1",
                params![notice_id],
                row_to_notice,
            )
            .optional()?
            .ok_or_else(|| Lane3Error::NotFound("notice template missing".into()))?;
        Ok(QrNoticeView {
            token_id,
            worker_display_name,
            worker_id,
            notice,
            expires_at,
            already_signed: consumed_at.is_some(),
        })
    }

    pub fn consume_qr_and_sign(
        &self,
        raw_token: &str,
        acknowledged_posted_notice: bool,
        typed_signature: &str,
    ) -> Result<ConsentRecord> {
        if !acknowledged_posted_notice {
            return Err(Lane3Error::Validation(
                "you must acknowledge that you have seen the posted monitoring notice".into(),
            ));
        }
        let signature = validate_non_empty(typed_signature, "typed signature", 120)?;
        if signature.chars().count() < 2 {
            return Err(Lane3Error::Validation(
                "enter your full name as your electronic signature".into(),
            ));
        }

        let token_hash = hash_token(raw_token);
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction()?;

        let row: Option<(String, String, String, i64, Option<i64>)> = tx
            .query_row(
                "SELECT id, worker_id, notice_id, expires_at, consumed_at
                 FROM qr_tokens WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((token_id, worker_id, notice_id, expires_at, consumed_at)) = row else {
            return Err(Lane3Error::InvalidQrToken("token not recognized".into()));
        };
        if consumed_at.is_some() {
            return Err(Lane3Error::InvalidQrToken(
                "this QR link has already been used".into(),
            ));
        }
        if expires_at <= now {
            return Err(Lane3Error::InvalidQrToken(
                "this QR link has expired".into(),
            ));
        }

        let worker = Self::get_worker_locked(&tx, &worker_id)?;
        let notice: MonitoringNotice = tx
            .query_row(
                "SELECT id, jurisdiction, version, title, body, content_hash, requires_legal_review, is_active, created_at
                 FROM notice_templates WHERE id = ?1",
                params![notice_id],
                row_to_notice,
            )
            .optional()?
            .ok_or_else(|| Lane3Error::NotFound("notice template missing".into()))?;

        let changed = tx.execute(
            "UPDATE qr_tokens SET consumed_at = ?1 WHERE token_hash = ?2 AND consumed_at IS NULL",
            params![now, token_hash],
        )?;
        if changed != 1 {
            return Err(Lane3Error::InvalidQrToken(
                "this QR link has already been used".into(),
            ));
        }

        let consent_id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO consents
             (id, worker_id, notice_id, jurisdiction, notice_version, notice_hash, acknowledged_posted_notice, typed_signature, source, qr_token_id, signed_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, 'qr', ?8, ?9, NULL)",
            params![
                consent_id,
                worker.id,
                notice.id,
                notice.jurisdiction,
                notice.version,
                notice.content_hash,
                signature,
                token_id,
                now
            ],
        )?;
        Self::append_audit_locked(
            &tx,
            Some(&worker),
            "consent.qr_signed",
            "consent",
            &consent_id,
            &serde_json::json!({
                "noticeId": notice.id,
                "jurisdiction": notice.jurisdiction,
                "noticeVersion": notice.version,
                "noticeHash": notice.content_hash,
                "qrTokenId": token_id
            }),
        )?;
        Self::push_notification_locked(
            &tx,
            Some(&worker.id),
            "consent",
            "QR acknowledgement received",
            &format!(
                "Signed {} (version {}) via mobile QR link.",
                notice.jurisdiction, notice.version
            ),
        )?;
        tx.commit()?;

        Ok(ConsentRecord {
            id: consent_id,
            worker_id: worker.id,
            notice_id: notice.id,
            jurisdiction: notice.jurisdiction,
            notice_version: notice.version,
            notice_hash: notice.content_hash,
            acknowledged_posted_notice: true,
            typed_signature: signature,
            source: ConsentSource::Qr,
            qr_token_id: Some(token_id),
            signed_at: now,
            revoked_at: None,
        })
    }

    // --------------------------------------------------- Pause & Recorders

    pub fn get_pause_state(&self) -> Result<PauseState> {
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let pause_row = conn.query_row(
            "SELECT paused, reason, requested_by_worker_id, paused_at, resume_at, duration_minutes, updated_at
             FROM pause_state WHERE id = 1",
            [],
            |r| {
                let paused = r.get::<_, i64>(0)? != 0;
                let resume_at: Option<i64> = r.get(4)?;
                Ok(PauseState {
                    paused,
                    reason: r.get(1)?,
                    requested_by_worker_id: r.get(2)?,
                    paused_at: r.get(3)?,
                    resume_at,
                    duration_minutes: r.get(5)?,
                    remaining_seconds: if paused {
                        resume_at.map(|ra| (ra - now).max(0) as u64)
                    } else {
                        None
                    },
                    updated_at: r.get(6)?,
                })
            },
        )?;
        Ok(pause_row)
    }

    pub fn set_pause_state(
        &self,
        actor: Option<&WorkerProfile>,
        paused: bool,
        reason: Option<String>,
        duration_minutes: Option<u32>,
    ) -> Result<PauseState> {
        let now = now_unix_secs();
        let (paused_at, resume_at, dur) = if paused {
            let clamped = duration_minutes.map(|m| m.clamp(1, 1440));
            let ra = clamped.map(|m| now + (m as i64) * 60);
            (Some(now), ra, clamped)
        } else {
            (None, None, None)
        };
        let requested_by = actor.map(|a| a.id.clone());
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE pause_state
             SET paused = ?1, reason = ?2, requested_by_worker_id = ?3,
                 paused_at = ?4, resume_at = ?5, duration_minutes = ?6, updated_at = ?7
             WHERE id = 1",
            params![
                paused as i64,
                reason,
                requested_by,
                paused_at,
                resume_at,
                dur,
                now
            ],
        )?;
        Self::append_audit_locked(
            &conn,
            actor,
            if paused {
                "recording.paused"
            } else {
                "recording.resumed"
            },
            "pause_state",
            "global",
            &serde_json::json!({
                "paused": paused,
                "reason": reason,
                "durationMinutes": dur,
                "resumeAt": resume_at
            }),
        )?;
        Ok(PauseState {
            paused,
            reason,
            requested_by_worker_id: requested_by,
            paused_at,
            resume_at,
            duration_minutes: dur,
            remaining_seconds: if paused {
                resume_at.map(|ra| (ra - now).max(0) as u64)
            } else {
                None
            },
            updated_at: now,
        })
    }

    pub fn record_recorder_heartbeat(
        &self,
        recorder_id: &str,
        kind: RecorderKind,
        worker_id: Option<&str>,
        state: RecorderRunState,
        detail: &str,
        last_error: Option<&str>,
    ) -> Result<()> {
        let now = now_unix_secs();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO recorders (recorder_id, kind, worker_id, state, last_heartbeat_at, detail, last_error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(recorder_id) DO UPDATE SET
               kind = excluded.kind,
               worker_id = excluded.worker_id,
               state = excluded.state,
               last_heartbeat_at = excluded.last_heartbeat_at,
               detail = excluded.detail,
               last_error = excluded.last_error",
            params![recorder_id, kind.as_str(), worker_id, state.as_str(), now, detail, last_error],
        )?;
        Ok(())
    }

    pub fn latest_recorder_for_kind(
        &self,
        kind: RecorderKind,
        heartbeat_ttl_secs: i64,
    ) -> Result<Option<RecorderStatus>> {
        let now = now_unix_secs();
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                "SELECT recorder_id, kind, worker_id, state, last_heartbeat_at, detail, last_error
                 FROM recorders WHERE kind = ?1
                 ORDER BY COALESCE(last_heartbeat_at, 0) DESC LIMIT 1",
                params![kind.as_str()],
                |r| {
                    let k: String = r.get(1)?;
                    let st: String = r.get(3)?;
                    let hb: Option<i64> = r.get(4)?;
                    let raw_detail: String = r.get(5)?;
                    let fresh = hb.is_some_and(|t| now - t <= heartbeat_ttl_secs);
                    Ok(RecorderStatus {
                        recorder_id: r.get(0)?,
                        kind: RecorderKind::parse(&k).unwrap_or(kind),
                        worker_id: r.get(2)?,
                        state: if fresh {
                            RecorderRunState::parse(&st)
                        } else {
                            RecorderRunState::Disconnected
                        },
                        last_heartbeat_at: hb,
                        healthy: fresh,
                        detail: if fresh {
                            raw_detail
                        } else {
                            "Recorder heartbeat timed out — fail-closed (stopped)".to_string()
                        },
                        last_error: r.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // --------------------------------------------------- Recording Sessions

    pub fn upsert_recording_session(&self, session: &RecordingSession) -> Result<()> {
        let conn = self.conn.lock();
        let segments_json = serde_json::to_string(&session.segments)?;
        conn.execute(
            "INSERT INTO recording_sessions (id, worker_id, source, started_at, ended_at, status, segments_json, synced_from_lane4)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               ended_at = excluded.ended_at,
               status = excluded.status,
               segments_json = excluded.segments_json,
               synced_from_lane4 = excluded.synced_from_lane4",
            params![
                session.id,
                session.worker_id,
                session.source,
                session.started_at,
                session.ended_at,
                session.status,
                segments_json,
                session.synced_from_lane4 as i64
            ],
        )?;
        Ok(())
    }

    pub fn list_recording_sessions_for_worker(
        &self,
        worker_id: &str,
    ) -> Result<Vec<RecordingSession>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, worker_id, source, started_at, ended_at, status, segments_json, synced_from_lane4
             FROM recording_sessions WHERE worker_id = ?1 ORDER BY started_at DESC LIMIT 200",
        )?;
        let rows = stmt
            .query_map(params![worker_id], |r| {
                let started_at: i64 = r.get(3)?;
                let ended_at: Option<i64> = r.get(4)?;
                let seg_raw: String = r.get(6)?;
                let segments: Vec<RecordingSegment> =
                    serde_json::from_str(&seg_raw).unwrap_or_default();
                let duration_seconds = ended_at
                    .map(|e| (e - started_at).max(0) as u64)
                    .unwrap_or(0);
                Ok(RecordingSession {
                    id: r.get(0)?,
                    worker_id: r.get(1)?,
                    source: r.get(2)?,
                    started_at,
                    ended_at,
                    duration_seconds,
                    status: r.get(5)?,
                    segments,
                    synced_from_lane4: r.get::<_, i64>(7)? != 0,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---------------------------------------------------- Deletion Requests

    pub fn create_deletion_request(
        &self,
        worker: &WorkerProfile,
        scope: &str,
        reason: &str,
    ) -> Result<DeletionRequest> {
        let scope = validate_non_empty(scope, "deletion scope", 80)?;
        let reason = reason.trim().chars().take(500).collect::<String>();
        let id = Uuid::new_v4().to_string();
        let now = now_unix_secs();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO deletion_requests
             (id, worker_id, scope, reason, status, requested_at, updated_at, confirmed_at, confirmed_by, lane4_ref, error_message)
             VALUES (?1, ?2, ?3, ?4, 'requested', ?5, ?5, NULL, NULL, NULL, NULL)",
            params![id, worker.id, scope, reason, now],
        )?;
        Self::append_audit_locked(
            &conn,
            Some(worker),
            "deletion.requested",
            "deletion_request",
            &id,
            &serde_json::json!({ "scope": scope, "status": "requested" }),
        )?;
        Self::push_notification_locked(
            &conn,
            Some(&worker.id),
            "deletion",
            "Deletion request submitted",
            "Status is Requested. Data will only be marked Completed after Lane 4 storage confirms deletion.",
        )?;
        Ok(DeletionRequest {
            id,
            worker_id: worker.id.clone(),
            scope,
            reason,
            status: DeletionStatus::Requested,
            requested_at: now,
            updated_at: now,
            confirmed_at: None,
            confirmed_by: None,
            lane4_ref: None,
            error_message: None,
        })
    }

    pub fn update_deletion_status(
        &self,
        actor: Option<&WorkerProfile>,
        request_id: &str,
        status: DeletionStatus,
        confirmed_by: Option<&str>,
        lane4_ref: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<DeletionRequest> {
        let now = now_unix_secs();
        let confirmed_at = if status == DeletionStatus::Completed {
            Some(now)
        } else {
            None
        };
        let conn = self.conn.lock();
        let (worker_id, current_status_raw): (String, String) = conn
            .query_row(
                "SELECT worker_id, status FROM deletion_requests WHERE id = ?1",
                params![request_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| Lane3Error::NotFound("deletion request not found".into()))?;
        let current_status = DeletionStatus::parse(&current_status_raw);
        if current_status == DeletionStatus::Completed && status != DeletionStatus::Completed {
            return Err(Lane3Error::Conflict(
                "a completed deletion request cannot be reverted to an earlier status".into(),
            ));
        }

        conn.execute(
            "UPDATE deletion_requests
             SET status = ?1, updated_at = ?2,
                 confirmed_at = COALESCE(?3, confirmed_at),
                 confirmed_by = COALESCE(?4, confirmed_by),
                 lane4_ref = COALESCE(?5, lane4_ref),
                 error_message = ?6
             WHERE id = ?7",
            params![
                status.as_str(),
                now,
                confirmed_at,
                confirmed_by,
                lane4_ref,
                error_message,
                request_id
            ],
        )?;
        Self::append_audit_locked(
            &conn,
            actor,
            "deletion.status_updated",
            "deletion_request",
            request_id,
            &serde_json::json!({
                "status": status.as_str(),
                "lane4Ref": lane4_ref,
                "confirmedBy": confirmed_by,
                "error": error_message
            }),
        )?;
        let title = match status {
            DeletionStatus::Requested => "Deletion request recorded",
            DeletionStatus::Processing => "Deletion request processing",
            DeletionStatus::Completed => "Deletion confirmed complete",
            DeletionStatus::Failed => "Deletion request failed",
        };
        Self::push_notification_locked(
            &conn,
            Some(&worker_id),
            "deletion",
            title,
            &format!("Request {request_id} status is now {}.", status.as_str()),
        )?;
        conn.query_row(
            "SELECT id, worker_id, scope, reason, status, requested_at, updated_at, confirmed_at, confirmed_by, lane4_ref, error_message
             FROM deletion_requests WHERE id = ?1",
            params![request_id],
            row_to_deletion,
        )
        .map_err(Into::into)
    }

    pub fn list_deletions_for_worker(&self, worker_id: &str) -> Result<Vec<DeletionRequest>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, worker_id, scope, reason, status, requested_at, updated_at, confirmed_at, confirmed_by, lane4_ref, error_message
             FROM deletion_requests WHERE worker_id = ?1 ORDER BY requested_at DESC",
        )?;
        let rows = stmt
            .query_map(params![worker_id], row_to_deletion)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ------------------------------------------------------------- Settings

    pub fn get_settings(&self) -> Result<Lane3Settings> {
        let conn = self.conn.lock();
        let get = |k: &str| -> Result<Option<String>> {
            conn.query_row(
                "SELECT value FROM lane3_settings WHERE key = ?1",
                params![k],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
        };
        let default_pause_minutes = get("default_pause_minutes")?
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(20)
            .clamp(1, 240);
        Ok(Lane3Settings {
            public_qr_base_url: get("public_qr_base_url")?.filter(|s| !s.trim().is_empty()),
            control_server_url: get("control_server_url")?.filter(|s| !s.trim().is_empty()),
            lane4_api_url: get("lane4_api_url")?.filter(|s| !s.trim().is_empty()),
            default_pause_minutes,
        })
    }

    pub fn save_settings(
        &self,
        actor: Option<&WorkerProfile>,
        settings: &Lane3Settings,
    ) -> Result<Lane3Settings> {
        if let Some(url) = settings.public_qr_base_url.as_deref() {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                validate_public_qr_url(trimmed)?;
            }
        }
        let cleaned = Lane3Settings {
            public_qr_base_url: settings
                .public_qr_base_url
                .as_ref()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty()),
            control_server_url: settings
                .control_server_url
                .as_ref()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty()),
            lane4_api_url: settings
                .lane4_api_url
                .as_ref()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty()),
            default_pause_minutes: settings.default_pause_minutes.clamp(1, 240),
        };
        let conn = self.conn.lock();
        let set = |k: &str, v: &str| -> Result<()> {
            conn.execute(
                "INSERT INTO lane3_settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
            Ok(())
        };
        set(
            "public_qr_base_url",
            cleaned.public_qr_base_url.as_deref().unwrap_or(""),
        )?;
        set(
            "control_server_url",
            cleaned.control_server_url.as_deref().unwrap_or(""),
        )?;
        set(
            "lane4_api_url",
            cleaned.lane4_api_url.as_deref().unwrap_or(""),
        )?;
        set(
            "default_pause_minutes",
            &cleaned.default_pause_minutes.to_string(),
        )?;
        Self::append_audit_locked(
            &conn,
            actor,
            "settings.updated",
            "lane3_settings",
            "global",
            &serde_json::json!({
                "publicQrBaseUrlConfigured": cleaned.public_qr_base_url.is_some(),
                "controlServerUrlConfigured": cleaned.control_server_url.is_some(),
                "lane4ApiUrlConfigured": cleaned.lane4_api_url.is_some(),
                "defaultPauseMinutes": cleaned.default_pause_minutes
            }),
        )?;
        Ok(cleaned)
    }
}

/// Reject localhost / loopback / unspecified addresses as a public mobile QR destination.
pub fn validate_public_qr_url(url: &str) -> Result<()> {
    let lower = url.trim().to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(Lane3Error::Validation(
            "QR signing base URL must start with https:// (or http:// on a trusted private LAN)"
                .into(),
        ));
    }
    let after_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or("");
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    // Strip optional userinfo (`user:pass@host`) so it cannot disguise localhost.
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(Lane3Error::Validation(
            "QR signing base URL must include a host".into(),
        ));
    }
    let is_loopback_v4 = host.starts_with("127.")
        && host.split('.').count() == 4
        && host.split('.').all(|oct| oct.parse::<u8>().is_ok());
    let is_loopback = host == "localhost"
        || host.ends_with(".localhost")
        || is_loopback_v4
        || host == "::1"
        || host == "::"
        || host == "0.0.0.0";
    if is_loopback {
        return Err(Lane3Error::Validation(
            "localhost/loopback cannot be used as the public QR destination — phones cannot reach this computer's localhost".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    prev_hash: &str,
    id: &str,
    actor_worker_id: &str,
    actor_role: &str,
    action: &str,
    target_type: &str,
    target_id: &str,
    details_json: &str,
    created_at: i64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(id.as_bytes());
    hasher.update(b"|");
    hasher.update(actor_worker_id.as_bytes());
    hasher.update(b"|");
    hasher.update(actor_role.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(target_type.as_bytes());
    hasher.update(b"|");
    hasher.update(target_id.as_bytes());
    hasher.update(b"|");
    hasher.update(details_json.as_bytes());
    hasher.update(b"|");
    hasher.update(created_at.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

fn row_to_worker(r: &Row<'_>) -> rusqlite::Result<WorkerProfile> {
    let role_raw: String = r.get(3)?;
    Ok(WorkerProfile {
        id: r.get(0)?,
        email: r.get(1)?,
        display_name: r.get(2)?,
        role: Role::parse(&role_raw).unwrap_or(Role::Worker),
        jurisdiction: r.get(4)?,
        active: r.get::<_, i64>(5)? != 0,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

fn row_to_notice(r: &Row<'_>) -> rusqlite::Result<MonitoringNotice> {
    let jur_code: String = r.get(1)?;
    let requires_legal_review = r.get::<_, i64>(6)? != 0;
    let jur_label = NoticeJurisdiction::parse(&jur_code)
        .map(|j| j.display_name().to_string())
        .unwrap_or_else(|| jur_code.clone());
    Ok(MonitoringNotice {
        id: r.get(0)?,
        jurisdiction: jur_code,
        jurisdiction_label: jur_label,
        version: r.get(2)?,
        title: r.get(3)?,
        body: r.get(4)?,
        content_hash: r.get(5)?,
        requires_legal_review,
        legal_review_banner: if requires_legal_review {
            LEGAL_REVIEW_BANNER.to_string()
        } else {
            String::new()
        },
        is_active: r.get::<_, i64>(7)? != 0,
        created_at: r.get(8)?,
    })
}

fn row_to_consent(r: &Row<'_>) -> rusqlite::Result<ConsentRecord> {
    let source_raw: String = r.get(8)?;
    Ok(ConsentRecord {
        id: r.get(0)?,
        worker_id: r.get(1)?,
        notice_id: r.get(2)?,
        jurisdiction: r.get(3)?,
        notice_version: r.get(4)?,
        notice_hash: r.get(5)?,
        acknowledged_posted_notice: r.get::<_, i64>(6)? != 0,
        typed_signature: r.get(7)?,
        source: ConsentSource::parse(&source_raw),
        qr_token_id: r.get(9)?,
        signed_at: r.get(10)?,
        revoked_at: r.get(11)?,
    })
}

fn row_to_deletion(r: &Row<'_>) -> rusqlite::Result<DeletionRequest> {
    let status_raw: String = r.get(4)?;
    Ok(DeletionRequest {
        id: r.get(0)?,
        worker_id: r.get(1)?,
        scope: r.get(2)?,
        reason: r.get(3)?,
        status: DeletionStatus::parse(&status_raw),
        requested_at: r.get(5)?,
        updated_at: r.get(6)?,
        confirmed_at: r.get(7)?,
        confirmed_by: r.get(8)?,
        lane4_ref: r.get(9)?,
        error_message: r.get(10)?,
    })
}

fn row_to_audit(r: &Row<'_>) -> rusqlite::Result<AuditEvent> {
    Ok(AuditEvent {
        seq: r.get(0)?,
        id: r.get(1)?,
        actor_worker_id: r.get(2)?,
        actor_role: r.get(3)?,
        action: r.get(4)?,
        target_type: r.get(5)?,
        target_id: r.get(6)?,
        details_json: r.get(7)?,
        created_at: r.get(8)?,
        prev_hash: r.get(9)?,
        entry_hash: r.get(10)?,
    })
}
