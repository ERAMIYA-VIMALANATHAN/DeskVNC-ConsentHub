//! Central Lane 3 controller: consent gate, unified pause/resume, fail-closed
//! heartbeat supervision, recorder fan-out, deletion workflow, and tray state.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::broadcast;

use crate::adapters::{
    DisconnectedRecorderAdapter, RecorderAdapter, RecorderCommand, StorageHistoryAdapter,
    UnconfiguredStorageAdapter,
};
use crate::auth::{authorize_role, authorize_self_only, authorize_worker_scope};
use crate::error::{Lane3Error, Result};
use crate::models::{
    now_unix_secs, AuditEvent, ConsentRecord, ConsentSource, ConsentStatusSummary, DeletionRequest,
    DeletionStatus, Lane3Settings, Lane3StatusSnapshot, MonitoringNotice, NotificationItem,
    PauseState, QrNoticeView, QrSigningChallenge, RecorderKind, RecorderRunState, RecorderStatus,
    RecordingPermission, RecordingSession, Role, TrayIndicatorState, WorkerProfile,
};
use crate::store::Lane3Store;

/// How long a recorder heartbeat stays valid before failing closed.
pub const HEARTBEAT_TTL_SECS: i64 = 15;

/// How long a permission grant stays valid before Lane 1 / Lane 2 must re-check.
pub const PERMISSION_LEASE_SECS: i64 = 10;

pub struct Lane3Controller {
    pub store: Arc<Lane3Store>,
    desktop_adapter: Arc<dyn RecorderAdapter>,
    browser_adapter: Arc<dyn RecorderAdapter>,
    storage_adapter: Arc<dyn StorageHistoryAdapter>,
    /// Healthy & reachable unless explicitly degraded or shutting down.
    control_available: AtomicBool,
    /// Active desktop session token (kept in memory only; never persisted raw).
    active_token: Mutex<Option<String>>,
    /// Broadcast channel pushed to UI/tray/local listeners whenever state changes.
    tx: broadcast::Sender<()>,
}

impl Lane3Controller {
    pub fn new(store: Arc<Lane3Store>) -> Self {
        Self::with_adapters(
            store,
            Arc::new(DisconnectedRecorderAdapter::desktop()),
            Arc::new(DisconnectedRecorderAdapter::browser()),
            Arc::new(UnconfiguredStorageAdapter),
        )
    }

    pub fn with_adapters(
        store: Arc<Lane3Store>,
        desktop_adapter: Arc<dyn RecorderAdapter>,
        browser_adapter: Arc<dyn RecorderAdapter>,
        storage_adapter: Arc<dyn StorageHistoryAdapter>,
    ) -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            store,
            desktop_adapter,
            browser_adapter,
            storage_adapter,
            control_available: AtomicBool::new(true),
            active_token: Mutex::new(None),
            tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.tx.subscribe()
    }

    fn notify_changed(&self) {
        let _ = self.tx.send(());
    }

    pub fn set_control_available(&self, available: bool) {
        self.control_available.store(available, Ordering::SeqCst);
        if !available {
            self.dispatch_stop("Control service unavailable — fail-closed", false);
        }
        self.notify_changed();
    }

    pub fn is_control_available(&self) -> bool {
        self.control_available.load(Ordering::SeqCst)
    }

    // ------------------------------------------------------------- Auth

    pub fn set_active_token(&self, token: Option<String>) {
        *self.active_token.lock() = token;
        self.notify_changed();
    }

    pub fn active_token(&self) -> Option<String> {
        self.active_token.lock().clone()
    }

    pub fn current_worker(&self) -> Option<WorkerProfile> {
        self.current_session_info().map(|info| info.worker)
    }

    pub fn current_session_info(&self) -> Option<crate::models::AuthSessionInfo> {
        let token = self.active_token.lock().clone()?;
        match self.store.validate_session(&token) {
            Ok(info) => Some(info),
            Err(_) => {
                *self.active_token.lock() = None;
                None
            }
        }
    }

    pub fn require_active_worker(&self) -> Result<WorkerProfile> {
        let token = self
            .active_token
            .lock()
            .clone()
            .ok_or(Lane3Error::Unauthenticated)?;
        match self.store.validate_session(&token) {
            Ok(info) => Ok(info.worker),
            Err(e) => {
                *self.active_token.lock() = None;
                self.dispatch_stop("Worker session expired — fail-closed", false);
                Err(e)
            }
        }
    }

    pub fn register_and_sign_in(
        &self,
        email: &str,
        display_name: &str,
        password: &str,
        jurisdiction: &str,
        role: Role,
    ) -> Result<crate::models::LoginResponse> {
        let resp = self
            .store
            .register_worker(email, display_name, password, jurisdiction, role)?;
        self.set_active_token(Some(resp.token.clone()));
        Ok(resp)
    }

    pub fn sign_in(&self, email: &str, password: &str) -> Result<crate::models::LoginResponse> {
        let resp = self.store.login(email, password)?;
        self.set_active_token(Some(resp.token.clone()));
        Ok(resp)
    }

    pub fn sign_out(&self) -> Result<()> {
        let token = self.active_token.lock().take();
        if let Some(t) = token {
            let _ = self.store.logout(&t);
        }
        self.dispatch_stop("Worker signed out — fail-closed", false);
        self.notify_changed();
        Ok(())
    }

    // --------------------------------------------------- Consent & QR

    pub fn list_notices(&self) -> Result<Vec<MonitoringNotice>> {
        self.store.list_notices()
    }

    pub fn publish_notice(
        &self,
        actor: &WorkerProfile,
        jurisdiction: &str,
        version: &str,
        title: &str,
        body: &str,
        requires_legal_review: bool,
    ) -> Result<MonitoringNotice> {
        authorize_role(
            actor,
            |r| r.can_manage_config(),
            "only owners and IT administrators can publish notice versions",
        )?;
        let notice = self.store.publish_notice_version(
            actor,
            jurisdiction,
            version,
            title,
            body,
            requires_legal_review,
        )?;
        // A newly published template invalidates prior consent until re-signed.
        self.dispatch_stop(
            "New notice version published — consent re-check required",
            false,
        );
        self.notify_changed();
        Ok(notice)
    }

    pub fn sign_notice_desktop(
        &self,
        worker: &WorkerProfile,
        notice_id: &str,
        acknowledged_posted_notice: bool,
        typed_signature: &str,
    ) -> Result<ConsentRecord> {
        let rec = self.store.sign_notice(
            worker,
            notice_id,
            acknowledged_posted_notice,
            typed_signature,
            ConsentSource::Desktop,
            None,
        )?;
        self.notify_changed();
        Ok(rec)
    }

    pub fn revoke_consent(&self, worker: &WorkerProfile, consent_id: &str) -> Result<()> {
        self.store.revoke_consent(worker, consent_id)?;
        // Immediately fail-closed across both recorders.
        self.dispatch_stop("Consent revoked by worker", false);
        self.notify_changed();
        Ok(())
    }

    pub fn create_qr_challenge(
        &self,
        worker: &WorkerProfile,
        notice_id: &str,
    ) -> Result<QrSigningChallenge> {
        let settings = self.store.get_settings()?;
        let (id, raw_token, notice, expires_at) = self.store.create_qr_token(worker, notice_id)?;

        // Never silently use localhost as the public QR destination.
        let (signing_url, uses_public_url, warning) = match settings.public_qr_base_url {
            Some(base) => (
                format!("{base}/sign/{raw_token}"),
                true,
                None,
            ),
            None => (
                format!("urn:deskvnc:lane3-qr:{raw_token}"),
                false,
                Some("Public QR signing server URL is not configured in Settings. Configure your deployed HTTPS lane3-server URL so phones can open and sign this notice (localhost is not used).".to_string()),
            ),
        };
        self.notify_changed();
        Ok(QrSigningChallenge {
            id,
            worker_id: worker.id.clone(),
            notice_id: notice.id,
            jurisdiction: notice.jurisdiction,
            notice_version: notice.version,
            signing_url,
            uses_public_url,
            warning,
            expires_at,
        })
    }

    pub fn inspect_qr(&self, raw_token: &str) -> Result<QrNoticeView> {
        self.store.inspect_qr_token(raw_token)
    }

    pub fn sign_via_qr(
        &self,
        raw_token: &str,
        acknowledged_posted_notice: bool,
        typed_signature: &str,
    ) -> Result<ConsentRecord> {
        let rec = self.store.consume_qr_and_sign(
            raw_token,
            acknowledged_posted_notice,
            typed_signature,
        )?;
        self.notify_changed();
        Ok(rec)
    }

    pub fn consents_for(
        &self,
        actor: &WorkerProfile,
        target_worker_id: &str,
    ) -> Result<Vec<ConsentRecord>> {
        authorize_worker_scope(actor, target_worker_id)?;
        self.store.list_consents_for_worker(target_worker_id)
    }

    // ----------------------------------- Unified Pause / Resume & Consent Gate

    /// Check whether recording is permitted RIGHT NOW. Fail-closed on every error.
    pub fn evaluate_permission(&self, worker: Option<&WorkerProfile>) -> RecordingPermission {
        let now = now_unix_secs();
        let expires_at = now + PERMISSION_LEASE_SECS;

        if !self.is_control_available() {
            return RecordingPermission {
                allowed: false,
                fail_closed: true,
                reason: "Control service is unavailable — fail-closed (recording stopped)".into(),
                consent_valid: false,
                paused: false,
                control_available: false,
                checked_at: now,
                expires_at,
            };
        }

        // Expire elapsed pause duration, ONLY auto-clearing pause (resume still checks consent below).
        let mut pause = match self.store.get_pause_state() {
            Ok(p) => p,
            Err(e) => {
                return RecordingPermission {
                    allowed: false,
                    fail_closed: true,
                    reason: format!("Pause state unreadable ({e}) — fail-closed"),
                    consent_valid: false,
                    paused: true,
                    control_available: false,
                    checked_at: now,
                    expires_at,
                };
            }
        };
        if pause.paused {
            if let Some(ra) = pause.resume_at {
                if now >= ra {
                    // Only clear pause flag automatically if consent is STILL valid!
                    let consent_ok = worker
                        .and_then(|w| self.store.consent_status_for_worker(w).ok())
                        .is_some_and(|c| c.valid);
                    if consent_ok {
                        if let Ok(cleared) = self.store.set_pause_state(
                            None,
                            false,
                            Some("Pause duration elapsed; consent re-verified".into()),
                            None,
                        ) {
                            pause = cleared;
                            self.notify_changed();
                        }
                    } else {
                        return RecordingPermission {
                            allowed: false,
                            fail_closed: true,
                            reason: "Pause duration elapsed, but valid consent is missing — staying stopped".into(),
                            consent_valid: false,
                            paused: true,
                            control_available: true,
                            checked_at: now,
                            expires_at,
                        };
                    }
                }
            }
        }

        if pause.paused {
            let msg = match pause.remaining_seconds {
                Some(s) if s > 0 => format!("Recording paused ({}m {}s remaining)", s / 60, s % 60),
                _ => "Recording paused by worker".to_string(),
            };
            return RecordingPermission {
                allowed: false,
                fail_closed: false,
                reason: msg,
                consent_valid: worker
                    .and_then(|w| self.store.consent_status_for_worker(w).ok())
                    .is_some_and(|c| c.valid),
                paused: true,
                control_available: true,
                checked_at: now,
                expires_at,
            };
        }

        let Some(w) = worker else {
            return RecordingPermission {
                allowed: false,
                fail_closed: true,
                reason: "No worker signed in — recording disabled".into(),
                consent_valid: false,
                paused: false,
                control_available: true,
                checked_at: now,
                expires_at,
            };
        };
        if !w.active {
            return RecordingPermission {
                allowed: false,
                fail_closed: true,
                reason: "Worker account is disabled".into(),
                consent_valid: false,
                paused: false,
                control_available: true,
                checked_at: now,
                expires_at,
            };
        }

        match self.store.consent_status_for_worker(w) {
            Ok(cs) if cs.valid => RecordingPermission {
                allowed: true,
                fail_closed: false,
                reason: "Valid consent active and not paused".into(),
                consent_valid: true,
                paused: false,
                control_available: true,
                checked_at: now,
                expires_at,
            },
            Ok(cs) => RecordingPermission {
                allowed: false,
                fail_closed: true,
                reason: cs.reason,
                consent_valid: false,
                paused: false,
                control_available: true,
                checked_at: now,
                expires_at,
            },
            Err(e) => RecordingPermission {
                allowed: false,
                fail_closed: true,
                reason: format!("Consent check failed ({e}) — fail-closed"),
                consent_valid: false,
                paused: false,
                control_available: false,
                checked_at: now,
                expires_at,
            },
        }
    }

    /// Unified pause across BOTH desktop (Lane 1) and browser (Lane 2) recorders.
    pub fn pause(
        &self,
        actor: Option<&WorkerProfile>,
        reason: Option<String>,
        duration_minutes: Option<u32>,
    ) -> Result<PauseState> {
        let pause_reason = reason
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Paused by worker".into());
        let state = self.store.set_pause_state(
            actor,
            true,
            Some(pause_reason.clone()),
            duration_minutes,
        )?;
        self.dispatch_stop(&pause_reason, true);
        let title = match duration_minutes {
            Some(m) => format!("Recording paused ({m} min)"),
            None => "Recording paused".to_string(),
        };
        let _ = self.store.push_notification(
            actor.map(|a| a.id.as_str()),
            "pause",
            &title,
            "Desktop and browser recorders were instructed to stop capturing.",
        );
        self.notify_changed();
        Ok(state)
    }

    /// Unified resume: strictly refuses if control is down or valid consent is missing!
    pub fn resume(&self, actor: &WorkerProfile) -> Result<RecordingPermission> {
        if !self.is_control_available() {
            return Err(Lane3Error::ControlUnavailable(
                "control service is unavailable; cannot resume recording".into(),
            ));
        }
        let consent = self.store.consent_status_for_worker(actor)?;
        if !consent.valid {
            self.dispatch_stop(&consent.reason, false);
            return Err(Lane3Error::ConsentRequired(consent.reason));
        }
        self.store
            .set_pause_state(Some(actor), false, Some("Resumed by worker".into()), None)?;
        let perm = self.evaluate_permission(Some(actor));
        if !perm.allowed {
            return Err(Lane3Error::ConsentRequired(perm.reason));
        }
        self.dispatch_allow_resume(perm.clone());
        let _ = self.store.push_notification(
            Some(&actor.id),
            "pause",
            "Recording permitted to resume",
            "Consent verified. Desktop and browser recorders received permission to resume.",
        );
        self.notify_changed();
        Ok(perm)
    }

    /// Called on application shutdown / exit: fail-closed so no recorder continues silently.
    pub fn fail_closed_shutdown(&self) {
        self.control_available.store(false, Ordering::SeqCst);
        self.dispatch_stop("DeskVNC exiting — fail-closed stop", false);
        let _ = self.store.append_audit(
            None,
            "control.fail_closed_shutdown",
            "control",
            "desktop",
            &serde_json::json!({ "reason": "application shutdown" }),
        );
        self.notify_changed();
    }

    /// Immediately command connected recorders to stop if `worker` no longer has valid consent
    /// (for example after switching jurisdiction).
    pub fn stop_if_disallowed(&self, worker: &WorkerProfile) {
        let perm = self.evaluate_permission(Some(worker));
        if !perm.allowed {
            self.dispatch_stop(&perm.reason, perm.paused);
        }
        self.notify_changed();
    }

    pub fn record_heartbeat(
        &self,
        recorder_id: &str,
        kind: RecorderKind,
        worker_id: Option<&str>,
        state: RecorderRunState,
        detail: &str,
        last_error: Option<&str>,
    ) -> Result<RecordingPermission> {
        self.store.record_recorder_heartbeat(
            recorder_id,
            kind,
            worker_id,
            state,
            detail,
            last_error,
        )?;
        // On multi-worker `lane3-server`, resolve the explicit `worker_id` reported by the
        // recorder instead of relying on desktop `current_worker()`.
        let worker = match worker_id {
            Some(wid) if !wid.trim().is_empty() => self.store.get_worker_by_id(wid).ok(),
            _ => self.current_worker(),
        };
        let perm = self.evaluate_permission(worker.as_ref());
        // If a recorder reports Recording while disallowed, immediately order it to stop.
        if state == RecorderRunState::Recording && !perm.allowed {
            let cmd = RecorderCommand::Stop {
                reason: perm.reason.clone(),
                paused: perm.paused,
            };
            match kind {
                RecorderKind::Desktop => {
                    let _ = self.desktop_adapter.send_command(cmd);
                }
                RecorderKind::Browser => {
                    let _ = self.browser_adapter.send_command(cmd);
                }
            }
        }
        self.notify_changed();
        Ok(perm)
    }

    fn dispatch_stop(&self, reason: &str, paused: bool) {
        let cmd = RecorderCommand::Stop {
            reason: reason.to_string(),
            paused,
        };
        if let Err(e) = self.desktop_adapter.send_command(cmd.clone()) {
            tracing::warn!("Lane 1 desktop stop command failed: {e}");
        }
        if let Err(e) = self.browser_adapter.send_command(cmd) {
            tracing::warn!("Lane 2 browser stop command failed: {e}");
        }
    }

    fn dispatch_allow_resume(&self, permission: RecordingPermission) {
        let cmd = RecorderCommand::AllowResume { permission };
        if let Err(e) = self.desktop_adapter.send_command(cmd.clone()) {
            tracing::warn!("Lane 1 desktop resume command failed: {e}");
        }
        if let Err(e) = self.browser_adapter.send_command(cmd) {
            tracing::warn!("Lane 2 browser resume command failed: {e}");
        }
    }

    // ----------------------------------- Recordings, Deletions & Audit

    pub fn recordings_for(
        &self,
        actor: &WorkerProfile,
        target_worker_id: &str,
    ) -> Result<Vec<RecordingSession>> {
        authorize_worker_scope(actor, target_worker_id)?;
        let mut sessions = self
            .store
            .list_recording_sessions_for_worker(target_worker_id)?;
        if self.storage_adapter.is_connected() {
            let remote = self.storage_adapter.fetch_sessions(target_worker_id)?;
            for s in remote {
                if !sessions.iter().any(|existing| existing.id == s.id) {
                    sessions.push(s);
                }
            }
            sessions.sort_by_key(|s| std::cmp::Reverse(s.started_at));
        }
        Ok(sessions)
    }

    pub fn request_deletion(
        &self,
        actor: &WorkerProfile,
        target_worker_id: &str,
        scope: &str,
        reason: &str,
    ) -> Result<DeletionRequest> {
        authorize_self_only(actor, target_worker_id)?;
        let req = self.store.create_deletion_request(actor, scope, reason)?;
        // Submit to Lane 4 adapter. Only update status from Lane 4's actual answer.
        match self.storage_adapter.submit_deletion(&req) {
            Ok(result) => {
                if result.status != DeletionStatus::Requested
                    || result.lane4_ref.is_some()
                    || result.error_message.is_some()
                {
                    let updated = self.store.update_deletion_status(
                        Some(actor),
                        &req.id,
                        result.status,
                        result.confirmed_by.as_deref(),
                        result.lane4_ref.as_deref(),
                        result.error_message.as_deref(),
                    )?;
                    self.notify_changed();
                    return Ok(updated);
                }
            }
            Err(e) => {
                let updated = self.store.update_deletion_status(
                    Some(actor),
                    &req.id,
                    DeletionStatus::Failed,
                    None,
                    None,
                    Some(&e.to_string()),
                )?;
                self.notify_changed();
                return Ok(updated);
            }
        }
        self.notify_changed();
        Ok(req)
    }

    pub fn confirm_deletion(
        &self,
        actor: Option<&WorkerProfile>,
        request_id: &str,
        status: DeletionStatus,
        confirmed_by: Option<&str>,
        lane4_ref: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<DeletionRequest> {
        if let Some(a) = actor {
            authorize_role(
                a,
                |r| r.can_manage_config(),
                "only Lane 4 service or owner/IT admin may confirm deletion status",
            )?;
        }
        let updated = self.store.update_deletion_status(
            actor,
            request_id,
            status,
            confirmed_by,
            lane4_ref,
            error_message,
        )?;
        self.notify_changed();
        Ok(updated)
    }

    pub fn deletions_for(
        &self,
        actor: &WorkerProfile,
        target_worker_id: &str,
    ) -> Result<Vec<DeletionRequest>> {
        authorize_worker_scope(actor, target_worker_id)?;
        self.store.list_deletions_for_worker(target_worker_id)
    }

    pub fn list_audit(&self, actor: &WorkerProfile, limit: usize) -> Result<Vec<AuditEvent>> {
        authorize_role(
            actor,
            |r| r.is_privileged(),
            "only Owner, Reviewer, or IT Admin may view the audit log",
        )?;
        self.store.list_audit(limit)
    }

    pub fn list_notifications(
        &self,
        worker: Option<&WorkerProfile>,
    ) -> Result<Vec<NotificationItem>> {
        self.store.list_notifications(worker.map(|w| w.id.as_str()))
    }

    pub fn mark_notification_read(&self, worker: Option<&WorkerProfile>, id: &str) -> Result<()> {
        self.store
            .mark_notification_read(id, worker.map(|w| w.id.as_str()))?;
        self.notify_changed();
        Ok(())
    }

    pub fn get_settings(&self) -> Result<Lane3Settings> {
        self.store.get_settings()
    }

    pub fn save_settings(
        &self,
        actor: Option<&WorkerProfile>,
        settings: &Lane3Settings,
    ) -> Result<Lane3Settings> {
        let saved = self.store.save_settings(actor, settings)?;
        self.notify_changed();
        Ok(saved)
    }

    // ------------------------------------------------------ Full Snapshot

    pub fn snapshot(&self) -> Result<Lane3StatusSnapshot> {
        self.snapshot_for(None)
    }

    /// Snapshot evaluated for an explicit worker ID (used by `lane3-server` control status)
    /// or the currently signed-in desktop worker when `None`.
    pub fn snapshot_for(&self, explicit_worker_id: Option<&str>) -> Result<Lane3StatusSnapshot> {
        let (worker, session_expires_at) = match explicit_worker_id {
            Some(wid) if !wid.trim().is_empty() => (self.store.get_worker_by_id(wid).ok(), None),
            _ => match self.current_session_info() {
                Some(info) => (Some(info.worker), Some(info.expires_at)),
                None => (None, None),
            },
        };
        let consent: Option<ConsentStatusSummary> = match &worker {
            Some(w) => self.store.consent_status_for_worker(w).ok(),
            None => None,
        };
        let permission = self.evaluate_permission(worker.as_ref());
        let pause = self.store.get_pause_state()?;
        let settings = self.store.get_settings()?;

        let desktop_recorder = self
            .store
            .latest_recorder_for_kind(RecorderKind::Desktop, HEARTBEAT_TTL_SECS)?
            .unwrap_or_else(|| self.desktop_adapter.current_status());
        let browser_recorder = self
            .store
            .latest_recorder_for_kind(RecorderKind::Browser, HEARTBEAT_TTL_SECS)?
            .unwrap_or_else(|| self.browser_adapter.current_status());

        let (tray_state, tray_label, tray_reason) =
            compute_tray_state(&permission, &pause, &desktop_recorder, &browser_recorder);
        let unread_notifications = self
            .store
            .count_unread_notifications(worker.as_ref().map(|w| w.id.as_str()))?;

        Ok(Lane3StatusSnapshot {
            control_available: self.is_control_available(),
            tray_state,
            tray_label,
            tray_reason,
            authenticated_worker: worker,
            session_expires_at,
            consent,
            pause,
            permission,
            desktop_recorder,
            browser_recorder,
            lane4_connected: self.storage_adapter.is_connected(),
            lane4_status_detail: self.storage_adapter.status_detail(),
            unread_notifications,
            public_qr_base_url: settings.public_qr_base_url,
        })
    }
}

/// Derive the honest system-tray indicator state from ACTUAL recorder reports.
/// Never displays `Recording` merely because DeskVNC is open.
pub fn compute_tray_state(
    permission: &RecordingPermission,
    pause: &PauseState,
    desktop: &RecorderStatus,
    browser: &RecorderStatus,
) -> (TrayIndicatorState, String, String) {
    let any_actually_recording = desktop.state == RecorderRunState::Recording
        || browser.state == RecorderRunState::Recording;

    if pause.paused {
        let label = match pause.remaining_seconds {
            Some(s) if s > 0 => format!("Paused ({}m left)", s.div_ceil(60)),
            _ => "Paused".to_string(),
        };
        let reason = pause
            .reason
            .clone()
            .unwrap_or_else(|| "Paused by worker".to_string());
        return (TrayIndicatorState::Paused, label, reason);
    }

    if !permission.allowed {
        return (
            TrayIndicatorState::NotRecording,
            "Not recording".to_string(),
            permission.reason.clone(),
        );
    }

    if any_actually_recording {
        let active_parts: Vec<&str> = [
            (desktop.state == RecorderRunState::Recording).then_some("Desktop"),
            (browser.state == RecorderRunState::Recording).then_some("Browser"),
        ]
        .into_iter()
        .flatten()
        .collect();
        return (
            TrayIndicatorState::Recording,
            "Recording".to_string(),
            format!("Active: {}", active_parts.join(" + ")),
        );
    }

    let reason = if !desktop.healthy && !browser.healthy {
        "No recorder connected (Lane 1 / Lane 2 offline)".to_string()
    } else {
        "Idle — recorders stopped".to_string()
    };
    (
        TrayIndicatorState::NotRecording,
        "Not recording".to_string(),
        reason,
    )
}
