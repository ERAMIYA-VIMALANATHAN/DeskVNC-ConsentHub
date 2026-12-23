//! DeskVNC Lane 3 core crate: consent management, worker authentication & RBAC,
//! QR notice signing, unified pause/resume control with fail-closed semantics,
//! deletion request tracking, hash-chained audit logging, and integration traits
//! for Lane 1 (desktop recorder), Lane 2 (browser recorder), and Lane 4 (storage).

pub mod adapters;
pub mod api;
pub mod auth;
pub mod controller;
pub mod error;
pub mod models;
pub mod notices;
pub mod store;

pub use adapters::{
    DisconnectedRecorderAdapter, Lane4DeletionResult, RecorderAdapter, RecorderCommand,
    StorageHistoryAdapter, UnconfiguredStorageAdapter,
};
pub use api::{build_router, ApiState};
pub use controller::{
    compute_tray_state, Lane3Controller, HEARTBEAT_TTL_SECS, PERMISSION_LEASE_SECS,
};
pub use error::{Lane3Error, Result};
pub use models::*;
pub use store::{validate_public_qr_url, Lane3Store};

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;
    use std::sync::Arc;

    use super::*;

    struct MockRecorder {
        kind: RecorderKind,
        state: Mutex<RecorderRunState>,
        commands: Mutex<Vec<RecorderCommand>>,
    }

    impl MockRecorder {
        fn new(kind: RecorderKind, initial: RecorderRunState) -> Self {
            Self {
                kind,
                state: Mutex::new(initial),
                commands: Mutex::new(Vec::new()),
            }
        }
    }

    impl RecorderAdapter for MockRecorder {
        fn kind(&self) -> RecorderKind {
            self.kind
        }
        fn send_command(&self, cmd: RecorderCommand) -> Result<()> {
            match &cmd {
                RecorderCommand::Stop { paused, .. } => {
                    *self.state.lock() = if *paused {
                        RecorderRunState::Paused
                    } else {
                        RecorderRunState::Stopped
                    };
                }
                RecorderCommand::AllowResume { .. } => {
                    *self.state.lock() = RecorderRunState::Recording;
                }
            }
            self.commands.lock().push(cmd);
            Ok(())
        }
        fn current_status(&self) -> RecorderStatus {
            RecorderStatus {
                recorder_id: format!("mock-{:?}", self.kind),
                kind: self.kind,
                worker_id: None,
                state: *self.state.lock(),
                last_heartbeat_at: Some(now_unix_secs()),
                healthy: true,
                detail: "mock".into(),
                last_error: None,
            }
        }
    }

    struct MockStorage {
        connected: bool,
        complete_immediately: bool,
    }

    impl StorageHistoryAdapter for MockStorage {
        fn is_connected(&self) -> bool {
            self.connected
        }
        fn status_detail(&self) -> String {
            "mock storage".into()
        }
        fn fetch_sessions(&self, _worker_id: &str) -> Result<Vec<RecordingSession>> {
            Ok(Vec::new())
        }
        fn submit_deletion(&self, _req: &DeletionRequest) -> Result<Lane4DeletionResult> {
            Ok(if self.complete_immediately {
                Lane4DeletionResult {
                    status: DeletionStatus::Completed,
                    lane4_ref: Some("l4-del-123".into()),
                    confirmed_by: Some("lane4-service".into()),
                    error_message: None,
                }
            } else {
                Lane4DeletionResult {
                    status: DeletionStatus::Requested,
                    lane4_ref: None,
                    confirmed_by: None,
                    error_message: None,
                }
            })
        }
    }

    fn setup() -> (Arc<Lane3Controller>, Arc<MockRecorder>, Arc<MockRecorder>) {
        let store = Arc::new(Lane3Store::open_in_memory().unwrap());
        let desktop = Arc::new(MockRecorder::new(
            RecorderKind::Desktop,
            RecorderRunState::Stopped,
        ));
        let browser = Arc::new(MockRecorder::new(
            RecorderKind::Browser,
            RecorderRunState::Stopped,
        ));
        let storage = Arc::new(MockStorage {
            connected: false,
            complete_immediately: false,
        });
        let ctrl = Arc::new(Lane3Controller::with_adapters(
            store,
            desktop.clone(),
            browser.clone(),
            storage,
        ));
        (ctrl, desktop, browser)
    }

    #[test]
    fn all_five_jurisdiction_notices_seeded_and_flagged_for_legal_review() {
        let (ctrl, _, _) = setup();
        let notices = ctrl.list_notices().unwrap();
        let codes: Vec<&str> = notices.iter().map(|n| n.jurisdiction.as_str()).collect();
        for expected in ["IN-TN", "NY", "CT", "DE", "CA"] {
            assert!(codes.contains(&expected), "missing notice for {expected}");
        }
        assert!(notices.iter().all(|n| n.requires_legal_review));
        assert!(notices.iter().all(|n| !n.legal_review_banner.is_empty()));
    }

    #[test]
    fn recording_blocked_without_consent_and_allowed_after_signing() {
        let (ctrl, _, _) = setup();
        // No user signed in -> denied.
        assert!(!ctrl.evaluate_permission(None).allowed);

        let reg = ctrl
            .register_and_sign_in(
                "alice@example.com",
                "Alice Worker",
                "StrongPass!1",
                "IN-TN",
                Role::Worker,
            )
            .unwrap();
        let worker = &reg.session.worker;

        // Signed in, but notice NOT signed -> denied.
        let p_before = ctrl.evaluate_permission(Some(worker));
        assert!(!p_before.allowed);
        assert!(p_before.fail_closed);

        // Signing without posted notice checkbox fails.
        let notice = ctrl
            .store
            .get_active_notice_for_jurisdiction("IN-TN")
            .unwrap();
        assert!(ctrl
            .sign_notice_desktop(worker, &notice.id, false, "Alice Worker")
            .is_err());

        // Proper signing succeeds and updates consent status.
        let consent = ctrl
            .sign_notice_desktop(worker, &notice.id, true, "Alice Worker")
            .unwrap();
        assert_eq!(consent.notice_version, notice.version);
        assert_eq!(consent.notice_hash, notice.content_hash);
        assert!(ctrl.evaluate_permission(Some(worker)).allowed);

        // Revoking consent immediately blocks recording.
        ctrl.revoke_consent(worker, &consent.id).unwrap();
        assert!(!ctrl.evaluate_permission(Some(worker)).allowed);
    }

    #[test]
    fn qr_acknowledgement_binds_to_correct_worker_and_is_single_use() {
        let (ctrl, _, _) = setup();
        let alice = ctrl
            .register_and_sign_in(
                "alice@example.com",
                "Alice",
                "StrongPass!1",
                "NY",
                Role::Worker,
            )
            .unwrap()
            .session
            .worker;
        let bob = ctrl
            .store
            .register_worker("bob@example.com", "Bob", "StrongPass!2", "NY", Role::Worker)
            .unwrap()
            .session
            .worker;

        let notice = ctrl.store.get_active_notice_for_jurisdiction("NY").unwrap();
        let (_, raw_token, _, _) = ctrl.store.create_qr_token(&alice, &notice.id).unwrap();
        let view = ctrl.inspect_qr(&raw_token).unwrap();
        assert_eq!(view.worker_id, alice.id);
        assert!(!view.already_signed);

        let rec = ctrl.sign_via_qr(&raw_token, true, "Alice").unwrap();
        assert_eq!(rec.worker_id, alice.id);
        assert_eq!(rec.source, ConsentSource::Qr);

        // Alice now has valid consent; Bob does NOT.
        assert!(ctrl.store.consent_status_for_worker(&alice).unwrap().valid);
        assert!(!ctrl.store.consent_status_for_worker(&bob).unwrap().valid);

        // Reusing the same QR token fails.
        assert!(ctrl.sign_via_qr(&raw_token, true, "Alice").is_err());
    }

    #[test]
    fn invalid_auth_and_cross_worker_access_are_rejected() {
        let (ctrl, _, _) = setup();
        let alice = ctrl
            .register_and_sign_in(
                "alice@example.com",
                "Alice",
                "StrongPass!1",
                "CA",
                Role::Worker,
            )
            .unwrap()
            .session
            .worker;
        let bob = ctrl
            .store
            .register_worker("bob@example.com", "Bob", "StrongPass!2", "CA", Role::Worker)
            .unwrap()
            .session
            .worker;

        // Bad password rejected.
        assert!(ctrl.store.login("alice@example.com", "WrongPass!").is_err());

        // Worker cannot view another worker's consents, recordings, or deletions.
        assert!(ctrl.consents_for(&alice, &bob.id).is_err());
        assert!(ctrl.recordings_for(&alice, &bob.id).is_err());
        assert!(ctrl.deletions_for(&alice, &bob.id).is_err());
        assert!(ctrl.request_deletion(&alice, &bob.id, "all", "x").is_err());

        // Worker cannot read audit log; Owner can.
        assert!(ctrl.list_audit(&alice, 50).is_err());
        let owner = ctrl
            .store
            .register_worker(
                "owner@example.com",
                "Owner",
                "StrongPass!3",
                "CA",
                Role::Owner,
            )
            .unwrap()
            .session
            .worker;
        assert!(!ctrl.list_audit(&owner, 50).unwrap().is_empty());
    }

    #[test]
    fn unified_pause_stops_both_recorders_and_resume_rechecks_consent() {
        let (ctrl, desktop, browser) = setup();
        let alice = ctrl
            .register_and_sign_in(
                "alice@example.com",
                "Alice",
                "StrongPass!1",
                "CT",
                Role::Worker,
            )
            .unwrap()
            .session
            .worker;
        let notice = ctrl.store.get_active_notice_for_jurisdiction("CT").unwrap();
        let consent = ctrl
            .sign_notice_desktop(&alice, &notice.id, true, "Alice")
            .unwrap();

        // Pause stops BOTH desktop & browser recorders and persists duration.
        let p = ctrl
            .pause(Some(&alice), Some("Break".into()), Some(20))
            .unwrap();
        assert!(p.paused);
        assert_eq!(p.duration_minutes, Some(20));
        assert_eq!(*desktop.state.lock(), RecorderRunState::Paused);
        assert_eq!(*browser.state.lock(), RecorderRunState::Paused);
        assert!(!ctrl.evaluate_permission(Some(&alice)).allowed);

        // If consent is revoked during pause, resume MUST refuse.
        ctrl.revoke_consent(&alice, &consent.id).unwrap();
        assert!(ctrl.resume(&alice).is_err());

        // Re-sign, then resume succeeds and notifies both recorders.
        ctrl.sign_notice_desktop(&alice, &notice.id, true, "Alice")
            .unwrap();
        assert!(ctrl.resume(&alice).unwrap().allowed);
        assert_eq!(*desktop.state.lock(), RecorderRunState::Recording);
        assert_eq!(*browser.state.lock(), RecorderRunState::Recording);
    }

    #[test]
    fn fail_closed_on_control_unavailable_and_tray_reflects_actual_state() {
        let (ctrl, desktop, _) = setup();
        let alice = ctrl
            .register_and_sign_in(
                "alice@example.com",
                "Alice",
                "StrongPass!1",
                "DE",
                Role::Worker,
            )
            .unwrap()
            .session
            .worker;
        let notice = ctrl.store.get_active_notice_for_jurisdiction("DE").unwrap();
        ctrl.sign_notice_desktop(&alice, &notice.id, true, "Alice")
            .unwrap();

        // App open + consent valid, BUT recorders stopped -> tray MUST NOT show Recording!
        let snap_idle = ctrl.snapshot().unwrap();
        assert_eq!(snap_idle.tray_state, TrayIndicatorState::NotRecording);

        // Recorder actually reports Recording -> tray shows Recording.
        ctrl.record_heartbeat(
            "lane1",
            RecorderKind::Desktop,
            Some(&alice.id),
            RecorderRunState::Recording,
            "ok",
            None,
        )
        .unwrap();
        let snap_rec = ctrl.snapshot().unwrap();
        assert_eq!(snap_rec.tray_state, TrayIndicatorState::Recording);

        // Control unavailable -> fails closed and stops desktop recorder.
        ctrl.set_control_available(false);
        assert!(!ctrl.evaluate_permission(Some(&alice)).allowed);
        assert_eq!(*desktop.state.lock(), RecorderRunState::Stopped);
        let snap_down = ctrl.snapshot().unwrap();
        assert_eq!(snap_down.tray_state, TrayIndicatorState::NotRecording);
    }

    #[test]
    fn deletion_stays_requested_until_lane4_confirms_and_audit_chain_valid() {
        let (ctrl, _, _) = setup();
        let alice = ctrl
            .register_and_sign_in(
                "alice@example.com",
                "Alice",
                "StrongPass!1",
                "IN-TN",
                Role::Worker,
            )
            .unwrap()
            .session
            .worker;

        // Without Lane 4 confirmation, status MUST stay Requested (never fake Completed).
        let req = ctrl
            .request_deletion(&alice, &alice.id, "all_recordings", "privacy")
            .unwrap();
        assert_eq!(req.status, DeletionStatus::Requested);

        // Confirmation updates status to Completed.
        let done = ctrl
            .confirm_deletion(
                None,
                &req.id,
                DeletionStatus::Completed,
                Some("lane4"),
                Some("ref-99"),
                None,
            )
            .unwrap();
        assert_eq!(done.status, DeletionStatus::Completed);
        assert!(done.confirmed_at.is_some());
        assert_eq!(done.lane4_ref.as_deref(), Some("ref-99"));

        // Audit log hash chain verifies end-to-end.
        assert!(ctrl.store.verify_audit_chain().unwrap());
    }

    #[test]
    fn rejects_localhost_as_public_qr_url() {
        assert!(validate_public_qr_url("http://localhost:8080").is_err());
        assert!(validate_public_qr_url("http://sub.localhost:8080").is_err());
        assert!(validate_public_qr_url("https://user:pass@localhost/").is_err());
        assert!(validate_public_qr_url("https://127.0.0.1:8443").is_err());
        assert!(validate_public_qr_url("https://127.0.0.2:8443").is_err());
        assert!(validate_public_qr_url("https://[::1]:8443").is_err());
        assert!(validate_public_qr_url("https://0.0.0.0:8787").is_err());
        assert!(validate_public_qr_url("https://consent.example.com").is_ok());
    }

    #[test]
    fn completed_deletion_cannot_regress_and_audit_stays_valid() {
        let (ctrl, _, _) = setup();
        let alice = ctrl
            .register_and_sign_in(
                "alice2@example.com",
                "Alice Two",
                "StrongPass!1",
                "IN-TN",
                Role::Worker,
            )
            .unwrap()
            .session
            .worker;
        let req = ctrl
            .request_deletion(&alice, &alice.id, "all_recordings", "privacy")
            .unwrap();
        ctrl.confirm_deletion(
            None,
            &req.id,
            DeletionStatus::Completed,
            Some("lane4"),
            Some("r-1"),
            None,
        )
        .unwrap();
        assert!(ctrl
            .confirm_deletion(
                None,
                &req.id,
                DeletionStatus::Requested,
                Some("lane4"),
                None,
                None
            )
            .is_err());
        assert!(ctrl.store.verify_audit_chain().unwrap());
    }
}
