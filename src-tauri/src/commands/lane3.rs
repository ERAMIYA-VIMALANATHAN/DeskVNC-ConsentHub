//! Tauri command surface for DeskVNC Lane 3 (Consent & Worker Management).
//!
//! All domain logic, authorization, fail-closed checks, and audit logging live
//! in `lane3_core`. This module wires `Lane3Controller` to Tauri IPC, pushes
//! `lane3://state` events to the desktop UI, refreshes the system tray icon,
//! and sends native desktop notifications for consent/pause/deletion events.

use std::sync::Arc;

use lane3_core::{
    AuditEvent, ConsentRecord, DeletionRequest, DeletionStatus, Lane3Controller, Lane3Settings,
    Lane3StatusSnapshot, LoginResponse, MonitoringNotice, NotificationItem, PauseState,
    QrSigningChallenge, RecorderKind, RecorderRunState, RecordingPermission, RecordingSession,
    Role, WorkerProfile,
};
use serde::Deserialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::commands::blocking;
use crate::tray;

pub const LANE3_STATE_EVENT: &str = "lane3://state";

pub struct Lane3State {
    pub controller: Arc<Lane3Controller>,
}

/// Emit the latest snapshot to all webviews and refresh the system tray.
pub fn sync_ui_and_tray(app: &AppHandle) {
    let Some(state) = app.try_state::<Lane3State>() else {
        return;
    };
    if let Ok(snap) = state.controller.snapshot() {
        let _ = app.emit(LANE3_STATE_EVENT, &snap);
        let _ = tray::update_lane3(app, &snap);
    }
}

/// Spawn a lightweight background loop that keeps tray countdown & fail-closed
/// recorder heartbeat expiry accurate even when no UI button is pressed.
pub fn start_monitor(app: &AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let Some(state) = handle.try_state::<Lane3State>() else {
            return;
        };
        let mut rx = state.controller.subscribe();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = rx.recv() => {
                    sync_ui_and_tray(&handle);
                }
                _ = tick.tick() => {
                    sync_ui_and_tray(&handle);
                }
            }
        }
    });
}

fn emit_os_notification(app: &AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app.notification().builder().title(title).body(body).show();
}

#[tauri::command]
pub async fn lane3_status(state: State<'_, Lane3State>) -> Result<Lane3StatusSnapshot, String> {
    let ctrl = state.controller.clone();
    blocking(move || ctrl.snapshot()).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterInput {
    pub email: String,
    pub display_name: String,
    pub password: String,
    pub jurisdiction: String,
    pub role: Option<String>,
}

#[tauri::command]
pub async fn lane3_register(
    app: AppHandle,
    state: State<'_, Lane3State>,
    input: RegisterInput,
) -> Result<LoginResponse, String> {
    let ctrl = state.controller.clone();
    let role = input
        .role
        .as_deref()
        .and_then(Role::parse)
        .unwrap_or(Role::Worker);
    let resp = blocking(move || {
        ctrl.register_and_sign_in(
            &input.email,
            &input.display_name,
            &input.password,
            &input.jurisdiction,
            role,
        )
    })
    .await?;
    sync_ui_and_tray(&app);
    emit_os_notification(
        &app,
        "DeskVNC — Consent required",
        "Review and sign your monitoring notice before recording can begin.",
    );
    Ok(resp)
}

#[tauri::command]
pub async fn lane3_login(
    app: AppHandle,
    state: State<'_, Lane3State>,
    email: String,
    password: String,
) -> Result<LoginResponse, String> {
    let ctrl = state.controller.clone();
    let resp = blocking(move || ctrl.sign_in(&email, &password)).await?;
    sync_ui_and_tray(&app);
    Ok(resp)
}

#[tauri::command]
pub async fn lane3_logout(app: AppHandle, state: State<'_, Lane3State>) -> Result<(), String> {
    let ctrl = state.controller.clone();
    blocking(move || ctrl.sign_out()).await?;
    sync_ui_and_tray(&app);
    Ok(())
}

#[tauri::command]
pub async fn lane3_update_jurisdiction(
    app: AppHandle,
    state: State<'_, Lane3State>,
    jurisdiction: String,
) -> Result<WorkerProfile, String> {
    let ctrl = state.controller.clone();
    let worker = blocking(move || {
        let actor = ctrl.require_active_worker()?;
        let updated = ctrl
            .store
            .update_worker_jurisdiction(&actor, &jurisdiction)?;
        ctrl.stop_if_disallowed(&updated);
        Ok::<_, lane3_core::Lane3Error>(updated)
    })
    .await?;
    sync_ui_and_tray(&app);
    Ok(worker)
}

#[tauri::command]
pub async fn lane3_list_notices(
    state: State<'_, Lane3State>,
) -> Result<Vec<MonitoringNotice>, String> {
    let ctrl = state.controller.clone();
    blocking(move || ctrl.list_notices()).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishNoticeInput {
    pub jurisdiction: String,
    pub version: String,
    pub title: String,
    pub body: String,
    pub requires_legal_review: bool,
}

#[tauri::command]
pub async fn lane3_publish_notice(
    app: AppHandle,
    state: State<'_, Lane3State>,
    input: PublishNoticeInput,
) -> Result<MonitoringNotice, String> {
    let ctrl = state.controller.clone();
    let notice = blocking(move || {
        let actor = ctrl.require_active_worker()?;
        ctrl.publish_notice(
            &actor,
            &input.jurisdiction,
            &input.version,
            &input.title,
            &input.body,
            input.requires_legal_review,
        )
    })
    .await?;
    sync_ui_and_tray(&app);
    Ok(notice)
}

#[tauri::command]
pub async fn lane3_get_consents(
    state: State<'_, Lane3State>,
    worker_id: Option<String>,
) -> Result<Vec<ConsentRecord>, String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let actor = ctrl.require_active_worker()?;
        let target = worker_id.unwrap_or_else(|| actor.id.clone());
        ctrl.consents_for(&actor, &target)
    })
    .await
}

#[tauri::command]
pub async fn lane3_sign_notice(
    app: AppHandle,
    state: State<'_, Lane3State>,
    notice_id: String,
    acknowledged_posted_notice: bool,
    typed_signature: String,
) -> Result<ConsentRecord, String> {
    let ctrl = state.controller.clone();
    let rec = blocking(move || {
        let actor = ctrl.require_active_worker()?;
        ctrl.sign_notice_desktop(
            &actor,
            &notice_id,
            acknowledged_posted_notice,
            &typed_signature,
        )
    })
    .await?;
    sync_ui_and_tray(&app);
    emit_os_notification(
        &app,
        "DeskVNC — Monitoring notice signed",
        &format!(
            "Recorded consent for {} ({}).",
            rec.jurisdiction, rec.notice_version
        ),
    );
    Ok(rec)
}

#[tauri::command]
pub async fn lane3_revoke_consent(
    app: AppHandle,
    state: State<'_, Lane3State>,
    consent_id: String,
) -> Result<(), String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let actor = ctrl.require_active_worker()?;
        ctrl.revoke_consent(&actor, &consent_id)
    })
    .await?;
    sync_ui_and_tray(&app);
    emit_os_notification(
        &app,
        "DeskVNC — Consent revoked",
        "Recording has been stopped until you re-sign the monitoring notice.",
    );
    Ok(())
}

#[tauri::command]
pub async fn lane3_create_qr(
    state: State<'_, Lane3State>,
    notice_id: String,
) -> Result<QrSigningChallenge, String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let actor = ctrl.require_active_worker()?;
        ctrl.create_qr_challenge(&actor, &notice_id)
    })
    .await
}

#[tauri::command]
pub async fn lane3_pause(
    app: AppHandle,
    state: State<'_, Lane3State>,
    reason: Option<String>,
    duration_minutes: Option<u32>,
) -> Result<PauseState, String> {
    let ctrl = state.controller.clone();
    let res = blocking(move || {
        let actor = ctrl.current_worker();
        ctrl.pause(actor.as_ref(), reason, duration_minutes)
    })
    .await?;
    sync_ui_and_tray(&app);
    let body = match duration_minutes {
        Some(m) => {
            format!("Paused for {m} minutes. Desktop and browser recorders ordered to stop.")
        }
        None => "Paused. Desktop and browser recorders ordered to stop.".to_string(),
    };
    emit_os_notification(&app, "DeskVNC — Recording paused", &body);
    Ok(res)
}

#[tauri::command]
pub async fn lane3_resume(
    app: AppHandle,
    state: State<'_, Lane3State>,
) -> Result<RecordingPermission, String> {
    let ctrl = state.controller.clone();
    let perm = blocking(move || {
        let actor = ctrl.require_active_worker()?;
        ctrl.resume(&actor)
    })
    .await?;
    sync_ui_and_tray(&app);
    emit_os_notification(
        &app,
        "DeskVNC — Recording permitted",
        "Consent verified. Connected recorders may resume.",
    );
    Ok(perm)
}

#[tauri::command]
pub async fn lane3_get_recordings(
    state: State<'_, Lane3State>,
    worker_id: Option<String>,
) -> Result<Vec<RecordingSession>, String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let actor = ctrl.require_active_worker()?;
        let target = worker_id.unwrap_or_else(|| actor.id.clone());
        ctrl.recordings_for(&actor, &target)
    })
    .await
}

#[tauri::command]
pub async fn lane3_list_deletions(
    state: State<'_, Lane3State>,
    worker_id: Option<String>,
) -> Result<Vec<DeletionRequest>, String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let actor = ctrl.require_active_worker()?;
        let target = worker_id.unwrap_or_else(|| actor.id.clone());
        ctrl.deletions_for(&actor, &target)
    })
    .await
}

#[tauri::command]
pub async fn lane3_request_deletion(
    app: AppHandle,
    state: State<'_, Lane3State>,
    scope: String,
    reason: String,
) -> Result<DeletionRequest, String> {
    let ctrl = state.controller.clone();
    let req = blocking(move || {
        let actor = ctrl.require_active_worker()?;
        let id = actor.id.clone();
        ctrl.request_deletion(&actor, &id, &scope, &reason)
    })
    .await?;
    sync_ui_and_tray(&app);
    emit_os_notification(
        &app,
        "DeskVNC — Deletion requested",
        "Status is Requested. It becomes Completed only after Lane 4 confirms deletion.",
    );
    Ok(req)
}

#[tauri::command]
pub async fn lane3_confirm_deletion(
    app: AppHandle,
    state: State<'_, Lane3State>,
    request_id: String,
    status: String,
    lane4_ref: Option<String>,
    error_message: Option<String>,
) -> Result<DeletionRequest, String> {
    let ctrl = state.controller.clone();
    let req = blocking(move || {
        let actor = ctrl.require_active_worker()?;
        let st = DeletionStatus::parse(&status);
        let by = actor.email.clone();
        ctrl.confirm_deletion(
            Some(&actor),
            &request_id,
            st,
            Some(&by),
            lane4_ref.as_deref(),
            error_message.as_deref(),
        )
    })
    .await?;
    sync_ui_and_tray(&app);
    Ok(req)
}

#[tauri::command]
pub async fn lane3_list_notifications(
    state: State<'_, Lane3State>,
) -> Result<Vec<NotificationItem>, String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let worker = ctrl.current_worker();
        ctrl.list_notifications(worker.as_ref())
    })
    .await
}

#[tauri::command]
pub async fn lane3_mark_notification_read(
    app: AppHandle,
    state: State<'_, Lane3State>,
    id: String,
) -> Result<(), String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let worker = ctrl.current_worker();
        ctrl.mark_notification_read(worker.as_ref(), &id)
    })
    .await?;
    sync_ui_and_tray(&app);
    Ok(())
}

#[tauri::command]
pub async fn lane3_get_audit(
    state: State<'_, Lane3State>,
    limit: Option<usize>,
) -> Result<Vec<AuditEvent>, String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let actor = ctrl.require_active_worker()?;
        ctrl.list_audit(&actor, limit.unwrap_or(100))
    })
    .await
}

#[tauri::command]
pub async fn lane3_verify_audit_chain(state: State<'_, Lane3State>) -> Result<bool, String> {
    let ctrl = state.controller.clone();
    blocking(move || {
        let actor = ctrl.require_active_worker()?;
        lane3_core::auth::authorize_role(
            &actor,
            |r| r.is_privileged(),
            "only Owner, Reviewer, or IT Admin may verify the audit chain",
        )?;
        ctrl.store.verify_audit_chain()
    })
    .await
}

#[tauri::command]
pub async fn lane3_get_settings(state: State<'_, Lane3State>) -> Result<Lane3Settings, String> {
    let ctrl = state.controller.clone();
    blocking(move || ctrl.get_settings()).await
}

#[tauri::command]
pub async fn lane3_save_settings(
    app: AppHandle,
    state: State<'_, Lane3State>,
    settings: Lane3Settings,
) -> Result<Lane3Settings, String> {
    let ctrl = state.controller.clone();
    let saved = blocking(move || {
        let actor = ctrl.current_worker();
        ctrl.save_settings(actor.as_ref(), &settings)
    })
    .await?;
    sync_ui_and_tray(&app);
    Ok(saved)
}

#[tauri::command]
pub async fn lane3_recorder_heartbeat(
    app: AppHandle,
    state: State<'_, Lane3State>,
    recorder_id: String,
    kind: String,
    worker_id: Option<String>,
    run_state: String,
    detail: Option<String>,
) -> Result<RecordingPermission, String> {
    let ctrl = state.controller.clone();
    let parsed_kind = RecorderKind::parse(&kind)
        .ok_or_else(|| "kind must be 'desktop' or 'browser'".to_string())?;
    let parsed_state = RecorderRunState::parse(&run_state);
    let perm = blocking(move || {
        ctrl.record_heartbeat(
            &recorder_id,
            parsed_kind,
            worker_id.as_deref(),
            parsed_state,
            detail.as_deref().unwrap_or(""),
            None,
        )
    })
    .await?;
    sync_ui_and_tray(&app);
    Ok(perm)
}
