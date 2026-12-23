//! HTTP API & mobile-friendly QR signing server (`axum`).
//!
//! Intended to be deployed as `lane3-server` behind HTTPS for multi-worker
//! auth, recorder control (Lane 1 / Lane 2), Lane 4 confirmation callbacks, and
//! phone-reachable QR monitoring notice signing.
//!
//! Security rules enforced here:
//! - No hardcoded credentials or service tokens.
//! - Every worker endpoint validates an opaque bearer session token (stored SHA-256 hashed).
//! - Every recorder control & Lane 4 callback endpoint requires `LANE3_SERVICE_TOKEN`
//!   (or a privileged worker token) — fail-closed if unset!
//! - All HTML interpolated values on `/sign/:token` are strictly HTML-escaped.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::auth::{authorize_role, authorize_self_only, authorize_worker_scope};
use crate::controller::Lane3Controller;
use crate::error::Lane3Error;
use crate::models::{DeletionStatus, RecorderKind, RecorderRunState, Role, WorkerProfile};

#[derive(Clone)]
pub struct ApiState {
    pub controller: Arc<Lane3Controller>,
    /// Required bearer secret for Lane 1/2 recorder control & Lane 4 callbacks.
    /// When `None`, service-only endpoints fail closed with 503.
    pub service_token: Option<String>,
}

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(health))
        // Mobile QR signing page & JSON endpoints (token-gated, single-use)
        .route("/sign/{token}", get(mobile_sign_page))
        .route("/api/v1/qr/{token}", get(get_qr_notice))
        .route("/api/v1/qr/{token}/sign", post(sign_qr_notice))
        // Worker auth
        .route("/api/v1/auth/register", post(register))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/me", get(me))
        // Notices & consents
        .route("/api/v1/notices", get(list_notices))
        .route("/api/v1/consents", get(get_consents))
        .route("/api/v1/consents/sign", post(sign_consent))
        .route("/api/v1/consents/qr", post(create_qr))
        // Unified pause / resume & recorder control (Lane 1 & Lane 2)
        .route("/api/v1/control/status", get(control_status))
        .route("/api/v1/control/heartbeat", post(control_heartbeat))
        .route("/api/v1/control/pause", post(control_pause))
        .route("/api/v1/control/resume", post(control_resume))
        // Recordings & deletions
        .route("/api/v1/recordings", get(get_recordings))
        .route(
            "/api/v1/deletions",
            get(get_deletions).post(create_deletion),
        )
        .route(
            "/api/v1/lane4/deletions/{id}/confirm",
            post(lane4_confirm_deletion),
        )
        // Audit log (Owner / Reviewer / IT Admin)
        .route("/api/v1/audit", get(get_audit))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "deskvnc-lane3-server" }))
}

fn map_err(err: Lane3Error) -> Response {
    let status = match &err {
        Lane3Error::Validation(_) => StatusCode::BAD_REQUEST,
        Lane3Error::Unauthenticated
        | Lane3Error::InvalidCredentials
        | Lane3Error::SessionExpired => StatusCode::UNAUTHORIZED,
        Lane3Error::Forbidden(_) => StatusCode::FORBIDDEN,
        Lane3Error::NotFound(_) | Lane3Error::InvalidQrToken(_) => StatusCode::NOT_FOUND,
        Lane3Error::Conflict(_) => StatusCode::CONFLICT,
        Lane3Error::ConsentRequired(_) | Lane3Error::Paused(_) => StatusCode::PRECONDITION_FAILED,
        Lane3Error::ControlUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        Lane3Error::Storage(_) | Lane3Error::Serialization(_) | Lane3Error::Internal(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn require_worker(state: &ApiState, headers: &HeaderMap) -> Result<WorkerProfile, Lane3Error> {
    let token = extract_bearer(headers).ok_or(Lane3Error::Unauthenticated)?;
    let info = state.controller.store.validate_session(&token)?;
    Ok(info.worker)
}

fn require_service_token(state: &ApiState, headers: &HeaderMap) -> Result<(), Lane3Error> {
    let expected = state
        .service_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Lane3Error::ControlUnavailable(
                "LANE3_SERVICE_TOKEN is not configured on the server".into(),
            )
        })?;
    let got = extract_bearer(headers).ok_or(Lane3Error::Unauthenticated)?;
    if constant_time_eq(got.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(Lane3Error::Forbidden("invalid service token".into()))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ------------------------------------------------------------------ Auth API

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterBody {
    email: String,
    display_name: String,
    password: String,
    jurisdiction: String,
}

async fn register(State(state): State<ApiState>, Json(body): Json<RegisterBody>) -> Response {
    // Public self-registration ALWAYS assigns the least-privileged `Worker` role.
    match state.controller.store.register_worker(
        &body.email,
        &body.display_name,
        &body.password,
        &body.jurisdiction,
        Role::Worker,
    ) {
        Ok(resp) => (StatusCode::CREATED, Json(resp)).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
}

async fn login(State(state): State<ApiState>, Json(body): Json<LoginBody>) -> Response {
    match state.controller.store.login(&body.email, &body.password) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => map_err(e),
    }
}

async fn logout(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_bearer(&headers) {
        let _ = state.controller.store.logout(&token);
    }
    Json(json!({ "ok": true })).into_response()
}

async fn me(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    match require_worker(&state, &headers) {
        Ok(worker) => Json(worker).into_response(),
        Err(e) => map_err(e),
    }
}

// -------------------------------------------------------- Notices & Consents

async fn list_notices(State(state): State<ApiState>) -> Response {
    match state.controller.list_notices() {
        Ok(list) => Json(list).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerQuery {
    worker_id: Option<String>,
}

async fn get_consents(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<WorkerQuery>,
) -> Response {
    let worker = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    let target = q.worker_id.as_deref().unwrap_or(&worker.id);
    if let Err(e) = authorize_worker_scope(&worker, target) {
        return map_err(e);
    }
    match state.controller.store.list_consents_for_worker(target) {
        Ok(list) => Json(list).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignConsentBody {
    notice_id: String,
    acknowledged_posted_notice: bool,
    typed_signature: String,
}

async fn sign_consent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<SignConsentBody>,
) -> Response {
    let worker = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    match state.controller.sign_notice_desktop(
        &worker,
        &body.notice_id,
        body.acknowledged_posted_notice,
        &body.typed_signature,
    ) {
        Ok(rec) => (StatusCode::CREATED, Json(rec)).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateQrBody {
    notice_id: String,
}

async fn create_qr(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<CreateQrBody>,
) -> Response {
    let worker = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    match state
        .controller
        .create_qr_challenge(&worker, &body.notice_id)
    {
        Ok(ch) => (StatusCode::CREATED, Json(ch)).into_response(),
        Err(e) => map_err(e),
    }
}

// --------------------------------------------------- QR Mobile Signing Page

async fn get_qr_notice(State(state): State<ApiState>, Path(token): Path<String>) -> Response {
    match state.controller.inspect_qr(&token) {
        Ok(view) => Json(view).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignQrBody {
    acknowledged_posted_notice: bool,
    typed_signature: String,
}

async fn sign_qr_notice(
    State(state): State<ApiState>,
    Path(token): Path<String>,
    Json(body): Json<SignQrBody>,
) -> Response {
    match state.controller.sign_via_qr(
        &token,
        body.acknowledged_posted_notice,
        &body.typed_signature,
    ) {
        Ok(rec) => (StatusCode::CREATED, Json(rec)).into_response(),
        Err(e) => map_err(e),
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

async fn mobile_sign_page(State(state): State<ApiState>, Path(token): Path<String>) -> Response {
    let view = match state.controller.inspect_qr(&token) {
        Ok(v) => v,
        Err(e) => {
            let msg = escape_html(&e.to_string());
            return (
                StatusCode::BAD_REQUEST,
                Html(format!(
                    "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>DeskVNC Notice Link Invalid</title><style>body{{font-family:system-ui,sans-serif;max-width:600px;margin:2rem auto;padding:1rem;background:#f4f5f7;color:#1a1d23}}.card{{background:#fff;padding:1.5rem;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08)}}</style></head><body><div class='card'><h1>Link unavailable</h1><p>{msg}</p><p>Request a new QR code from your DeskVNC desktop application.</p></div></body></html>"
                )),
            )
                .into_response();
        }
    };

    if view.already_signed {
        return Html(
            "<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Already Signed</title><style>body{font-family:system-ui,sans-serif;max-width:600px;margin:2rem auto;padding:1rem;background:#f4f5f7;color:#1a1d23}.card{background:#fff;padding:1.5rem;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08)}</style></head><body><div class='card'><h1>Notice already signed</h1><p>This single-use QR signing link has already been completed. You can return to DeskVNC.</p></div></body></html>"
                .to_string(),
        )
        .into_response();
    }

    let title = escape_html(&view.notice.title);
    let body = escape_html(&view.notice.body).replace('\n', "<br>");
    let worker_name = escape_html(&view.worker_display_name);
    let worker_id = escape_html(&view.worker_id);
    let jur = escape_html(&view.notice.jurisdiction);
    let ver = escape_html(&view.notice.version);
    let banner = if view.notice.requires_legal_review {
        format!(
            "<div class='warn'>{}</div>",
            escape_html(&view.notice.legal_review_banner)
        )
    } else {
        String::new()
    };
    let token_esc = escape_html(&token);

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 16px; background: #f4f5f7; color: #1a1d23; }}
  .card {{ max-width: 640px; margin: 0 auto; background: #fff; border-radius: 14px; padding: 20px; box-shadow: 0 2px 16px rgba(0,0,0,.08); }}
  .meta {{ font-size: 13px; color: #4c5361; margin-bottom: 12px; }}
  .warn {{ background: #fff6e0; border: 1px solid #e3a13c; color: #7a4f00; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }}
  .notice {{ background: #f8f9fb; border: 1px solid #e1e4ea; border-radius: 8px; padding: 14px; font-size: 14px; line-height: 1.55; max-height: 45vh; overflow-y: auto; margin-bottom: 16px; }}
  label {{ display: flex; gap: 8px; align-items: flex-start; font-size: 14px; margin-bottom: 12px; }}
  input[type=text] {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border: 1px solid #c9ced8; border-radius: 8px; font-size: 16px; margin: 6px 0 14px; }}
  button {{ width: 100%; padding: 12px; border: 0; border-radius: 8px; background: #2f6fe4; color: #fff; font-size: 16px; font-weight: 600; cursor: pointer; }}
  button:disabled {{ opacity: 0.55; cursor: not-allowed; }}
  #msg {{ margin-top: 12px; font-size: 14px; }}
  .ok {{ color: #178745; font-weight: 600; }}
  .err {{ color: #cc3a30; }}
</style>
</head>
<body>
<div class="card">
  <h1 style="font-size:20px;margin:0 0 6px;">{title}</h1>
  <div class="meta">Worker: <strong>{worker_name}</strong> ({worker_id}) &middot; Jurisdiction: <strong>{jur}</strong> &middot; Version: <strong>{ver}</strong></div>
  {banner}
  <div class="notice">{body}</div>
  <form id="f">
    <label><input type="checkbox" id="ack" required> <span>I confirm that I have reviewed this notice and have seen the posted workplace monitoring notice.</span></label>
    <div style="font-size:13px;font-weight:600;">Type your full name to electronically sign</div>
    <input type="text" id="sig" placeholder="Full Name" autocomplete="name" required>
    <button type="submit" id="btn">Sign &amp; Acknowledge</button>
    <div id="msg"></div>
  </form>
</div>
<script>
const form = document.getElementById('f');
const msg = document.getElementById('msg');
const btn = document.getElementById('btn');
form.addEventListener('submit', async (e) => {{
  e.preventDefault();
  btn.disabled = true;
  msg.className = '';
  msg.textContent = 'Submitting acknowledgement…';
  try {{
    const res = await fetch('/api/v1/qr/' + encodeURIComponent('{token_esc}') + '/sign', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        acknowledgedPostedNotice: document.getElementById('ack').checked,
        typedSignature: document.getElementById('sig').value
      }})
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Request failed');
    msg.className = 'ok';
    msg.textContent = 'Signed successfully. Your status in DeskVNC will update automatically.';
    form.querySelectorAll('input,button').forEach(el => el.disabled = true);
  }} catch (err) {{
    msg.className = 'err';
    msg.textContent = err.message || 'Could not submit signature.';
    btn.disabled = false;
  }}
}});
</script>
</body>
</html>"#
    );
    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

// ------------------------------------- Unified Control (Lane 1 & Lane 2)

async fn control_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<WorkerQuery>,
) -> Response {
    if let Err(e) = require_service_token(&state, &headers) {
        return map_err(e);
    }
    match state.controller.snapshot_for(q.worker_id.as_deref()) {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeartbeatBody {
    recorder_id: String,
    kind: String,
    worker_id: Option<String>,
    state: String,
    detail: Option<String>,
    last_error: Option<String>,
}

async fn control_heartbeat(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<HeartbeatBody>,
) -> Response {
    if let Err(e) = require_service_token(&state, &headers) {
        return map_err(e);
    }
    let Some(kind) = RecorderKind::parse(&body.kind) else {
        return map_err(Lane3Error::Validation(
            "kind must be 'desktop' or 'browser'".into(),
        ));
    };
    let run_state = RecorderRunState::parse(&body.state);
    match state.controller.record_heartbeat(
        &body.recorder_id,
        kind,
        body.worker_id.as_deref(),
        run_state,
        body.detail.as_deref().unwrap_or(""),
        body.last_error.as_deref(),
    ) {
        Ok(perm) => Json(perm).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PauseBody {
    reason: Option<String>,
    duration_minutes: Option<u32>,
}

async fn control_pause(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<PauseBody>,
) -> Response {
    let actor = match require_worker(&state, &headers) {
        Ok(w) => Some(w),
        Err(_) => {
            if let Err(e) = require_service_token(&state, &headers) {
                return map_err(e);
            }
            None
        }
    };
    match state
        .controller
        .pause(actor.as_ref(), body.reason, body.duration_minutes)
    {
        Ok(p) => Json(p).into_response(),
        Err(e) => map_err(e),
    }
}

async fn control_resume(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let actor = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    match state.controller.resume(&actor) {
        Ok(perm) => Json(perm).into_response(),
        Err(e) => map_err(e),
    }
}

// ---------------------------------------------- Recordings, Deletions, Audit

async fn get_recordings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<WorkerQuery>,
) -> Response {
    let worker = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    let target = q.worker_id.as_deref().unwrap_or(&worker.id);
    match state.controller.recordings_for(&worker, target) {
        Ok(list) => Json(list).into_response(),
        Err(e) => map_err(e),
    }
}

async fn get_deletions(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<WorkerQuery>,
) -> Response {
    let worker = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    let target = q.worker_id.as_deref().unwrap_or(&worker.id);
    match state.controller.deletions_for(&worker, target) {
        Ok(list) => Json(list).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateDeletionBody {
    worker_id: Option<String>,
    scope: String,
    reason: Option<String>,
}

async fn create_deletion(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<CreateDeletionBody>,
) -> Response {
    let worker = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    let target = body.worker_id.as_deref().unwrap_or(&worker.id);
    if let Err(e) = authorize_self_only(&worker, target) {
        return map_err(e);
    }
    match state.controller.request_deletion(
        &worker,
        target,
        &body.scope,
        body.reason.as_deref().unwrap_or(""),
    ) {
        Ok(req) => (StatusCode::CREATED, Json(req)).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmDeletionBody {
    status: String,
    lane4_ref: Option<String>,
    confirmed_by: Option<String>,
    error_message: Option<String>,
}

async fn lane4_confirm_deletion(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ConfirmDeletionBody>,
) -> Response {
    let actor = match require_service_token(&state, &headers) {
        Ok(()) => None,
        Err(_) => {
            let w = match require_worker(&state, &headers) {
                Ok(w) => w,
                Err(e) => return map_err(e),
            };
            if let Err(e) = authorize_role(
                &w,
                |r| r.can_manage_config(),
                "only Lane 4 service or owner/IT admin may confirm deletion status",
            ) {
                return map_err(e);
            }
            Some(w)
        }
    };
    let status = DeletionStatus::parse(&body.status);
    match state.controller.confirm_deletion(
        actor.as_ref(),
        &id,
        status,
        body.confirmed_by.as_deref(),
        body.lane4_ref.as_deref(),
        body.error_message.as_deref(),
    ) {
        Ok(req) => Json(req).into_response(),
        Err(e) => map_err(e),
    }
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn get_audit(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    let worker = match require_worker(&state, &headers) {
        Ok(w) => w,
        Err(e) => return map_err(e),
    };
    match state.controller.list_audit(&worker, q.limit.unwrap_or(100)) {
        Ok(list) => Json(list).into_response(),
        Err(e) => map_err(e),
    }
}
