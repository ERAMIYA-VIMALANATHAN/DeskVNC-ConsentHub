//! Integration tests for the Lane 3 HTTP API & mobile QR signing surface.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use lane3_core::{build_router, ApiState, Lane3Controller, Lane3Store};
use serde_json::{json, Value};

fn build_app(service_token: Option<&str>) -> (axum::Router, Arc<Lane3Controller>) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.keep().join("lane3-test.db");
    let store = Arc::new(Lane3Store::open(&db).unwrap());
    let controller = Arc::new(Lane3Controller::new(store));
    let router = build_router(ApiState {
        controller: controller.clone(),
        service_token: service_token.map(str::to_string),
    });
    (router, controller)
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = tower_oneshot(app, req).await;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

async fn tower_oneshot(app: &axum::Router, req: Request<Body>) -> axum::response::Response {
    use std::convert::Infallible;
    let mut svc = app.clone();
    let res: Result<axum::response::Response, Infallible> =
        axum::extract::connect_info::MockConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            0,
        )))
        .call_noop();
    let _ = res;
    // Call axum Router over a loopback listener.
    let _ = &mut svc;
    tower_call(svc, req).await
}

async fn tower_call(app: axum::Router, req: Request<Body>) -> axum::response::Response {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    // Minimal HTTP/1.1 client over raw TCP so we don't add dev-dependencies.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let method = req.method().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body_bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(a) = auth {
        raw.push_str(&format!("Authorization: {a}\r\n"));
    }
    if !body_bytes.is_empty() {
        raw.push_str("Content-Type: application/json\r\n");
        raw.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).await.unwrap();
    stream.write_all(&body_bytes).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    server.abort();

    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    axum::response::Response::builder()
        .status(StatusCode::from_u16(code).unwrap())
        .body(Body::from(body.to_string()))
        .unwrap()
}

trait MockExt {
    fn call_noop(&self) -> Result<axum::response::Response, std::convert::Infallible> {
        Ok(axum::response::Response::new(Body::empty()))
    }
}
impl MockExt for axum::extract::connect_info::MockConnectInfo<std::net::SocketAddr> {}

#[tokio::test]
async fn service_endpoints_fail_closed_when_token_unset() {
    let (app, _) = build_app(None);
    let (st, _) = send(&app, "GET", "/health", None, None).await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send(&app, "GET", "/api/v1/control/status", None, None).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn end_to_end_auth_qr_control_and_deletion_confirmation() {
    let (app, ctrl) = build_app(Some("test-service-secret"));

    // Configure non-localhost public URL so QR produces HTTPS URL.
    let mut cfg = ctrl.get_settings().unwrap();
    cfg.public_qr_base_url = Some("https://consent.example.com".into());
    ctrl.save_settings(None, &cfg).unwrap();

    // Register Alice (self-registration always gets least-privileged worker role).
    let (st, body) = send(
        &app,
        "POST",
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": "alice@example.com",
            "displayName": "Alice",
            "password": "StrongPassword!1",
            "jurisdiction": "NY"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {body}");
    let reg: Value = serde_json::from_str(&body).unwrap();
    let alice_tok = reg["token"].as_str().unwrap().to_string();
    let alice_id = reg["session"]["worker"]["id"].as_str().unwrap().to_string();
    assert_eq!(reg["session"]["worker"]["role"], "worker");

    // Register Bob.
    let (st, body) = send(
        &app,
        "POST",
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": "bob@example.com",
            "displayName": "Bob",
            "password": "StrongPassword!2",
            "jurisdiction": "NY"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bob: Value = serde_json::from_str(&body).unwrap();
    let bob_id = bob["session"]["worker"]["id"].as_str().unwrap().to_string();

    // Alice cannot read Bob's recordings or deletions.
    let (st, _) = send(
        &app,
        "GET",
        &format!("/api/v1/recordings?workerId={bob_id}"),
        Some(&alice_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send(
        &app,
        "GET",
        &format!("/api/v1/deletions?workerId={bob_id}"),
        Some(&alice_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Worker cannot read audit log.
    let (st, _) = send(&app, "GET", "/api/v1/audit", Some(&alice_tok), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Create QR token for NY notice and sign it via mobile endpoint.
    let notice = ctrl.store.get_active_notice_for_jurisdiction("NY").unwrap();
    let (st, body) = send(
        &app,
        "POST",
        "/api/v1/consents/qr",
        Some(&alice_tok),
        Some(json!({ "noticeId": notice.id })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "qr create failed: {body}");
    let qr: Value = serde_json::from_str(&body).unwrap();
    let url = qr["signingUrl"].as_str().unwrap();
    assert!(url.starts_with("https://consent.example.com/sign/"));
    let raw_tok = url.rsplit('/').next().unwrap();

    // Mobile HTML page renders cleanly.
    let (st, html) = send(&app, "GET", &format!("/sign/{raw_tok}"), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(html.contains("Sign &amp; Acknowledge"));

    // Sign via QR API -> single-use!
    let (st, body) = send(
        &app,
        "POST",
        &format!("/api/v1/qr/{raw_tok}/sign"),
        None,
        Some(json!({ "acknowledgedPostedNotice": true, "typedSignature": "Alice" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "qr sign failed: {body}");
    let (st, _) = send(
        &app,
        "POST",
        &format!("/api/v1/qr/{raw_tok}/sign"),
        None,
        Some(json!({ "acknowledgedPostedNotice": true, "typedSignature": "Alice" })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Recorder control rejects wrong service token and accepts valid one.
    let (st, _) = send(&app, "GET", "/api/v1/control/status", Some("wrong"), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, body) = send(
        &app,
        "POST",
        "/api/v1/control/heartbeat",
        Some("test-service-secret"),
        Some(json!({
            "recorderId": "lane1-win",
            "kind": "desktop",
            "workerId": alice_id,
            "state": "recording",
            "detail": "active"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "heartbeat failed: {body}");
    let perm: Value = serde_json::from_str(&body).unwrap();
    // Alice signed via QR and is NOT paused -> headless lane3-server MUST allow!
    assert_eq!(
        perm["allowed"], true,
        "expected allowed=true for consented worker: {perm}"
    );

    // Control status for Bob (who has NOT signed) MUST deny!
    let (st, body) = send(
        &app,
        "GET",
        &format!("/api/v1/control/status?workerId={bob_id}"),
        Some("test-service-secret"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_snap: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(bob_snap["permission"]["allowed"], false);

    // Deletion request starts as Requested and only completes on Lane 4 confirmation.
    let (st, body) = send(
        &app,
        "POST",
        "/api/v1/deletions",
        Some(&alice_tok),
        Some(json!({ "scope": "all_recordings", "reason": "gdpr" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let del: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(del["status"], "requested");
    let del_id = del["id"].as_str().unwrap();

    // Alice cannot self-confirm deletion!
    let (st, _) = send(
        &app,
        "POST",
        &format!("/api/v1/lane4/deletions/{del_id}/confirm"),
        Some(&alice_tok),
        Some(json!({ "status": "completed", "lane4Ref": "fake" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Lane 4 service token confirms completion.
    let (st, body) = send(
        &app,
        "POST",
        &format!("/api/v1/lane4/deletions/{del_id}/confirm"),
        Some("test-service-secret"),
        Some(json!({ "status": "completed", "lane4Ref": "l4-abc", "confirmedBy": "lane4" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "lane4 confirm failed: {body}");
    let done: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(done["status"], "completed");
}
