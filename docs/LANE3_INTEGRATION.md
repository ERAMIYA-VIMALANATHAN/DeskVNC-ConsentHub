# DeskVNC Lane 3 — Integration & Deployment Guide

Lane 3 (`crates/lane3-core`, `src-tauri/src/commands/lane3.rs`, `ui/src/screens/ConsentWorker.tsx`) adds consent management, worker authentication & RBAC, QR notice acknowledgement, system-tray recording status, unified pause/resume control, deletion request tracking, and hash-chained audit logging directly inside the existing DeskVNC desktop application.

## Separate Deployable Backend (`lane3-server`)

Multi-worker authentication, mobile QR signing pages, Lane 1/2 recorder control, and Lane 4 callbacks are served by the standalone `lane3-server` binary built from `crates/lane3-core`:

```powershell
$env:LANE3_BIND = "0.0.0.0:8787"
$env:LANE3_DB_PATH = "C:\path\to\lane3-server.db"
$env:LANE3_PUBLIC_BASE_URL = "https://consent.your-company.com"
$env:LANE3_SERVICE_TOKEN = "<strong-random-secret>"
cargo run --release -p lane3-core --bin lane3-server
```

- Terminate TLS in front of `lane3-server` (e.g., Caddy, Nginx, Cloudflare Tunnel).
- **Never** use `localhost` / `127.0.0.1` as `LANE3_PUBLIC_BASE_URL` or in DeskVNC's **Public Mobile QR Signing URL** setting — validation rejects loopback addresses because phones cannot reach them.
- If `LANE3_SERVICE_TOKEN` is unset, service-only endpoints fail closed (`503 Service Unavailable`).

## Lane 1 (Desktop Recorder) & Lane 2 (Browser Recorder) Contract

Recorders MUST poll `GET /api/v1/control/status` and report actual state via `POST /api/v1/control/heartbeat` with `Authorization: Bearer <LANE3_SERVICE_TOKEN>`:

```json
POST /api/v1/control/heartbeat
{
  "recorderId": "lane1-win-01",
  "kind": "desktop",       // or "browser" for Lane 2
  "workerId": "<uuid>",
  "state": "recording",    // "recording" | "paused" | "stopped"
  "detail": "capturing primary display"
}
```

Response (`RecordingPermission`):
```json
{
  "allowed": false,
  "failClosed": true,
  "reason": "Recording paused (19m 42s remaining)",
  "consentValid": true,
  "paused": true,
  "controlAvailable": true,
  "checkedAt": 1798047000,
  "expiresAt": 1798047010
}
```

**Fail-closed rules:**
- Recorders MUST stop capturing if `allowed` is `false`, `controlAvailable` is `false`, the request fails, or the `expiresAt` lease expires without a successful refresh.
- Heartbeats older than 15 seconds automatically transition the recorder to `disconnected` (`fail-closed`).
- Rust trait for in-process integration: `lane3_core::adapters::RecorderAdapter`.

## Lane 4 (Storage & Trace) Contract

- Default adapter: `lane3_core::adapters::UnconfiguredStorageAdapter` (returns empty real session list and keeps deletion requests in `requested` status — never fabricates recordings or completion).
- Confirm actual deletion status via:
  ```http
  POST /api/v1/lane4/deletions/{requestId}/confirm
  Authorization: Bearer <LANE3_SERVICE_TOKEN>
  Content-Type: application/json

  {
    "status": "processing" | "completed" | "failed",
    "lane4Ref": "<storage-job-id>",
    "confirmedBy": "lane4-service",
    "errorMessage": null
  }
  ```
- Rust trait for direct integration: `lane3_core::adapters::StorageHistoryAdapter`.

## Legal Review Requirement

All default seeded notice templates (`IN-TN`, `NY`, `CT`, `DE`, `CA`) are **draft placeholders** marked `requires_legal_review = true`. Qualified legal counsel must review and approve final wording before production deployment. Owners and IT Administrators can publish new counsel-approved versions from **Consent & Worker → Settings** (which automatically invalidates prior signatures and requires workers to re-sign).
