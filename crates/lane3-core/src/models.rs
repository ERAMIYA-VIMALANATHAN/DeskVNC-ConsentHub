//! Domain models for DeskVNC Lane 3.

use serde::{Deserialize, Serialize};

/// Worker / operator roles for RBAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Worker,
    Analyst,
    Owner,
    Reviewer,
    ItAdmin,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Worker => "worker",
            Role::Analyst => "analyst",
            Role::Owner => "owner",
            Role::Reviewer => "reviewer",
            Role::ItAdmin => "it_admin",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "worker" => Some(Role::Worker),
            "analyst" => Some(Role::Analyst),
            "owner" => Some(Role::Owner),
            "reviewer" => Some(Role::Reviewer),
            "it_admin" | "itadmin" | "it-admin" => Some(Role::ItAdmin),
            _ => None,
        }
    }

    /// Roles permitted to inspect the global audit log or manage notice templates.
    pub fn is_privileged(&self) -> bool {
        matches!(self, Role::Owner | Role::Reviewer | Role::ItAdmin)
    }

    /// Roles permitted to confirm/update notice templates and service config.
    pub fn can_manage_config(&self) -> bool {
        matches!(self, Role::Owner | Role::ItAdmin)
    }

    /// Roles permitted to inspect another worker's profile/history.
    pub fn can_view_other_workers(&self) -> bool {
        matches!(self, Role::Owner | Role::Reviewer | Role::ItAdmin)
    }
}

/// Supported monitoring notice jurisdictions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NoticeJurisdiction {
    InTn,
    Ny,
    Ct,
    De,
    Ca,
}

impl NoticeJurisdiction {
    pub const ALL: &'static [NoticeJurisdiction] = &[
        NoticeJurisdiction::InTn,
        NoticeJurisdiction::Ny,
        NoticeJurisdiction::Ct,
        NoticeJurisdiction::De,
        NoticeJurisdiction::Ca,
    ];

    pub fn code(&self) -> &'static str {
        match self {
            NoticeJurisdiction::InTn => "IN-TN",
            NoticeJurisdiction::Ny => "NY",
            NoticeJurisdiction::Ct => "CT",
            NoticeJurisdiction::De => "DE",
            NoticeJurisdiction::Ca => "CA",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            NoticeJurisdiction::InTn => "India — Tamil Nadu (IN-TN Practice Notice)",
            NoticeJurisdiction::Ny => "United States — New York",
            NoticeJurisdiction::Ct => "United States — Connecticut",
            NoticeJurisdiction::De => "United States — Delaware",
            NoticeJurisdiction::Ca => "United States — California",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "IN-TN" | "IN_TN" | "INTN" => Some(NoticeJurisdiction::InTn),
            "NY" | "NEW_YORK" | "NEW YORK" => Some(NoticeJurisdiction::Ny),
            "CT" | "CONNECTICUT" => Some(NoticeJurisdiction::Ct),
            "DE" | "DELAWARE" => Some(NoticeJurisdiction::De),
            "CA" | "CALIFORNIA" => Some(NoticeJurisdiction::Ca),
            _ => None,
        }
    }
}

/// Public worker profile (never includes password hash or session token hash).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerProfile {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub role: Role,
    pub jurisdiction: String,
    pub active: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Active auth session metadata (token is returned only at login/register).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthSessionInfo {
    pub worker: WorkerProfile,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponse {
    pub token: String,
    pub session: AuthSessionInfo,
}

/// Versioned monitoring notice template.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoringNotice {
    pub id: String,
    pub jurisdiction: String,
    pub jurisdiction_label: String,
    pub version: String,
    pub title: String,
    pub body: String,
    pub content_hash: String,
    pub requires_legal_review: bool,
    pub legal_review_banner: String,
    pub is_active: bool,
    pub created_at: i64,
}

/// How consent was collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentSource {
    Desktop,
    Qr,
}

impl ConsentSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConsentSource::Desktop => "desktop",
            ConsentSource::Qr => "qr",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "qr" => ConsentSource::Qr,
            _ => ConsentSource::Desktop,
        }
    }
}

/// Signed worker consent record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentRecord {
    pub id: String,
    pub worker_id: String,
    pub notice_id: String,
    pub jurisdiction: String,
    pub notice_version: String,
    pub notice_hash: String,
    pub acknowledged_posted_notice: bool,
    pub typed_signature: String,
    pub source: ConsentSource,
    pub qr_token_id: Option<String>,
    pub signed_at: i64,
    pub revoked_at: Option<i64>,
}

/// Summary of whether a worker currently has valid consent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentStatusSummary {
    pub valid: bool,
    pub jurisdiction: String,
    pub required_notice_id: String,
    pub required_notice_version: String,
    pub latest_consent: Option<ConsentRecord>,
    pub reason: String,
}

/// QR signing request returned to the desktop UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QrSigningChallenge {
    pub id: String,
    pub worker_id: String,
    pub notice_id: String,
    pub jurisdiction: String,
    pub notice_version: String,
    pub signing_url: String,
    pub uses_public_url: bool,
    pub warning: Option<String>,
    pub expires_at: i64,
}

/// Public QR token view served to the mobile signing page.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QrNoticeView {
    pub token_id: String,
    pub worker_display_name: String,
    pub worker_id: String,
    pub notice: MonitoringNotice,
    pub expires_at: i64,
    pub already_signed: bool,
}

/// Actual recorder state reported by Lane 1 / Lane 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecorderRunState {
    Recording,
    Paused,
    Stopped,
    Disconnected,
}

impl RecorderRunState {
    pub fn as_str(&self) -> &'static str {
        match self {
            RecorderRunState::Recording => "recording",
            RecorderRunState::Paused => "paused",
            RecorderRunState::Stopped => "stopped",
            RecorderRunState::Disconnected => "disconnected",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "recording" => RecorderRunState::Recording,
            "paused" => RecorderRunState::Paused,
            "stopped" => RecorderRunState::Stopped,
            _ => RecorderRunState::Disconnected,
        }
    }
}

/// Kind of recorder component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecorderKind {
    Desktop,
    Browser,
}

impl RecorderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RecorderKind::Desktop => "desktop",
            RecorderKind::Browser => "browser",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "desktop" | "lane1" => Some(RecorderKind::Desktop),
            "browser" | "lane2" => Some(RecorderKind::Browser),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecorderStatus {
    pub recorder_id: String,
    pub kind: RecorderKind,
    pub worker_id: Option<String>,
    pub state: RecorderRunState,
    pub last_heartbeat_at: Option<i64>,
    pub healthy: bool,
    pub detail: String,
    pub last_error: Option<String>,
}

/// Unified persisted pause state across desktop & browser recorders.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PauseState {
    pub paused: bool,
    pub reason: Option<String>,
    pub requested_by_worker_id: Option<String>,
    pub paused_at: Option<i64>,
    pub resume_at: Option<i64>,
    pub duration_minutes: Option<u32>,
    pub remaining_seconds: Option<u64>,
    pub updated_at: i64,
}

/// Unified recording permission decision handed to Lane 1 & Lane 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingPermission {
    pub allowed: bool,
    pub fail_closed: bool,
    pub reason: String,
    pub consent_valid: bool,
    pub paused: bool,
    pub control_available: bool,
    pub checked_at: i64,
    pub expires_at: i64,
}

/// Visual state for the system tray indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayIndicatorState {
    Recording,
    Paused,
    NotRecording,
}

/// Overall snapshot returned to the desktop UI & tray.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lane3StatusSnapshot {
    pub control_available: bool,
    pub tray_state: TrayIndicatorState,
    pub tray_label: String,
    pub tray_reason: String,
    pub authenticated_worker: Option<WorkerProfile>,
    pub session_expires_at: Option<i64>,
    pub consent: Option<ConsentStatusSummary>,
    pub pause: PauseState,
    pub permission: RecordingPermission,
    pub desktop_recorder: RecorderStatus,
    pub browser_recorder: RecorderStatus,
    pub lane4_connected: bool,
    pub lane4_status_detail: String,
    pub unread_notifications: usize,
    pub public_qr_base_url: Option<String>,
}

/// Segment inside a recording session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    Captured,
    Paused,
    Excluded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingSegment {
    pub kind: SegmentKind,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingSession {
    pub id: String,
    pub worker_id: String,
    pub source: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub duration_seconds: u64,
    pub status: String,
    pub segments: Vec<RecordingSegment>,
    pub synced_from_lane4: bool,
}

/// Status of a worker data deletion request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionStatus {
    Requested,
    Processing,
    Completed,
    Failed,
}

impl DeletionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeletionStatus::Requested => "requested",
            DeletionStatus::Processing => "processing",
            DeletionStatus::Completed => "completed",
            DeletionStatus::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "processing" => DeletionStatus::Processing,
            "completed" => DeletionStatus::Completed,
            "failed" => DeletionStatus::Failed,
            _ => DeletionStatus::Requested,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletionRequest {
    pub id: String,
    pub worker_id: String,
    pub scope: String,
    pub reason: String,
    pub status: DeletionStatus,
    pub requested_at: i64,
    pub updated_at: i64,
    pub confirmed_at: Option<i64>,
    pub confirmed_by: Option<String>,
    pub lane4_ref: Option<String>,
    pub error_message: Option<String>,
}

/// Tamper-evident hash-chained audit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub seq: i64,
    pub id: String,
    pub actor_worker_id: Option<String>,
    pub actor_role: Option<String>,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub details_json: String,
    pub created_at: i64,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationItem {
    pub id: String,
    pub worker_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub message: String,
    pub read_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lane3Settings {
    /// Externally reachable HTTPS base URL for mobile QR signing (never localhost).
    pub public_qr_base_url: Option<String>,
    /// Optional Lane 1 / Lane 2 control server URL.
    pub control_server_url: Option<String>,
    /// Optional Lane 4 storage API URL.
    pub lane4_api_url: Option<String>,
    /// Default pause duration in minutes (e.g. 20).
    pub default_pause_minutes: u32,
}

impl Default for Lane3Settings {
    fn default() -> Self {
        Self {
            public_qr_base_url: None,
            control_server_url: None,
            lane4_api_url: None,
            default_pause_minutes: 20,
        }
    }
}

/// Current UNIX timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
