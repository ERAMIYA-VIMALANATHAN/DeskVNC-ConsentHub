//! Integration adapter contracts for sibling lanes (Lane 1, Lane 2, Lane 4).
//!
//! These traits define clean, documented boundaries so Lane 3 never implements
//! another lane's internals and never fabricates successful integration when
//! a sibling lane is disconnected.

use crate::error::Result;
use crate::models::{
    DeletionRequest, DeletionStatus, RecorderKind, RecorderRunState, RecorderStatus,
    RecordingPermission, RecordingSession,
};

/// Command pushed from Lane 3's unified pause/resume controller to Lane 1 or Lane 2.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum RecorderCommand {
    /// Stop capture immediately (worker paused, consent revoked, or fail-closed shutdown).
    Stop { reason: String, paused: bool },
    /// Permission granted to resume ONLY if the recorder independently verifies consent.
    AllowResume { permission: RecordingPermission },
}

/// Contract for Lane 1 (Desktop Recorder) and Lane 2 (Browser Recorder).
pub trait RecorderAdapter: Send + Sync {
    fn kind(&self) -> RecorderKind;
    fn send_command(&self, cmd: RecorderCommand) -> Result<()>;
    fn current_status(&self) -> RecorderStatus;
}

/// Honest default adapter used when Lane 1 / Lane 2 is not yet connected.
pub struct DisconnectedRecorderAdapter {
    kind: RecorderKind,
    id: String,
    reason: String,
}

impl DisconnectedRecorderAdapter {
    pub fn desktop() -> Self {
        Self {
            kind: RecorderKind::Desktop,
            id: "lane1-desktop-unconnected".to_string(),
            reason: "Lane 1 desktop recorder service is not connected".to_string(),
        }
    }

    pub fn browser() -> Self {
        Self {
            kind: RecorderKind::Browser,
            id: "lane2-browser-unconnected".to_string(),
            reason: "Lane 2 browser recorder extension is not connected".to_string(),
        }
    }
}

impl RecorderAdapter for DisconnectedRecorderAdapter {
    fn kind(&self) -> RecorderKind {
        self.kind
    }

    fn send_command(&self, _cmd: RecorderCommand) -> Result<()> {
        // Nothing is connected to acknowledge the command; caller still persists
        // pause state and marks fail-closed status honestly.
        Ok(())
    }

    fn current_status(&self) -> RecorderStatus {
        RecorderStatus {
            recorder_id: self.id.clone(),
            kind: self.kind,
            worker_id: None,
            state: RecorderRunState::Disconnected,
            last_heartbeat_at: None,
            healthy: false,
            detail: self.reason.clone(),
            last_error: None,
        }
    }
}

/// Confirmation payload returned by Lane 4 (Storage & Trace) for a deletion request.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lane4DeletionResult {
    pub status: DeletionStatus,
    pub lane4_ref: Option<String>,
    pub confirmed_by: Option<String>,
    pub error_message: Option<String>,
}

/// Contract for Lane 4 (Storage & Trace).
pub trait StorageHistoryAdapter: Send + Sync {
    fn is_connected(&self) -> bool;
    fn status_detail(&self) -> String;
    fn fetch_sessions(&self, worker_id: &str) -> Result<Vec<RecordingSession>>;
    fn submit_deletion(&self, req: &DeletionRequest) -> Result<Lane4DeletionResult>;
}

/// Honest default adapter when Lane 4 storage APIs are not configured.
/// Never fabricates recordings and never reports deletion as completed.
pub struct UnconfiguredStorageAdapter;

impl StorageHistoryAdapter for UnconfiguredStorageAdapter {
    fn is_connected(&self) -> bool {
        false
    }

    fn status_detail(&self) -> String {
        "Lane 4 storage/trace service is not configured. Only locally reported sessions (if any) are shown; deletion requests remain in Requested status until Lane 4 confirms.".to_string()
    }

    fn fetch_sessions(&self, _worker_id: &str) -> Result<Vec<RecordingSession>> {
        Ok(Vec::new())
    }

    fn submit_deletion(&self, _req: &DeletionRequest) -> Result<Lane4DeletionResult> {
        Ok(Lane4DeletionResult {
            status: DeletionStatus::Requested,
            lane4_ref: None,
            confirmed_by: None,
            error_message: None,
        })
    }
}
