/** Typed IPC client for DeskVNC Lane 3 (Consent & Worker Management). */
import { mustInvoke, safeListen } from "./tauri";

export type Role = "worker" | "analyst" | "owner" | "reviewer" | "it_admin";
export type ConsentSource = "desktop" | "qr";
export type RecorderRunState = "recording" | "paused" | "stopped" | "disconnected";
export type RecorderKind = "desktop" | "browser";
export type TrayIndicatorState = "recording" | "paused" | "not_recording";
export type DeletionStatus = "requested" | "processing" | "completed" | "failed";
export type SegmentKind = "captured" | "paused" | "excluded";

export interface WorkerProfile {
  id: string;
  email: string;
  displayName: string;
  role: Role;
  jurisdiction: string;
  active: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface AuthSessionInfo {
  worker: WorkerProfile;
  expiresAt: number;
}

export interface LoginResponse {
  token: string;
  session: AuthSessionInfo;
}

export interface MonitoringNotice {
  id: string;
  jurisdiction: string;
  jurisdictionLabel: string;
  version: string;
  title: string;
  body: string;
  contentHash: string;
  requiresLegalReview: boolean;
  legalReviewBanner: string;
  isActive: boolean;
  createdAt: number;
}

export interface ConsentRecord {
  id: string;
  workerId: string;
  noticeId: string;
  jurisdiction: string;
  noticeVersion: string;
  noticeHash: string;
  acknowledgedPostedNotice: boolean;
  typedSignature: string;
  source: ConsentSource;
  qrTokenId: string | null;
  signedAt: number;
  revokedAt: number | null;
}

export interface ConsentStatusSummary {
  valid: boolean;
  jurisdiction: string;
  requiredNoticeId: string;
  requiredNoticeVersion: string;
  latestConsent: ConsentRecord | null;
  reason: string;
}

export interface QrSigningChallenge {
  id: string;
  workerId: string;
  noticeId: string;
  jurisdiction: string;
  noticeVersion: string;
  signingUrl: string;
  usesPublicUrl: boolean;
  warning: string | null;
  expiresAt: number;
}

export interface RecorderStatus {
  recorderId: string;
  kind: RecorderKind;
  workerId: string | null;
  state: RecorderRunState;
  lastHeartbeatAt: number | null;
  healthy: boolean;
  detail: string;
  lastError: string | null;
}

export interface PauseState {
  paused: boolean;
  reason: string | null;
  requestedByWorkerId: string | null;
  pausedAt: number | null;
  resumeAt: number | null;
  durationMinutes: number | null;
  remainingSeconds: number | null;
  updatedAt: number;
}

export interface RecordingPermission {
  allowed: boolean;
  failClosed: boolean;
  reason: string;
  consentValid: boolean;
  paused: boolean;
  controlAvailable: boolean;
  checkedAt: number;
  expiresAt: number;
}

export interface Lane3StatusSnapshot {
  controlAvailable: boolean;
  trayState: TrayIndicatorState;
  trayLabel: string;
  trayReason: string;
  authenticatedWorker: WorkerProfile | null;
  sessionExpiresAt: number | null;
  consent: ConsentStatusSummary | null;
  pause: PauseState;
  permission: RecordingPermission;
  desktopRecorder: RecorderStatus;
  browserRecorder: RecorderStatus;
  lane4Connected: boolean;
  lane4StatusDetail: string;
  unreadNotifications: number;
  publicQrBaseUrl: string | null;
}

export interface RecordingSegment {
  kind: SegmentKind;
  startedAt: number;
  endedAt: number | null;
  label: string | null;
}

export interface RecordingSession {
  id: string;
  workerId: string;
  source: string;
  startedAt: number;
  endedAt: number | null;
  durationSeconds: number;
  status: string;
  segments: RecordingSegment[];
  syncedFromLane4: boolean;
}

export interface DeletionRequest {
  id: string;
  workerId: string;
  scope: string;
  reason: string;
  status: DeletionStatus;
  requestedAt: number;
  updatedAt: number;
  confirmedAt: number | null;
  confirmedBy: string | null;
  lane4Ref: string | null;
  errorMessage: string | null;
}

export interface AuditEvent {
  seq: number;
  id: string;
  actorWorkerId: string | null;
  actorRole: string | null;
  action: string;
  targetType: string;
  targetId: string;
  detailsJson: string;
  createdAt: number;
  prevHash: string;
  entryHash: string;
}

export interface NotificationItem {
  id: string;
  workerId: string | null;
  kind: string;
  title: string;
  message: string;
  readAt: number | null;
  createdAt: number;
}

export interface Lane3Settings {
  publicQrBaseUrl: string | null;
  controlServerUrl: string | null;
  lane4ApiUrl: string | null;
  defaultPauseMinutes: number;
}

export const lane3Api = {
  status: () => mustInvoke<Lane3StatusSnapshot>("lane3_status"),
  register: (input: {
    email: string;
    displayName: string;
    password: string;
    jurisdiction: string;
    role?: Role;
  }) => mustInvoke<LoginResponse>("lane3_register", { input }),
  login: (email: string, password: string) =>
    mustInvoke<LoginResponse>("lane3_login", { email, password }),
  logout: () => mustInvoke<void>("lane3_logout"),
  updateJurisdiction: (jurisdiction: string) =>
    mustInvoke<WorkerProfile>("lane3_update_jurisdiction", { jurisdiction }),
  listNotices: () => mustInvoke<MonitoringNotice[]>("lane3_list_notices"),
  publishNotice: (input: {
    jurisdiction: string;
    version: string;
    title: string;
    body: string;
    requiresLegalReview: boolean;
  }) => mustInvoke<MonitoringNotice>("lane3_publish_notice", { input }),
  getConsents: (workerId?: string) =>
    mustInvoke<ConsentRecord[]>("lane3_get_consents", { workerId: workerId ?? null }),
  signNotice: (noticeId: string, acknowledgedPostedNotice: boolean, typedSignature: string) =>
    mustInvoke<ConsentRecord>("lane3_sign_notice", {
      noticeId,
      acknowledgedPostedNotice,
      typedSignature,
    }),
  revokeConsent: (consentId: string) =>
    mustInvoke<void>("lane3_revoke_consent", { consentId }),
  createQr: (noticeId: string) =>
    mustInvoke<QrSigningChallenge>("lane3_create_qr", { noticeId }),
  pause: (reason?: string, durationMinutes?: number) =>
    mustInvoke<PauseState>("lane3_pause", {
      reason: reason ?? null,
      durationMinutes: durationMinutes ?? null,
    }),
  resume: () => mustInvoke<RecordingPermission>("lane3_resume"),
  getRecordings: (workerId?: string) =>
    mustInvoke<RecordingSession[]>("lane3_get_recordings", { workerId: workerId ?? null }),
  listDeletions: (workerId?: string) =>
    mustInvoke<DeletionRequest[]>("lane3_list_deletions", { workerId: workerId ?? null }),
  requestDeletion: (scope: string, reason: string) =>
    mustInvoke<DeletionRequest>("lane3_request_deletion", { scope, reason }),
  listNotifications: () => mustInvoke<NotificationItem[]>("lane3_list_notifications"),
  markNotificationRead: (id: string) =>
    mustInvoke<void>("lane3_mark_notification_read", { id }),
  getAudit: (limit = 100) => mustInvoke<AuditEvent[]>("lane3_get_audit", { limit }),
  verifyAuditChain: () => mustInvoke<boolean>("lane3_verify_audit_chain"),
  getSettings: () => mustInvoke<Lane3Settings>("lane3_get_settings"),
  saveSettings: (settings: Lane3Settings) =>
    mustInvoke<Lane3Settings>("lane3_save_settings", { settings }),
  onState: (cb: (snap: Lane3StatusSnapshot) => void) =>
    safeListen<Lane3StatusSnapshot>("lane3://state", cb),
  onTrayOpen: (cb: () => void) => safeListen("tray://lane3", cb),
};

export function formatTimestamp(unixSecs: number | null | undefined): string {
  if (!unixSecs) return "—";
  return new Date(unixSecs * 1000).toLocaleString();
}

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

export function roleLabel(role: Role): string {
  switch (role) {
    case "worker": return "Worker";
    case "analyst": return "Analyst";
    case "owner": return "Owner";
    case "reviewer": return "Reviewer";
    case "it_admin": return "IT Administrator";
  }
}

export function isPrivilegedRole(role: Role | undefined): boolean {
  return role === "owner" || role === "reviewer" || role === "it_admin";
}

export function canManageConfig(role: Role | undefined): boolean {
  return role === "owner" || role === "it_admin";
}
