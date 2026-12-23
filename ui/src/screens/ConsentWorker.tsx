/**
 * DeskVNC Lane 3 — Consent & Worker Management workspace.
 *
 * Fully integrated inside DeskVNC's native window using DeskVNC's design
 * tokens, sidebar rhythm, and IPC conventions. All state is backed by
 * `lane3_core` SQLite + Argon2id auth + fail-closed pause/consent controller.
 */
import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import {
  canManageConfig,
  formatDuration,
  formatTimestamp,
  isPrivilegedRole,
  lane3Api,
  roleLabel,
  type AuditEvent,
  type ConsentRecord,
  type DeletionRequest,
  type DeletionStatus,
  type Lane3Settings,
  type Lane3StatusSnapshot,
  type MonitoringNotice,
  type NotificationItem,
  type QrSigningChallenge,
  type RecordingSession,
  type Role,
  type TrayIndicatorState,
} from "../lib/lane3";
import { qrSvgData } from "../lib/qr";
import { classNames } from "../lib/util";
import { Select } from "../components/primitives";
import { IconAlert, IconCheck, IconClock, IconLock, IconX } from "../components/icons";

type Section =
  | "dashboard"
  | "consent"
  | "profile"
  | "recordings"
  | "privacy"
  | "notifications"
  | "settings";

const NAV_ITEMS: { id: Section; label: string }[] = [
  { id: "dashboard", label: "Dashboard" },
  { id: "consent", label: "Consent Management" },
  { id: "profile", label: "Worker Profile" },
  { id: "recordings", label: "My Recordings" },
  { id: "privacy", label: "Privacy Controls" },
  { id: "notifications", label: "Notifications" },
  { id: "settings", label: "Settings" },
];

const JURISDICTIONS: { code: string; label: string }[] = [
  { code: "IN-TN", label: "India — Tamil Nadu (IN-TN)" },
  { code: "NY", label: "United States — New York" },
  { code: "CT", label: "United States — Connecticut" },
  { code: "DE", label: "United States — Delaware" },
  { code: "CA", label: "United States — California" },
];

export function ConsentWorker({ onBack }: { onBack: () => void }): ReactNode {
  const [section, setSection] = useState<Section>("dashboard");
  const [snap, setSnap] = useState<Lane3StatusSnapshot | null>(null);
  const [notices, setNotices] = useState<MonitoringNotice[]>([]);
  const [consents, setConsents] = useState<ConsentRecord[]>([]);
  const [recordings, setRecordings] = useState<RecordingSession[]>([]);
  const [deletions, setDeletions] = useState<DeletionRequest[]>([]);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [settings, setSettings] = useState<Lane3Settings>({
    publicQrBaseUrl: null,
    controlServerUrl: null,
    lane4ApiUrl: null,
    defaultPauseMinutes: 20,
  });
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  const worker = snap?.authenticatedWorker ?? null;

  const refreshAll = useCallback(async () => {
    try {
      const [s, n, notif, cfg] = await Promise.all([
        lane3Api.status(),
        lane3Api.listNotices(),
        lane3Api.listNotifications(),
        lane3Api.getSettings(),
      ]);
      setSnap(s);
      setNotices(n);
      setNotifications(notif);
      setSettings(cfg);
      if (s.authenticatedWorker) {
        const [c, r, d] = await Promise.all([
          lane3Api.getConsents(),
          lane3Api.getRecordings(),
          lane3Api.listDeletions(),
        ]);
        setConsents(c);
        setRecordings(r);
        setDeletions(d);
        if (isPrivilegedRole(s.authenticatedWorker.role)) {
          try {
            setAudit(await lane3Api.getAudit(100));
          } catch {
            setAudit([]);
          }
        } else {
          setAudit([]);
        }
      } else {
        setConsents([]);
        setRecordings([]);
        setDeletions([]);
        setAudit([]);
      }
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    void lane3Api.onState(() => {
      if (!cancelled) void refreshAll();
    }).then((fn) => {
      if (cancelled) fn();
      else unlisten = fn;
    });
    const timer = window.setInterval(() => void refreshAll(), 15_000);
    return () => {
      cancelled = true;
      unlisten?.();
      window.clearInterval(timer);
    };
  }, [refreshAll]);

  const flash = useCallback((msg: string) => {
    setBannerMsg(msg);
    setError(null);
    window.setTimeout(() => {
      setBannerMsg((cur) => (cur === msg ? null : cur));
    }, 5000);
  }, []);

  const handleAction = useCallback(
    async <T,>(fn: () => Promise<T>, okMsg?: string): Promise<T | undefined> => {
      try {
        setError(null);
        const result = await fn();
        if (okMsg) flash(okMsg);
        await refreshAll();
        return result;
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
        return undefined;
      }
    },
    [flash, refreshAll],
  );

  return (
    <div className="flex h-full min-h-0 flex-1 bg-canvas text-primary">
      {/* Left navigation matching DeskVNC Sidebar aesthetics */}
      <nav
        aria-label="Consent and Worker sections"
        className="flex w-60 shrink-0 flex-col gap-1 border-r border-subtle bg-surface/60 px-2.5 py-3"
      >
        <div className="mb-2 flex items-center justify-between px-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-primary">
            <IconLock size={16} className="text-accent" />
            <span>Consent &amp; Worker</span>
          </div>
          <button
            type="button"
            onClick={onBack}
            className="rounded-sm px-2 py-0.5 text-xs text-secondary hover:bg-inset hover:text-primary"
            title="Back to Hosts Library"
          >
            Back
          </button>
        </div>

        {/* Live tray/recorder status pill */}
        {snap ? <StatusPill state={snap.trayState} label={snap.trayLabel} reason={snap.trayReason} /> : null}

        <div className="mt-2 flex flex-col gap-0.5">
          {NAV_ITEMS.map((item) => {
            const active = section === item.id;
            const badge =
              item.id === "notifications" && snap && snap.unreadNotifications > 0
                ? snap.unreadNotifications
                : item.id === "consent" && snap?.authenticatedWorker && !snap.consent?.valid
                  ? "!"
                  : null;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => setSection(item.id)}
                className={classNames(
                  "flex w-full items-center justify-between rounded-sm px-2.5 py-1.5 text-left text-sm",
                  active
                    ? "bg-accent/15 font-medium text-primary"
                    : "text-secondary hover:bg-inset hover:text-primary",
                )}
              >
                <span>{item.label}</span>
                {badge !== null ? (
                  <span
                    className={classNames(
                      "rounded-full px-1.5 py-0.5 text-2xs font-semibold",
                      badge === "!"
                        ? "bg-[var(--warning-subtle)] text-[var(--warning)]"
                        : "bg-accent text-[var(--accent-fg)]",
                    )}
                  >
                    {badge}
                  </span>
                ) : null}
              </button>
            );
          })}
        </div>

        <div className="mt-auto border-t border-subtle px-2 pt-2 text-2xs text-tertiary">
          {worker ? (
            <div className="truncate">
              <div className="font-medium text-secondary">{worker.displayName}</div>
              <div>{roleLabel(worker.role)} · {worker.jurisdiction}</div>
            </div>
          ) : (
            <div>Not signed in (fail-closed)</div>
          )}
        </div>
      </nav>

      {/* Main content area */}
      <main className="min-w-0 flex-1 overflow-y-auto px-6 py-5">
        {error ? (
          <div
            role="alert"
            className="mb-4 flex items-start gap-2 rounded-sm border border-[var(--danger)]/40 bg-[var(--danger-subtle)] px-3 py-2 text-sm text-[var(--danger)]"
          >
            <IconAlert size={16} className="mt-0.5 shrink-0" />
            <span className="flex-1">{error}</span>
            <button type="button" onClick={() => setError(null)} aria-label="Dismiss error">
              <IconX size={14} />
            </button>
          </div>
        ) : null}

        {bannerMsg ? (
          <div
            role="status"
            className="mb-4 flex items-center gap-2 rounded-sm border border-[var(--success)]/40 bg-[var(--success-subtle)] px-3 py-2 text-sm text-[var(--success)]"
          >
            <IconCheck size={16} className="shrink-0" />
            <span>{bannerMsg}</span>
          </div>
        ) : null}

        {loading && !snap ? (
          <div className="py-12 text-center text-sm text-tertiary">Loading Lane 3 status…</div>
        ) : null}

        {snap && section === "dashboard" ? (
          <DashboardSection
            snap={snap}
            consents={consents}
            recordings={recordings}
            deletions={deletions}
            notifications={notifications}
            onNavigate={setSection}
            onPause={(mins) => void handleAction(() => lane3Api.pause("Paused from dashboard", mins), `Recording paused for ${mins} min.`)}
            onResume={() => void handleAction(() => lane3Api.resume(), "Recording permitted to resume.")}
          />
        ) : null}

        {snap && section === "consent" ? (
          <ConsentSection
            snap={snap}
            notices={notices}
            consents={consents}
            onNavigate={setSection}
            onSign={(noticeId, ack, sig) =>
              handleAction(() => lane3Api.signNotice(noticeId, ack, sig), "Monitoring notice signed and recorded.")
            }
            onRevoke={(consentId) =>
              handleAction(() => lane3Api.revokeConsent(consentId), "Consent revoked; recording stopped.")
            }
            onCreateQr={(noticeId) => handleAction(() => lane3Api.createQr(noticeId))}
          />
        ) : null}

        {snap && section === "profile" ? (
          <ProfileSection
            snap={snap}
            onRegister={(input) =>
              handleAction(() => lane3Api.register(input), "Worker account created and signed in.")
            }
            onLogin={(email, password) =>
              handleAction(() => lane3Api.login(email, password), "Signed in.")
            }
            onLogout={() =>
              handleAction(() => lane3Api.logout(), "Signed out; recording stopped (fail-closed).")
            }
            onUpdateJurisdiction={(jur) =>
              handleAction(() => lane3Api.updateJurisdiction(jur), `Jurisdiction updated to ${jur}.`)
            }
          />
        ) : null}

        {snap && section === "recordings" ? (
          <RecordingsSection snap={snap} recordings={recordings} onNavigate={setSection} />
        ) : null}

        {snap && section === "privacy" ? (
          <PrivacySection
            snap={snap}
            deletions={deletions}
            defaultPauseMinutes={settings.defaultPauseMinutes}
            onNavigate={setSection}
            onPause={(reason, mins) =>
              handleAction(() => lane3Api.pause(reason, mins), `Recording paused (${mins} min).`)
            }
            onResume={() =>
              handleAction(() => lane3Api.resume(), "Consent verified; recorders permitted to resume.")
            }
            onRequestDeletion={(scope, reason) =>
              handleAction(
                () => lane3Api.requestDeletion(scope, reason),
                "Deletion request submitted (status: Requested — awaiting Lane 4 confirmation).",
              )
            }
          />
        ) : null}

        {snap && section === "notifications" ? (
          <NotificationsSection
            notifications={notifications}
            onMarkRead={(id) => void handleAction(() => lane3Api.markNotificationRead(id))}
          />
        ) : null}

        {snap && section === "settings" ? (
          <SettingsSection
            snap={snap}
            settings={settings}
            notices={notices}
            audit={audit}
            chainValid={chainValid}
            onSaveSettings={(next) =>
              handleAction(() => lane3Api.saveSettings(next), "Lane 3 settings saved.")
            }
            onPublishNotice={(input) =>
              handleAction(() => lane3Api.publishNotice(input), "New notice version published; workers must re-sign.")
            }
            onVerifyChain={async () => {
              const ok = await handleAction(() => lane3Api.verifyAuditChain());
              if (ok !== undefined) setChainValid(ok);
            }}
          />
        ) : null}
      </main>
    </div>
  );
}

// --------------------------------------------------------------- Shared UI

function StatusPill({
  state,
  label,
  reason,
}: {
  state: TrayIndicatorState;
  label: string;
  reason: string;
}): ReactNode {
  const dotClass =
    state === "recording"
      ? "bg-[#dc352f]"
      : state === "paused"
        ? "bg-[#e3a13c]"
        : "bg-[#878e9b]";
  return (
    <div className="mx-1 rounded-sm border border-subtle bg-inset/70 px-2.5 py-2">
      <div className="flex items-center gap-2 text-xs font-semibold text-primary">
        <span className={classNames("inline-block h-2.5 w-2.5 rounded-full", dotClass)} />
        <span>{label}</span>
      </div>
      <div className="mt-0.5 text-2xs leading-snug text-secondary">{reason}</div>
    </div>
  );
}

function Card({ title, children, className }: { title?: string; children: ReactNode; className?: string }): ReactNode {
  return (
    <section className={classNames("rounded-sm border border-subtle bg-surface p-4", className)}>
      {title ? <h2 className="mb-3 text-sm font-semibold text-primary">{title}</h2> : null}
      {children}
    </section>
  );
}

function PageHeader({ title, subtitle }: { title: string; subtitle: string }): ReactNode {
  return (
    <header className="mb-5">
      <h1 className="text-xl font-semibold text-primary">{title}</h1>
      <p className="mt-1 text-sm text-secondary">{subtitle}</p>
    </header>
  );
}

function RecorderBadge({ state }: { state: string }): ReactNode {
  const cls =
    state === "recording"
      ? "bg-[var(--danger-subtle)] text-[var(--danger)]"
      : state === "paused"
        ? "bg-[var(--warning-subtle)] text-[var(--warning)]"
        : "bg-inset text-secondary";
  return <span className={classNames("rounded-full px-2 py-0.5 text-2xs font-semibold uppercase", cls)}>{state}</span>;
}

function DeletionBadge({ status }: { status: DeletionStatus }): ReactNode {
  const cls =
    status === "completed"
      ? "bg-[var(--success-subtle)] text-[var(--success)]"
      : status === "failed"
        ? "bg-[var(--danger-subtle)] text-[var(--danger)]"
        : status === "processing"
          ? "bg-[var(--warning-subtle)] text-[var(--warning)]"
          : "bg-inset text-secondary";
  return <span className={classNames("rounded-full px-2 py-0.5 text-2xs font-semibold uppercase", cls)}>{status}</span>;
}

// ---------------------------------------------------------------- Dashboard

function DashboardSection({
  snap,
  consents,
  recordings,
  deletions,
  notifications,
  onNavigate,
  onPause,
  onResume,
}: {
  snap: Lane3StatusSnapshot;
  consents: ConsentRecord[];
  recordings: RecordingSession[];
  deletions: DeletionRequest[];
  notifications: NotificationItem[];
  onNavigate: (s: Section) => void;
  onPause: (mins: number) => void;
  onResume: () => void;
}): ReactNode {
  const worker = snap.authenticatedWorker;
  return (
    <div>
      <PageHeader
        title="Worker Dashboard"
        subtitle="Consent status, actual recorder activity, unified pause controls, and privacy requests."
      />

      {!worker ? (
        <Card title="Sign in required (fail-closed)" className="mb-4">
          <p className="mb-3 text-sm text-secondary">
            Recording stays blocked until a worker is signed in and has signed the active monitoring notice.
          </p>
          <button
            type="button"
            onClick={() => onNavigate("profile")}
            className="rounded-sm bg-accent px-3 py-1.5 text-sm font-medium text-[var(--accent-fg)]"
          >
            Go to Worker Sign-In &amp; Enrolment
          </button>
        </Card>
      ) : null}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Card title="Recorder Status">
          <div className="flex items-center justify-between">
            <span className="text-lg font-semibold">{snap.trayLabel}</span>
            <RecorderBadge state={snap.trayState} />
          </div>
          <p className="mt-1 text-xs text-secondary">{snap.trayReason}</p>
          <div className="mt-3 space-y-1 text-xs text-secondary">
            <div className="flex justify-between">
              <span>Desktop (Lane 1)</span>
              <RecorderBadge state={snap.desktopRecorder.state} />
            </div>
            <div className="flex justify-between">
              <span>Browser (Lane 2)</span>
              <RecorderBadge state={snap.browserRecorder.state} />
            </div>
          </div>
        </Card>

        <Card title="Consent Status">
          <div className="text-lg font-semibold">
            {snap.consent?.valid ? (
              <span className="text-[var(--success)]">Valid consent</span>
            ) : (
              <span className="text-[var(--warning)]">Action required</span>
            )}
          </div>
          <p className="mt-1 text-xs text-secondary">
            {snap.consent?.reason ?? "Sign in to check your jurisdiction's monitoring notice."}
          </p>
          <button
            type="button"
            onClick={() => onNavigate("consent")}
            className="mt-3 rounded-sm border border-subtle px-2.5 py-1 text-xs font-medium text-primary hover:bg-inset"
          >
            Open Consent Management
          </button>
        </Card>

        <Card title="Unified Pause Control">
          <div className="flex items-center gap-2 text-lg font-semibold">
            <IconClock size={18} className="text-tertiary" />
            <span>{snap.pause.paused ? "Paused" : "Ready"}</span>
          </div>
          <p className="mt-1 text-xs text-secondary">
            {snap.pause.paused
              ? snap.pause.remainingSeconds
                ? `Remaining: ${formatDuration(snap.pause.remainingSeconds)}`
                : "Paused until resumed"
              : "Stops both desktop & browser recorders together."}
          </p>
          <div className="mt-3 flex gap-2">
            {!snap.pause.paused ? (
              <button
                type="button"
                onClick={() => onPause(20)}
                className="rounded-sm bg-[var(--warning)] px-2.5 py-1 text-xs font-semibold text-white"
              >
                Pause 20 min
              </button>
            ) : (
              <button
                type="button"
                disabled={!snap.consent?.valid}
                onClick={onResume}
                className="rounded-sm bg-accent px-2.5 py-1 text-xs font-semibold text-[var(--accent-fg)] disabled:opacity-40"
              >
                Resume
              </button>
            )}
          </div>
        </Card>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3">
        <Card title="Signed Notices">
          <div className="text-2xl font-semibold">{consents.filter((c) => !c.revokedAt).length}</div>
          <p className="text-xs text-tertiary">Active acknowledgements recorded</p>
        </Card>
        <Card title="Recorded Sessions">
          <div className="text-2xl font-semibold">{recordings.length}</div>
          <p className="text-xs text-tertiary">
            {snap.lane4Connected ? "Synced with Lane 4 storage" : "Lane 4 storage not connected (real data only)"}
          </p>
        </Card>
        <Card title="Deletion Requests">
          <div className="text-2xl font-semibold">{deletions.length}</div>
          <p className="text-xs text-tertiary">
            {deletions.filter((d) => d.status === "requested").length} awaiting confirmation
          </p>
        </Card>
      </div>

      <Card title="Recent Notifications" className="mt-4">
        {notifications.length === 0 ? (
          <p className="text-sm text-tertiary">No notifications yet.</p>
        ) : (
          <ul className="divide-y divide-subtle text-sm">
            {notifications.slice(0, 5).map((n) => (
              <li key={n.id} className="flex items-start justify-between gap-4 py-2">
                <div>
                  <div className="font-medium text-primary">{n.title}</div>
                  <div className="text-xs text-secondary">{n.message}</div>
                </div>
                <span className="shrink-0 text-2xs text-tertiary">{formatTimestamp(n.createdAt)}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

// ------------------------------------------------------- Consent Management

function ConsentSection({
  snap,
  notices,
  consents,
  onNavigate,
  onSign,
  onRevoke,
  onCreateQr,
}: {
  snap: Lane3StatusSnapshot;
  notices: MonitoringNotice[];
  consents: ConsentRecord[];
  onNavigate: (s: Section) => void;
  onSign: (noticeId: string, ack: boolean, sig: string) => Promise<ConsentRecord | undefined>;
  onRevoke: (consentId: string) => Promise<void | undefined>;
  onCreateQr: (noticeId: string) => Promise<QrSigningChallenge | undefined>;
}): ReactNode {
  const worker = snap.authenticatedWorker;
  const activeNotices = useMemo(() => notices.filter((n) => n.isActive), [notices]);
  const [selectedJur, setSelectedJur] = useState(worker?.jurisdiction ?? "IN-TN");
  const [ackChecked, setAckChecked] = useState(false);
  const [typedSig, setTypedSig] = useState("");
  const [qrChallenge, setQrChallenge] = useState<QrSigningChallenge | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (worker?.jurisdiction) setSelectedJur(worker.jurisdiction);
    setQrChallenge(null);
    setConfirmRevokeId(null);
  }, [worker?.id, worker?.jurisdiction]);

  const currentNotice = activeNotices.find((n) => n.jurisdiction === selectedJur) ?? activeNotices[0];
  const qrSvg = useMemo(
    () => (qrChallenge ? qrSvgData(qrChallenge.signingUrl, 220) : ""),
    [qrChallenge],
  );

  const handleSignSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!currentNotice) return;
    setSubmitting(true);
    const res = await onSign(currentNotice.id, ackChecked, typedSig);
    setSubmitting(false);
    if (res) {
      setAckChecked(false);
      setTypedSig("");
    }
  };

  return (
    <div>
      <PageHeader
        title="Consent Management"
        subtitle="Review versioned monitoring notices (IN-TN, NY, CT, DE, CA), acknowledge posted notices, and sign electronically or via mobile QR."
      />

      <Card className="mb-4">
        <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
          <div>
            <label htmlFor="jur-select" className="mb-1 block text-xs font-medium text-secondary">
              Notice Jurisdiction
            </label>
            <Select
              id="jur-select"
              value={selectedJur}
              onChange={(e) => {
                setSelectedJur(e.target.value);
                setAckChecked(false);
              }}
              wrapperClassName="w-72"
            >
              {activeNotices.map((n) => (
                <option key={n.id} value={n.jurisdiction}>
                  {n.jurisdictionLabel} — v{n.version}
                </option>
              ))}
            </Select>
          </div>

          {worker && currentNotice ? (
            <button
              type="button"
              onClick={async () => {
                const ch = await onCreateQr(currentNotice.id);
                if (ch) setQrChallenge(ch);
              }}
              className="rounded-sm border border-subtle bg-inset px-3 py-1.5 text-sm font-medium text-primary hover:border-strong"
            >
              Generate Mobile QR Code
            </button>
          ) : null}
        </div>

        {currentNotice ? (
          <>
            {currentNotice.requiresLegalReview ? (
              <div className="mb-3 flex items-start gap-2 rounded-sm border border-[var(--warning)]/40 bg-[var(--warning-subtle)] px-3 py-2 text-xs text-[var(--warning)]">
                <IconAlert size={14} className="mt-0.5 shrink-0" />
                <span>{currentNotice.legalReviewBanner}</span>
              </div>
            ) : null}

            <h3 className="text-base font-semibold text-primary">{currentNotice.title}</h3>
            <p className="mt-0.5 text-xs text-tertiary">
              Version: {currentNotice.version} · SHA-256: <code className="font-mono">{currentNotice.contentHash.slice(0, 16)}…</code>
            </p>
            <div className="mt-3 max-h-72 overflow-y-auto whitespace-pre-wrap rounded-sm border border-subtle bg-inset/60 p-4 text-sm leading-relaxed text-primary">
              {currentNotice.body}
            </div>

            {!worker ? (
              <div className="mt-4 flex items-center justify-between rounded-sm border border-subtle bg-inset/40 p-3 text-sm">
                <span className="text-secondary">Sign in as a worker to sign and record consent.</span>
                <button
                  type="button"
                  onClick={() => onNavigate("profile")}
                  className="rounded-sm bg-accent px-3 py-1 text-xs font-medium text-[var(--accent-fg)]"
                >
                  Sign In
                </button>
              </div>
            ) : (
              <form onSubmit={(e) => void handleSignSubmit(e)} className="mt-4 space-y-3 border-t border-subtle pt-4">
                <label className="flex items-start gap-2 text-sm text-primary">
                  <input
                    type="checkbox"
                    checked={ackChecked}
                    onChange={(e) => setAckChecked(e.target.checked)}
                    className="mt-1"
                  />
                  <span>
                    I confirm that I have reviewed this notice ({currentNotice.jurisdiction}, v{currentNotice.version})
                    and have seen the posted workplace monitoring notice.
                  </span>
                </label>

                <div className="max-w-md">
                  <label htmlFor="typed-sig" className="mb-1 block text-xs font-medium text-secondary">
                    Typed full name (electronic signature)
                  </label>
                  <input
                    id="typed-sig"
                    type="text"
                    className="field w-full"
                    placeholder={worker.displayName}
                    value={typedSig}
                    onChange={(e) => setTypedSig(e.target.value)}
                    required
                  />
                </div>

                <button
                  type="submit"
                  disabled={!ackChecked || typedSig.trim().length < 2 || submitting}
                  className="rounded-sm bg-accent px-4 py-1.5 text-sm font-medium text-[var(--accent-fg)] disabled:opacity-40"
                >
                  {submitting ? "Recording…" : "Sign & Acknowledge Notice"}
                </button>
              </form>
            )}
          </>
        ) : null}
      </Card>

      {qrChallenge ? (
        <Card title="Mobile QR Notice Signing" className="mb-4">
          <div className="flex flex-wrap items-start gap-5">
            <div
              className="rounded-sm border border-subtle bg-white p-2"
              aria-label="QR code for monitoring notice signing"
              dangerouslySetInnerHTML={{ __html: qrSvg }}
            />
            <div className="min-w-0 flex-1 space-y-2 text-sm">
              <div className="font-semibold text-primary">
                {qrChallenge.jurisdiction} · v{qrChallenge.noticeVersion}
              </div>
              <div className="text-xs text-secondary">
                Worker ID: <code className="font-mono">{qrChallenge.workerId}</code> · Expires:{" "}
                {formatTimestamp(qrChallenge.expiresAt)}
              </div>
              {qrChallenge.warning ? (
                <div className="rounded-sm border border-[var(--warning)]/40 bg-[var(--warning-subtle)] px-3 py-2 text-xs text-[var(--warning)]">
                  {qrChallenge.warning}
                </div>
              ) : (
                <p className="text-xs text-[var(--success)]">
                  Scan with a phone camera to review and sign on the configured HTTPS signing service.
                </p>
              )}
              <div className="break-all rounded-sm bg-inset p-2 font-mono text-2xs text-secondary">
                {qrChallenge.signingUrl}
              </div>
              <button
                type="button"
                onClick={() => setQrChallenge(null)}
                className="rounded-sm border border-subtle px-3 py-1 text-xs text-secondary hover:bg-inset"
              >
                Close QR
              </button>
            </div>
          </div>
        </Card>
      ) : null}

      <Card title="Signed Notice History">
        {consents.length === 0 ? (
          <p className="text-sm text-tertiary">No signed notices recorded yet for this worker.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-subtle text-tertiary">
                <tr>
                  <th className="py-2 pr-3">Jurisdiction</th>
                  <th className="py-2 pr-3">Version</th>
                  <th className="py-2 pr-3">Signature</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Signed At</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-subtle">
                {consents.map((c) => (
                  <tr key={c.id}>
                    <td className="py-2 pr-3 font-medium">{c.jurisdiction}</td>
                    <td className="py-2 pr-3">{c.noticeVersion}</td>
                    <td className="py-2 pr-3">{c.typedSignature}</td>
                    <td className="py-2 pr-3 uppercase">{c.source}</td>
                    <td className="py-2 pr-3">{formatTimestamp(c.signedAt)}</td>
                    <td className="py-2 pr-3">
                      {c.revokedAt ? (
                        <span className="text-[var(--danger)]">Revoked</span>
                      ) : (
                        <span className="text-[var(--success)]">Active</span>
                      )}
                    </td>
                    <td className="py-2">
                      {!c.revokedAt ? (
                        confirmRevokeId === c.id ? (
                          <span className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={async () => {
                                await onRevoke(c.id);
                                setConfirmRevokeId(null);
                              }}
                              className="font-semibold text-[var(--danger)] hover:underline"
                            >
                              Confirm revoke
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmRevokeId(null)}
                              className="text-tertiary hover:text-primary"
                            >
                              Cancel
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(c.id)}
                            className="text-[var(--danger)] hover:underline"
                          >
                            Revoke
                          </button>
                        )
                      ) : (
                        <span className="text-tertiary">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

// ----------------------------------------------------------- Worker Profile

function ProfileSection({
  snap,
  onRegister,
  onLogin,
  onLogout,
  onUpdateJurisdiction,
}: {
  snap: Lane3StatusSnapshot;
  onRegister: (input: {
    email: string;
    displayName: string;
    password: string;
    jurisdiction: string;
    role: Role;
  }) => Promise<unknown>;
  onLogin: (email: string, password: string) => Promise<unknown>;
  onLogout: () => Promise<unknown>;
  onUpdateJurisdiction: (jur: string) => Promise<unknown>;
}): ReactNode {
  const worker = snap.authenticatedWorker;
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [jurisdiction, setJurisdiction] = useState("IN-TN");
  const [role, setRole] = useState<Role>("worker");

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (mode === "login") {
      await onLogin(email, password);
    } else {
      await onRegister({ email, displayName, password, jurisdiction, role });
    }
    setPassword("");
  };

  if (worker) {
    return (
      <div>
        <PageHeader
          title="Worker Profile"
          subtitle="Authenticated session, role, unique worker ID, and monitoring jurisdiction."
        />
        <Card title="Active Worker Account" className="max-w-xl">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-4">
              <dt className="text-tertiary">Display Name</dt>
              <dd className="font-medium text-primary">{worker.displayName}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-tertiary">Email</dt>
              <dd className="text-primary">{worker.email}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-tertiary">Worker ID</dt>
              <dd className="font-mono text-xs text-secondary">{worker.id}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-tertiary">Role</dt>
              <dd className="text-primary">{roleLabel(worker.role)}</dd>
            </div>
            <div className="flex items-center justify-between gap-4">
              <dt className="text-tertiary">Jurisdiction</dt>
              <dd>
                <Select
                  value={worker.jurisdiction}
                  onChange={(e) => void onUpdateJurisdiction(e.target.value)}
                  wrapperClassName="w-60"
                >
                  {JURISDICTIONS.map((j) => (
                    <option key={j.code} value={j.code}>{j.label}</option>
                  ))}
                </Select>
              </dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-tertiary">Consent Status</dt>
              <dd className={snap.consent?.valid ? "text-[var(--success)]" : "text-[var(--warning)]"}>
                {snap.consent?.valid ? "Valid" : "Required"}
              </dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-tertiary">Session Expires</dt>
              <dd className="text-secondary">{formatTimestamp(snap.sessionExpiresAt)}</dd>
            </div>
          </dl>
          <div className="mt-5 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={() => void onLogout()}
              className="rounded-sm border border-[var(--danger)]/40 px-3 py-1.5 text-sm font-medium text-[var(--danger)] hover:bg-[var(--danger-subtle)]"
            >
              Sign Out (Stops Recording)
            </button>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="Worker Sign-In & Enrolment"
        subtitle="Passwords are hashed with Argon2id. No hardcoded or default credentials exist."
      />
      <Card className="max-w-md">
        <div className="mb-4 flex gap-2 border-b border-subtle pb-2">
          <button
            type="button"
            onClick={() => setMode("login")}
            className={classNames(
              "rounded-sm px-3 py-1 text-sm font-medium",
              mode === "login" ? "bg-accent/15 text-accent" : "text-secondary hover:bg-inset",
            )}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => setMode("register")}
            className={classNames(
              "rounded-sm px-3 py-1 text-sm font-medium",
              mode === "register" ? "bg-accent/15 text-accent" : "text-secondary hover:bg-inset",
            )}
          >
            Register Worker
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3">
          {mode === "register" ? (
            <div>
              <label htmlFor="w-name" className="mb-1 block text-xs font-medium text-secondary">Full Name</label>
              <input
                id="w-name"
                className="field w-full"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
              />
            </div>
          ) : null}
          <div>
            <label htmlFor="w-email" className="mb-1 block text-xs font-medium text-secondary">Email</label>
            <input
              id="w-email"
              type="email"
              className="field w-full"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </div>
          <div>
            <label htmlFor="w-pass" className="mb-1 block text-xs font-medium text-secondary">
              Password {mode === "register" ? "(min 8 characters)" : ""}
            </label>
            <input
              id="w-pass"
              type="password"
              className="field w-full"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          {mode === "register" ? (
            <>
              <div>
                <label htmlFor="w-jur" className="mb-1 block text-xs font-medium text-secondary">Notice Jurisdiction</label>
                <Select id="w-jur" value={jurisdiction} onChange={(e) => setJurisdiction(e.target.value)}>
                  {JURISDICTIONS.map((j) => (
                    <option key={j.code} value={j.code}>{j.label}</option>
                  ))}
                </Select>
              </div>
              <div>
                <label htmlFor="w-role" className="mb-1 block text-xs font-medium text-secondary">Role</label>
                <Select id="w-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
                  <option value="worker">Worker</option>
                  <option value="analyst">Analyst</option>
                  <option value="reviewer">Reviewer</option>
                  <option value="owner">Owner</option>
                  <option value="it_admin">IT Administrator</option>
                </Select>
              </div>
            </>
          ) : null}
          <button
            type="submit"
            className="w-full rounded-sm bg-accent py-2 text-sm font-medium text-[var(--accent-fg)]"
          >
            {mode === "login" ? "Sign In" : "Create Account & Sign In"}
          </button>
        </form>
      </Card>
    </div>
  );
}

// ------------------------------------------------------------ My Recordings

function RecordingsSection({
  snap,
  recordings,
  onNavigate,
}: {
  snap: Lane3StatusSnapshot;
  recordings: RecordingSession[];
  onNavigate: (s: Section) => void;
}): ReactNode {
  return (
    <div>
      <PageHeader
        title="My Recordings"
        subtitle="Personal recording history with captured, paused, and excluded periods."
      />

      {!snap.lane4Connected ? (
        <div className="mb-4 rounded-sm border border-[var(--warning)]/40 bg-[var(--warning-subtle)] px-3 py-2 text-xs text-[var(--warning)]">
          {snap.lane4StatusDetail}
        </div>
      ) : null}

      {!snap.authenticatedWorker ? (
        <Card>
          <p className="mb-2 text-sm text-secondary">Sign in to view your personal recording history.</p>
          <button
            type="button"
            onClick={() => onNavigate("profile")}
            className="rounded-sm bg-accent px-3 py-1 text-xs font-medium text-[var(--accent-fg)]"
          >
            Sign In
          </button>
        </Card>
      ) : recordings.length === 0 ? (
        <Card>
          <p className="text-sm text-tertiary">
            No real recording sessions have been reported for your worker account yet.
          </p>
        </Card>
      ) : (
        <div className="space-y-3">
          {recordings.map((r) => (
            <Card key={r.id}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-primary">
                    {r.source} · {formatTimestamp(r.startedAt)}
                  </div>
                  <div className="text-xs text-tertiary">
                    Duration: {formatDuration(r.durationSeconds)} · Status: {r.status}
                  </div>
                </div>
                <span className="rounded-full bg-inset px-2 py-0.5 text-2xs text-secondary">
                  {r.syncedFromLane4 ? "Lane 4" : "Local"}
                </span>
              </div>
              {r.segments.length > 0 ? (
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {r.segments.map((seg, i) => (
                    <span
                      key={i}
                      className={classNames(
                        "rounded-sm px-2 py-0.5 text-2xs font-medium",
                        seg.kind === "captured"
                          ? "bg-[var(--danger-subtle)] text-[var(--danger)]"
                          : seg.kind === "paused"
                            ? "bg-[var(--warning-subtle)] text-[var(--warning)]"
                            : "bg-inset text-secondary",
                      )}
                    >
                      {seg.kind}: {seg.label ?? formatTimestamp(seg.startedAt)}
                    </span>
                  ))}
                </div>
              ) : null}
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

// --------------------------------------------------------- Privacy Controls

function PrivacySection({
  snap,
  deletions,
  defaultPauseMinutes,
  onNavigate,
  onPause,
  onResume,
  onRequestDeletion,
}: {
  snap: Lane3StatusSnapshot;
  deletions: DeletionRequest[];
  defaultPauseMinutes: number;
  onNavigate: (s: Section) => void;
  onPause: (reason: string, mins: number) => Promise<unknown>;
  onResume: () => Promise<unknown>;
  onRequestDeletion: (scope: string, reason: string) => Promise<unknown>;
}): ReactNode {
  const [pauseMins, setPauseMins] = useState(defaultPauseMinutes || 20);
  const [pauseReason, setPauseReason] = useState("Personal break");
  const [delScope, setDelScope] = useState("all_recordings");
  const [delReason, setDelReason] = useState("");
  const [confirmOpen, setConfirmOpen] = useState(false);

  return (
    <div>
      <PageHeader
        title="Privacy Controls"
        subtitle="Unified pause/resume across desktop (Lane 1) and browser (Lane 2) recorders, plus worker data deletion requests."
      />

      <Card title="Unified Pause & Resume" className="mb-4">
        <div className="mb-3 grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded-sm border border-subtle bg-inset/50 p-3 text-xs">
            <div className="flex items-center justify-between font-semibold">
              <span>Desktop Recorder (Lane 1)</span>
              <RecorderBadge state={snap.desktopRecorder.state} />
            </div>
            <p className="mt-1 text-secondary">{snap.desktopRecorder.detail}</p>
          </div>
          <div className="rounded-sm border border-subtle bg-inset/50 p-3 text-xs">
            <div className="flex items-center justify-between font-semibold">
              <span>Browser Recorder (Lane 2)</span>
              <RecorderBadge state={snap.browserRecorder.state} />
            </div>
            <p className="mt-1 text-secondary">{snap.browserRecorder.detail}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label htmlFor="p-mins" className="mb-1 block text-xs font-medium text-secondary">Duration (minutes)</label>
            <input
              id="p-mins"
              type="number"
              min={1}
              max={240}
              className="field w-28"
              value={pauseMins}
              onChange={(e) => setPauseMins(Number(e.target.value) || 20)}
            />
          </div>
          <div className="min-w-48 flex-1">
            <label htmlFor="p-reason" className="mb-1 block text-xs font-medium text-secondary">Reason</label>
            <input
              id="p-reason"
              className="field w-full"
              value={pauseReason}
              onChange={(e) => setPauseReason(e.target.value)}
            />
          </div>
          {!snap.pause.paused ? (
            <button
              type="button"
              onClick={() => void onPause(pauseReason, pauseMins)}
              className="rounded-sm bg-[var(--warning)] px-4 py-1.5 text-sm font-semibold text-white"
            >
              Pause Both Recorders
            </button>
          ) : (
            <button
              type="button"
              disabled={!snap.consent?.valid}
              onClick={() => void onResume()}
              className="rounded-sm bg-accent px-4 py-1.5 text-sm font-semibold text-[var(--accent-fg)] disabled:opacity-40"
            >
              Resume (Checks Consent)
            </button>
          )}
        </div>
        {snap.pause.paused && snap.pause.remainingSeconds !== null ? (
          <p className="mt-2 text-xs text-[var(--warning)]">
            Paused — {formatDuration(snap.pause.remainingSeconds)} remaining. Automatic resumption re-checks consent first.
          </p>
        ) : null}
      </Card>

      <Card title="Request Deletion of My Recorded Data">
        {!snap.authenticatedWorker ? (
          <div>
            <p className="mb-2 text-sm text-secondary">Sign in to submit a deletion request for your own data.</p>
            <button
              type="button"
              onClick={() => onNavigate("profile")}
              className="rounded-sm bg-accent px-3 py-1 text-xs font-medium text-[var(--accent-fg)]"
            >
              Sign In
            </button>
          </div>
        ) : (
          <>
            <p className="mb-3 text-xs text-secondary">
              Submitting a request creates an audited record with status <strong>Requested</strong>. Data is only marked{" "}
              <strong>Completed</strong> after the Lane 4 storage backend confirms actual deletion.
            </p>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="del-scope" className="mb-1 block text-xs font-medium text-secondary">Scope</label>
                <Select id="del-scope" value={delScope} onChange={(e) => setDelScope(e.target.value)}>
                  <option value="all_recordings">All my recordings</option>
                  <option value="last_24_hours">Last 24 hours</option>
                  <option value="browser_activity">Browser activity only</option>
                  <option value="desktop_activity">Desktop activity only</option>
                </Select>
              </div>
              <div>
                <label htmlFor="del-reason" className="mb-1 block text-xs font-medium text-secondary">Reason (optional)</label>
                <input
                  id="del-reason"
                  className="field w-full"
                  placeholder="e.g. Personal privacy request"
                  value={delReason}
                  onChange={(e) => setDelReason(e.target.value)}
                />
              </div>
            </div>

            {!confirmOpen ? (
              <button
                type="button"
                onClick={() => setConfirmOpen(true)}
                className="mt-3 rounded-sm border border-[var(--danger)]/40 px-3 py-1.5 text-sm font-medium text-[var(--danger)] hover:bg-[var(--danger-subtle)]"
              >
                Request Data Deletion…
              </button>
            ) : (
              <div className="mt-3 rounded-sm border border-[var(--danger)]/40 bg-[var(--danger-subtle)] p-3 text-sm">
                <p className="mb-2 font-medium text-[var(--danger)]">
                  Confirm deletion request for scope &ldquo;{delScope}&rdquo;? This action is recorded in the audit log.
                </p>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={async () => {
                      await onRequestDeletion(delScope, delReason);
                      setConfirmOpen(false);
                      setDelReason("");
                    }}
                    className="rounded-sm bg-[var(--danger)] px-3 py-1 text-xs font-semibold text-white"
                  >
                    Confirm Request
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmOpen(false)}
                    className="rounded-sm border border-subtle bg-surface px-3 py-1 text-xs text-secondary"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}

            <div className="mt-5 border-t border-subtle pt-4">
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-tertiary">My Deletion Requests</h3>
              {deletions.length === 0 ? (
                <p className="text-sm text-tertiary">No deletion requests submitted.</p>
              ) : (
                <div className="space-y-2">
                  {deletions.map((d) => (
                    <div key={d.id} className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-subtle p-2.5 text-xs">
                      <div>
                        <span className="font-medium text-primary">{d.scope}</span>
                        {d.reason ? <span className="text-secondary"> — {d.reason}</span> : null}
                        <div className="text-2xs text-tertiary">
                          Requested {formatTimestamp(d.requestedAt)}
                          {d.lane4Ref ? ` · Lane 4 ref: ${d.lane4Ref}` : ""}
                          {d.errorMessage ? ` · Error: ${d.errorMessage}` : ""}
                        </div>
                      </div>
                      <DeletionBadge status={d.status} />
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </Card>
    </div>
  );
}

// ------------------------------------------------------------ Notifications

function NotificationsSection({
  notifications,
  onMarkRead,
}: {
  notifications: NotificationItem[];
  onMarkRead: (id: string) => void;
}): ReactNode {
  return (
    <div>
      <PageHeader title="Notifications" subtitle="Consent, pause, resume, and deletion status updates." />
      <Card>
        {notifications.length === 0 ? (
          <p className="text-sm text-tertiary">No notifications yet.</p>
        ) : (
          <ul className="divide-y divide-subtle">
            {notifications.map((n) => (
              <li key={n.id} className="flex items-start justify-between gap-4 py-3 text-sm">
                <div className={n.readAt ? "opacity-65" : ""}>
                  <div className="font-medium text-primary">{n.title}</div>
                  <div className="text-xs text-secondary">{n.message}</div>
                  <div className="mt-0.5 text-2xs text-tertiary">{formatTimestamp(n.createdAt)}</div>
                </div>
                {!n.readAt ? (
                  <button
                    type="button"
                    onClick={() => onMarkRead(n.id)}
                    className="shrink-0 rounded-sm border border-subtle px-2 py-1 text-2xs text-secondary hover:bg-inset"
                  >
                    Mark read
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

// ----------------------------------------------------------------- Settings

function SettingsSection({
  snap,
  settings,
  notices,
  audit,
  chainValid,
  onSaveSettings,
  onPublishNotice,
  onVerifyChain,
}: {
  snap: Lane3StatusSnapshot;
  settings: Lane3Settings;
  notices: MonitoringNotice[];
  audit: AuditEvent[];
  chainValid: boolean | null;
  onSaveSettings: (s: Lane3Settings) => Promise<unknown>;
  onPublishNotice: (input: {
    jurisdiction: string;
    version: string;
    title: string;
    body: string;
    requiresLegalReview: boolean;
  }) => Promise<unknown>;
  onVerifyChain: () => Promise<void>;
}): ReactNode {
  const [qrUrl, setQrUrl] = useState(settings.publicQrBaseUrl ?? "");
  const [ctrlUrl, setCtrlUrl] = useState(settings.controlServerUrl ?? "");
  const [lane4Url, setLane4Url] = useState(settings.lane4ApiUrl ?? "");
  const [pauseMins, setPauseMins] = useState(settings.defaultPauseMinutes);

  const [pubJur, setPubJur] = useState("IN-TN");
  const [pubVer, setPubVer] = useState("2026.2");
  const [pubTitle, setPubTitle] = useState("");
  const [pubBody, setPubBody] = useState("");
  const [pubReview, setPubReview] = useState(true);

  useEffect(() => {
    setQrUrl(settings.publicQrBaseUrl ?? "");
    setCtrlUrl(settings.controlServerUrl ?? "");
    setLane4Url(settings.lane4ApiUrl ?? "");
    setPauseMins(settings.defaultPauseMinutes);
  }, [settings]);

  const role = snap.authenticatedWorker?.role;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Lane 3 Settings & Audit"
        subtitle="Configure external HTTPS signing URL (never localhost), integration endpoints, notice templates, and audit verification."
      />

      <Card title="Service Endpoints & Defaults">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div>
            <label htmlFor="s-qr" className="mb-1 block text-xs font-medium text-secondary">
              Public Mobile QR Signing URL (HTTPS, no localhost)
            </label>
            <input
              id="s-qr"
              className="field w-full"
              placeholder="https://consent.your-company.com"
              value={qrUrl}
              onChange={(e) => setQrUrl(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="s-ctrl" className="mb-1 block text-xs font-medium text-secondary">
              Lane 1 / Lane 2 Control Server URL (optional)
            </label>
            <input
              id="s-ctrl"
              className="field w-full"
              placeholder="https://control.your-company.com"
              value={ctrlUrl}
              onChange={(e) => setCtrlUrl(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="s-l4" className="mb-1 block text-xs font-medium text-secondary">
              Lane 4 Storage &amp; Deletion API URL (optional)
            </label>
            <input
              id="s-l4"
              className="field w-full"
              placeholder="https://storage.your-company.com"
              value={lane4Url}
              onChange={(e) => setLane4Url(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="s-pmin" className="mb-1 block text-xs font-medium text-secondary">
              Default Pause Duration (minutes)
            </label>
            <input
              id="s-pmin"
              type="number"
              min={1}
              max={240}
              className="field w-32"
              value={pauseMins}
              onChange={(e) => setPauseMins(Number(e.target.value) || 20)}
            />
          </div>
        </div>
        <button
          type="button"
          onClick={() =>
            void onSaveSettings({
              publicQrBaseUrl: qrUrl.trim() || null,
              controlServerUrl: ctrlUrl.trim() || null,
              lane4ApiUrl: lane4Url.trim() || null,
              defaultPauseMinutes: pauseMins,
            })
          }
          className="mt-3 rounded-sm bg-accent px-4 py-1.5 text-sm font-medium text-[var(--accent-fg)]"
        >
          Save Settings
        </button>
      </Card>

      {canManageConfig(role) ? (
        <Card title="Publish New Notice Template Version (Owner / IT Admin)">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="pn-jur" className="mb-1 block text-xs font-medium text-secondary">Jurisdiction</label>
              <Select id="pn-jur" value={pubJur} onChange={(e) => setPubJur(e.target.value)}>
                {JURISDICTIONS.map((j) => (
                  <option key={j.code} value={j.code}>{j.label}</option>
                ))}
              </Select>
            </div>
            <div>
              <label htmlFor="pn-ver" className="mb-1 block text-xs font-medium text-secondary">Version</label>
              <input id="pn-ver" className="field w-full" value={pubVer} onChange={(e) => setPubVer(e.target.value)} />
            </div>
          </div>
          <div className="mt-3">
            <label htmlFor="pn-title" className="mb-1 block text-xs font-medium text-secondary">Title</label>
            <input
              id="pn-title"
              className="field w-full"
              placeholder={notices.find((n) => n.jurisdiction === pubJur)?.title ?? "Notice Title"}
              value={pubTitle}
              onChange={(e) => setPubTitle(e.target.value)}
            />
          </div>
          <div className="mt-3">
            <label htmlFor="pn-body" className="mb-1 block text-xs font-medium text-secondary">Counsel-Approved Notice Text</label>
            <textarea
              id="pn-body"
              rows={5}
              className="field w-full"
              value={pubBody}
              onChange={(e) => setPubBody(e.target.value)}
            />
          </div>
          <label className="mt-2 flex items-center gap-2 text-xs text-secondary">
            <input type="checkbox" checked={pubReview} onChange={(e) => setPubReview(e.target.checked)} />
            Flag as requiring legal review
          </label>
          <button
            type="button"
            disabled={!pubTitle.trim() || !pubBody.trim()}
            onClick={async () => {
              await onPublishNotice({
                jurisdiction: pubJur,
                version: pubVer,
                title: pubTitle,
                body: pubBody,
                requiresLegalReview: pubReview,
              });
              setPubTitle("");
              setPubBody("");
            }}
            className="mt-3 rounded-sm bg-accent px-4 py-1.5 text-sm font-medium text-[var(--accent-fg)] disabled:opacity-40"
          >
            Publish Version (Requires Re-Signing)
          </button>
        </Card>
      ) : null}

      {isPrivilegedRole(role) ? (
        <Card title="Tamper-Evident Audit Log (Owner / Reviewer / IT Admin)">
          <div className="mb-3 flex items-center gap-3">
            <button
              type="button"
              onClick={() => void onVerifyChain()}
              className="rounded-sm border border-subtle px-3 py-1 text-xs font-medium text-primary hover:bg-inset"
            >
              Verify Hash Chain
            </button>
            {chainValid !== null ? (
              <span className={chainValid ? "text-xs text-[var(--success)]" : "text-xs text-[var(--danger)]"}>
                {chainValid ? "Chain intact — no tampering detected." : "CHAIN INVALID — tampering detected!"}
              </span>
            ) : null}
          </div>
          <div className="max-h-72 overflow-y-auto text-xs">
            <table className="w-full text-left">
              <thead className="border-b border-subtle text-tertiary">
                <tr>
                  <th className="py-1.5 pr-2">#</th>
                  <th className="py-1.5 pr-2">Action</th>
                  <th className="py-1.5 pr-2">Target</th>
                  <th className="py-1.5 pr-2">Role</th>
                  <th className="py-1.5 pr-2">Time</th>
                  <th className="py-1.5">Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-subtle">
                {audit.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-1.5 pr-2 font-mono">{ev.seq}</td>
                    <td className="py-1.5 pr-2 font-medium">{ev.action}</td>
                    <td className="py-1.5 pr-2">{ev.targetType}:{ev.targetId.slice(0, 8)}</td>
                    <td className="py-1.5 pr-2">{ev.actorRole ?? "system"}</td>
                    <td className="py-1.5 pr-2">{formatTimestamp(ev.createdAt)}</td>
                    <td className="py-1.5 font-mono text-tertiary">{ev.entryHash.slice(0, 10)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}
    </div>
  );
}
