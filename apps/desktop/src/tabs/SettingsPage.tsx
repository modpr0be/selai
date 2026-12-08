import { useEffect, useMemo, useState } from 'react';
import {
  appPaths,
  describeError,
  preferencesGet,
  preferencesSet,
  teleportCheckUpdate,
  teleportInstall,
  teleportNodeList,
  teleportProfileList,
  teleportSessionAnswer,
  teleportSessionDetails,
  teleportSessionLogin,
  teleportSessionLogout,
  teleportSessionOpenUrl,
  teleportSessionStatus,
  teleportSettingsSet,
  teleportStatus,
  type AppPaths,
  type TeleportNode,
  type TeleportProfile,
  type TeleportPromptKind,
  type TeleportSessionStatus,
  type TeleportSettingsInput,
  type TeleportStatus,
  type TeleportUpdateMode,
} from '../ipc';
import { TeleportHostReview } from './TeleportHostReview';
import { matchHosts } from './teleportMatch';
import {
  copyIdentity,
  readLedger,
  runTeleportOnboarding,
  sessionKey,
  teleportNotice,
  TELEPORT_ONBOARDING_EVENT,
  type OnboardingResult,
} from './teleportOnboarding';
import { useSshHosts } from './useSshHosts';

function teleportSummary(status: TeleportStatus): string {
  if (!status.supported) {
    return status.supportMessage ?? 'This device is not supported by the official Teleport client.';
  }
  if (status.binary) {
    const version = status.binary.version ? ` ${status.binary.version}` : '';
    const source = status.binary.source === 'custom'
      ? 'the custom path'
      : status.binary.source === 'managed'
        ? 'the managed copy'
        : 'PATH';
    return `Using tsh${version} from ${source}.`;
  }
  const version = status.recommendedVersion ? ` ${status.recommendedVersion}` : '';
  return `tsh is not installed. Install Teleport${version} for ${status.platform}.`;
}

function sessionPromptLabel(kind: TeleportPromptKind): string {
  switch (kind) {
    case 'password':
      return 'Password';
    case 'otp':
      return 'Verification code';
    case 'mfa':
      return 'Authentication response';
  }
}

function formatLocalDateTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function SettingsPage() {
  const [maxSteps, setMaxSteps] = useState(30);
  const [maxMinutes, setMaxMinutes] = useState(30);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [paths, setPaths] = useState<AppPaths | null>(null);
  const [teleport, setTeleport] = useState<TeleportStatus | null>(null);
  const [teleportPath, setTeleportPath] = useState('');
  const [teleportBusy, setTeleportBusy] = useState(false);
  const [teleportError, setTeleportError] = useState<string | null>(null);
  const [teleportProxy, setTeleportProxy] = useState('');
  const [teleportUser, setTeleportUser] = useState('');
  const [teleportConnector, setTeleportConnector] = useState('');
  const [teleportSession, setTeleportSession] = useState<TeleportSessionStatus | null>(null);
  const [teleportAnswer, setTeleportAnswer] = useState('');
  const [teleportSessionBusy, setTeleportSessionBusy] = useState(false);
  const [teleportSessionPolling, setTeleportSessionPolling] = useState(false);
  const [teleportSessionError, setTeleportSessionError] = useState<string | null>(null);
  const [teleportDetails, setTeleportDetails] = useState<string | null>(null);
  const [teleportDetailsBusy, setTeleportDetailsBusy] = useState(false);
  const [teleportDetailsError, setTeleportDetailsError] = useState<string | null>(null);
  const [teleportNodes, setTeleportNodes] = useState<TeleportNode[]>([]);
  const [teleportProfiles, setTeleportProfiles] = useState<TeleportProfile[]>([]);
  const [migrationDismissed, setMigrationDismissed] = useState(false);
  const [reviewOpen, setReviewOpen] = useState(false);
  const [migrationNotice, setMigrationNotice] = useState<string | null>(null);
  const [migrationTone, setMigrationTone] = useState<'success' | 'danger'>('success');
  const [ledgerEdition, setLedgerEdition] = useState(0);
  const teleportReady = Boolean(teleport?.enabled && teleport.binary);
  const activeTeleport = teleportSession?.active ?? null;
  const sessionLive = activeTeleport !== null && !activeTeleport.expired;
  const sessionCluster = activeTeleport?.cluster ?? null;
  const liveSessionKey = activeTeleport ? sessionKey(activeTeleport) : null;
  const { hosts: savedHosts } = useSshHosts(sessionLive);

  useEffect(() => {
    let active = true;
    preferencesGet().then((prefs) => {
      if (!active) return;
      setMaxSteps(prefs.taskMaxSteps);
      setMaxMinutes(prefs.taskMaxMinutes);
    }).catch((err: unknown) => active && setError(describeError(err)));
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    appPaths().then((value) => active && setPaths(value))
      .catch((err: unknown) => active && setError(describeError(err)));
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;
    teleportStatus().then((value) => {
      if (!active) return;
      setTeleport(value);
      setTeleportPath(value.customPath ?? '');
    }).catch((err: unknown) => active && setTeleportError(describeError(err)));
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!teleportReady) {
      setTeleportSession(null);
      return;
    }
    let active = true;
    teleportSessionStatus().then((value) => {
      if (active) setTeleportSession(value);
    }).catch((err: unknown) => active && setTeleportSessionError(describeError(err)));
    return () => { active = false; };
  }, [teleportReady]);

  useEffect(() => {
    if (!teleportSessionPolling) return;
    let active = true;
    const timer = window.setInterval(() => {
      teleportSessionStatus().then((value) => {
        if (active) setTeleportSession(value);
      }).catch(() => {
        // The login command reports the final error; keep polling quietly.
      });
    }, 1000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [teleportSessionPolling]);

  useEffect(() => {
    if (!sessionLive || sessionCluster === null) {
      setTeleportNodes([]);
      return;
    }
    let live = true;
    teleportNodeList()
      .then((rows) => {
        if (live) setTeleportNodes(rows);
      })
      .catch(() => {
        // A quiet failure hides the migration banner instead of showing noise.
        if (live) setTeleportNodes([]);
      });
    return () => {
      live = false;
    };
  }, [sessionLive, sessionCluster]);

  useEffect(() => {
    if (!sessionLive) {
      setTeleportProfiles([]);
      return;
    }
    let live = true;
    teleportProfileList()
      .then((rows) => {
        if (live) setTeleportProfiles(rows);
      })
      .catch(() => {
        // The banner count then misses profile data but the review drawer reloads it.
        if (live) setTeleportProfiles([]);
      });
    return () => {
      live = false;
    };
  }, [sessionLive]);

  // A new tsh session may bring new servers, so the same key yields one run.
  useEffect(() => {
    if (!sessionLive || liveSessionKey === null) return;
    void runTeleportOnboarding('session');
  }, [sessionLive, liveSessionKey]);

  useEffect(() => {
    function onOnboarding(event: Event) {
      const result = (event as CustomEvent<OnboardingResult>).detail;
      if (!result) return;
      setLedgerEdition((edition) => edition + 1);
      const next = teleportNotice(result);
      if (next) {
        setMigrationNotice(next.text);
        setMigrationTone(next.tone);
      }
    }
    window.addEventListener(TELEPORT_ONBOARDING_EVENT, onOnboarding);
    return () => window.removeEventListener(TELEPORT_ONBOARDING_EVENT, onOnboarding);
  }, []);

  // The banner counts only rows the operator can act on. Login-denied and
  // copied hosts leave the count, so the auto run can bring it to zero.
  const migrationCount = useMemo(() => {
    if (!sessionLive || !activeTeleport) return 0;
    const ledger = readLedger();
    return matchHosts(savedHosts, teleportNodes, activeTeleport.cluster, activeTeleport.logins, {
      hosts: savedHosts,
      profiles: teleportProfiles,
    }).filter((row) => {
      if (row.status === 'ip-only' || row.status === 'ambiguous') return true;
      if (row.status !== 'match' || !row.loginAllowed || !row.target) return false;
      return !ledger.has(copyIdentity(activeTeleport.cluster, row.target, row.host.username));
    }).length;
  }, [sessionLive, activeTeleport, savedHosts, teleportNodes, teleportProfiles, ledgerEdition]);

  async function saveLimits() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const prefs = await preferencesSet({ taskMaxSteps: maxSteps, taskMaxMinutes: maxMinutes });
      setMaxSteps(prefs.taskMaxSteps);
      setMaxMinutes(prefs.taskMaxMinutes);
      setNotice(`Task budget saved: ${prefs.taskMaxSteps} steps or ${prefs.taskMaxMinutes} minutes.`);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  async function refreshTeleport() {
    try {
      setTeleport(await teleportStatus());
    } catch {
      // The card keeps the last known status and the error it already shows.
    }
  }

  async function saveTeleport(patch: TeleportSettingsInput) {
    setTeleportBusy(true);
    setTeleportError(null);
    try {
      const next = await teleportSettingsSet(patch);
      setTeleport(next);
      setTeleportPath(next.customPath ?? '');
      if (next.enabled && (patch.enabled === true || patch.updateMode === 'auto')) {
        // The version check stays in the background; the card updates when it ends.
        void teleportCheckUpdate()
          .then((checked) => setTeleport(checked))
          .catch(async (err: unknown) => {
            setTeleportError(describeError(err));
            await refreshTeleport();
          });
      }
    } catch (err) {
      setTeleportError(describeError(err));
    } finally {
      setTeleportBusy(false);
    }
  }

  async function checkTeleportUpdates() {
    setTeleportBusy(true);
    setTeleportError(null);
    try {
      setTeleport(await teleportCheckUpdate());
    } catch (err) {
      setTeleportError(describeError(err));
      await refreshTeleport();
    } finally {
      setTeleportBusy(false);
    }
  }

  async function installTeleport() {
    setTeleportBusy(true);
    setTeleportError(null);
    try {
      setTeleport(await teleportInstall(teleport?.recommendedVersion ?? null));
    } catch (err) {
      setTeleportError(describeError(err));
      await refreshTeleport();
    } finally {
      setTeleportBusy(false);
    }
  }

  async function startTeleportLogin() {
    setTeleportSessionBusy(true);
    setTeleportSessionPolling(true);
    setTeleportSessionError(null);
    try {
      setTeleportSession(await teleportSessionLogin({
        proxy: teleportProxy.trim(),
        user: teleportUser.trim(),
        authConnector: teleportConnector.trim() || null,
      }));
    } catch (err) {
      setTeleportSessionError(describeError(err));
    } finally {
      setTeleportSessionBusy(false);
      setTeleportSessionPolling(false);
    }
  }

  async function answerTeleportPrompt() {
    const prompt = teleportSession?.prompt;
    if (!prompt) return;
    const value = teleportAnswer;
    setTeleportAnswer('');
    setTeleportSessionError(null);
    try {
      setTeleportSession(await teleportSessionAnswer(prompt.id, value));
    } catch (err) {
      setTeleportSessionError(describeError(err));
    }
  }

  async function openTeleportSignIn() {
    setTeleportSessionError(null);
    try {
      await teleportSessionOpenUrl();
    } catch (err) {
      setTeleportSessionError(describeError(err));
    }
  }

  async function logoutTeleport() {
    setTeleportSessionBusy(true);
    setTeleportSessionError(null);
    try {
      setTeleportSession(await teleportSessionLogout());
    } catch (err) {
      setTeleportSessionError(describeError(err));
    } finally {
      setTeleportSessionBusy(false);
    }
  }

  async function loadTeleportDetails() {
    if (teleportDetailsBusy) return;
    setTeleportDetailsBusy(true);
    setTeleportDetailsError(null);
    try {
      setTeleportDetails(await teleportSessionDetails());
    } catch (err) {
      setTeleportDetailsError(describeError(err));
    } finally {
      setTeleportDetailsBusy(false);
    }
  }

  return (
    <section aria-label="Settings" className="page settings-page">
      <header className="page-head">
        <div className="grow">
          <h1>Settings</h1>
          <p>Configure task budgets and vault security for this Selai workspace.</p>
        </div>
      </header>

      <section className="card" aria-labelledby="settings-teleport">
        <h2 id="settings-teleport">Teleport</h2>
        <p className="muted">Run SSH through a Teleport proxy with the official tsh client.</p>
        <label className="check">
          <input
            type="checkbox"
            checked={teleport?.enabled ?? false}
            disabled={teleportBusy || !teleport}
            onChange={(event) => void saveTeleport({ enabled: event.target.checked })}
          />
          <span>Enable SSH via Teleport</span>
        </label>
        {teleport?.enabled && (
          <>
            <p className="muted teleport-status">{teleportSummary(teleport)}</p>
            {teleport.updateAvailable && teleport.recommendedVersion && (
              <p className="muted teleport-status">
                {teleport.autoUpdateReady
                  ? `Teleport ${teleport.recommendedVersion} is available and eligible for automatic install.`
                  : `Teleport ${teleport.recommendedVersion} is available; automatic install starts seven days after its release.`}
              </p>
            )}
            <div className="form-row">
              <label className="field">
                Update mode
                <select
                  value={teleport.updateMode}
                  disabled={teleportBusy}
                  onChange={(event) => void saveTeleport({ updateMode: event.target.value as TeleportUpdateMode })}
                >
                  <option value="manual">Manual</option>
                  <option value="auto">Automatic</option>
                </select>
              </label>
              <label className="field">
                Custom tsh path
                <input
                  value={teleportPath}
                  disabled={teleportBusy}
                  placeholder={teleport.managedPath}
                  onChange={(event) => setTeleportPath(event.target.value)}
                />
              </label>
              <button type="button" className="btn" disabled={teleportBusy} onClick={() => void saveTeleport({ customPath: teleportPath })}>
                Save path
              </button>
            </div>
            <div className="form-row teleport-actions">
              {teleport.binary ? (
                <>
                  <button type="button" className="btn" disabled={teleportBusy} onClick={() => void checkTeleportUpdates()}>
                    Check for updates
                  </button>
                  {teleport.updateAvailable && (
                    <button type="button" className="btn btn-primary" disabled={teleportBusy} onClick={() => void installTeleport()}>
                      Update Teleport
                    </button>
                  )}
                </>
              ) : (
                <button type="button" className="btn btn-primary" disabled={teleportBusy || !teleport.supported} onClick={() => void installTeleport()}>
                  Install Teleport
                </button>
              )}
            </div>
            {teleport.binary && (
              <div className="teleport-session">
                <h3>Teleport session</h3>
                <p className="muted teleport-status">
                  A Teleport host connects through your Teleport cluster instead of straight to the server.
                  When tsh is signed in, Selai adds a Teleport copy of each saved host whose name or host
                  name matches a Teleport server. It keeps the direct host, so you can still connect
                  without Teleport.
                </p>
                {teleportSession?.active && (
                  <>
                    <p className="muted teleport-status">
                      Signed in as <strong>{teleportSession.active.username}</strong> on{' '}
                      <strong>{teleportSession.active.cluster}</strong>.{' '}
                      {`Roles: ${teleportSession.active.roles.length > 0 ? teleportSession.active.roles.join(', ') : 'none'}.`}
                    </p>
                    <p className="muted teleport-status">
                      {teleportSession.active.expired
                        ? `The Teleport session expired at ${formatLocalDateTime(teleportSession.active.validUntil)}. Sign in again.`
                        : `Expires ${formatLocalDateTime(teleportSession.active.validUntil)} (local time).`}
                    </p>
                    <div className="form-row teleport-actions">
                      <button type="button" className="btn" disabled={teleportSessionBusy} onClick={() => void logoutTeleport()}>
                        Log out
                      </button>
                      <button type="button" className="btn" onClick={() => setReviewOpen(true)}>
                        Review hosts
                      </button>
                    </div>
                    {migrationCount > 0 && !migrationDismissed && (
                      <div className="banner" data-tone="warning" role="status">
                        <span className="grow">
                          {`${migrationCount} saved host(s) need your choice before Selai can add a Teleport copy.`}
                        </span>
                        <button type="button" className="btn btn-sm" onClick={() => setMigrationDismissed(true)}>
                          Not now
                        </button>
                      </div>
                    )}
                    {migrationNotice && (
                      <p className="banner" role="status" data-tone={migrationTone}>{migrationNotice}</p>
                    )}
                  </>
                )}
                {(!teleportSession?.active || teleportSession.active.expired) && (
                  <div className="form-row teleport-actions">
                    <label className="field">
                      Teleport proxy
                      <input
                        value={teleportProxy}
                        disabled={teleportSessionBusy}
                        placeholder="teleport.example.com:443"
                        onChange={(event) => setTeleportProxy(event.target.value)}
                      />
                    </label>
                    <label className="field">
                      Teleport username
                      <input
                        value={teleportUser}
                        disabled={teleportSessionBusy}
                        autoComplete="username"
                        onChange={(event) => setTeleportUser(event.target.value)}
                      />
                    </label>
                    <label className="field">
                      Auth connector (optional)
                      <input
                        value={teleportConnector}
                        disabled={teleportSessionBusy}
                        onChange={(event) => setTeleportConnector(event.target.value)}
                      />
                    </label>
                    <button type="button" className="btn btn-primary" disabled={teleportSessionBusy} onClick={() => void startTeleportLogin()}>
                      {teleportSessionBusy ? 'Signing in…' : 'Sign in'}
                    </button>
                  </div>
                )}
                {teleportSession?.verificationUrl && !teleportSession.active && (
                  <div className="form-row teleport-actions">
                    <button type="button" className="btn" onClick={() => void openTeleportSignIn()}>
                      Open sign-in page
                    </button>
                    <span className="muted">Finish signing in in your browser, then return to Selai.</span>
                  </div>
                )}
                {teleportSession?.prompt && (
                  <>
                    <p className="muted teleport-status">{teleportSession.prompt.text}</p>
                    <form
                      className="form-row teleport-actions"
                      onSubmit={(event) => {
                        event.preventDefault();
                        void answerTeleportPrompt();
                      }}
                    >
                      <label className="field">
                        {sessionPromptLabel(teleportSession.prompt.kind)}
                        <input
                          type={teleportSession.prompt.kind === 'password' ? 'password' : 'text'}
                          value={teleportAnswer}
                          autoComplete="off"
                          spellCheck={false}
                          onChange={(event) => setTeleportAnswer(event.target.value)}
                        />
                      </label>
                      <button type="submit" className="btn btn-primary">
                        Submit answer
                      </button>
                    </form>
                  </>
                )}
                {teleportSessionBusy && !teleportSession?.prompt && !teleportSession?.verificationUrl && (
                  <p className="muted teleport-status">Starting the Teleport sign-in…</p>
                )}
                {teleportSessionError && <p className="banner" role="alert" data-tone="danger">{teleportSessionError}</p>}
                {!teleportSessionError && teleportSession?.error && (
                  <p className="banner" role="alert" data-tone="danger">{teleportSession.error}</p>
                )}
                <details
                  className="advanced teleport-advanced"
                  onToggle={(event) => {
                    if (event.currentTarget.open) void loadTeleportDetails();
                  }}
                >
                  <summary>Session details</summary>
                  {teleportDetailsError ? (
                    <p className="banner" role="alert" data-tone="danger">{teleportDetailsError}</p>
                  ) : (
                    <pre className="teleport-output">
                      {teleportDetailsBusy
                        ? 'Loading session details…'
                        : teleportDetails ?? 'No session output is available yet.'}
                    </pre>
                  )}
                </details>
              </div>
            )}
          </>
        )}
        {teleportError && <p className="banner" role="alert" data-tone="danger">{teleportError}</p>}
        {!teleportError && teleport?.lastError && <p className="banner" role="alert" data-tone="danger">{teleport.lastError}</p>}
        {teleport?.lastDetails && (
          <details className="advanced teleport-advanced">
            <summary>Technical details</summary>
            <pre className="teleport-output">{teleport.lastDetails}</pre>
          </details>
        )}
      </section>

      <section className="card" aria-labelledby="settings-task-budget">
        <h2 id="settings-task-budget">AI task budget</h2>
        <p className="muted">A task stops when it reaches either limit. Changes apply to tasks started after saving.</p>
        <div className="form-row">
          <label className="field">
            Maximum steps
            <input type="number" min={1} max={300} value={maxSteps} disabled={busy}
              onChange={(e) => setMaxSteps(Number(e.target.value))} />
          </label>
          <label className="field">
            Time limit (minutes)
            <input type="number" min={1} max={300} value={maxMinutes} disabled={busy}
              onChange={(e) => setMaxMinutes(Number(e.target.value))} />
          </label>
          <button type="button" className="btn" disabled={busy} onClick={() => void saveLimits()}>
            {busy ? 'Saving…' : 'Save task budget'}
          </button>
        </div>
      </section>

      <section className="card" aria-labelledby="settings-security">
        <h2 id="settings-security">Security</h2>
        <p className="muted">Manage vault auto-lock, passphrase, recovery key, and encrypted backups.</p>
        <button type="button" className="btn" onClick={() => window.dispatchEvent(new Event('selai:security'))}>
          Open vault security
        </button>
      </section>

      <section className="card" aria-labelledby="settings-locations">
        <h2 id="settings-locations">Data and installation</h2>
        <p className="muted">Vault data is stored separately from the application files.</p>
        {paths ? <dl className="settings-paths">
          <div><dt>Vault data folder</dt><dd title={paths.vaultDirectory}>{paths.vaultDirectory}</dd></div>
          <div><dt>Application folder</dt><dd title={paths.installDirectory}>{paths.installDirectory}</dd></div>
          <div><dt>Application file</dt><dd title={paths.executablePath}>{paths.executablePath}</dd></div>
        </dl> : <p className="muted">Loading locations…</p>}
      </section>

      {error && <p className="banner" role="alert" data-tone="danger">{error}</p>}
      {notice && <p className="banner" role="status" data-tone="success">{notice}</p>}
      {reviewOpen && activeTeleport && !activeTeleport.expired && (
        <TeleportHostReview
          session={activeTeleport}
          nodes={teleportNodes}
          onClose={() => setReviewOpen(false)}
          onAdded={(message) => {
            setMigrationNotice(message);
            setReviewOpen(false);
          }}
        />
      )}
    </section>
  );
}
