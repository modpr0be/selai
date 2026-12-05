import { useEffect, useState } from 'react';
import {
  appPaths,
  describeError,
  preferencesGet,
  preferencesSet,
  teleportCheckUpdate,
  teleportInstall,
  teleportSettingsSet,
  teleportStatus,
  type AppPaths,
  type TeleportSettingsInput,
  type TeleportStatus,
  type TeleportUpdateMode,
} from '../ipc';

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
    </section>
  );
}
