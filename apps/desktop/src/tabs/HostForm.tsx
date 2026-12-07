import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  describeError,
  groupList,
  hostForgetSudoPassword,
  hostRevealPassword,
  hostSave,
  sshKeyList,
  teleportNodeList,
  teleportProfileList,
  teleportProfileSave,
  teleportSessionStatus,
  teleportStatus,
  type AuthMethod,
  type HostInput,
  type HostView,
  type GroupView,
  type SshKeyView,
  type TeleportNode,
  type TeleportProfile,
} from '../ipc';
import { Field } from '../ui/Field';
import { Drawer } from '../ui/Overlay';
import { PasswordInput } from '../ui/PasswordInput';
import { ChevronIcon, KeyIcon } from '../ui/icons';
import { ThemedSelect } from '../ui/ThemedSelect';
import { proxyList, type ProxyProfile } from '../network';
import {
  copyTarget,
  isIpLiteral,
  matchHosts,
  pickNode,
  type MatchRow,
} from './teleportMatch';

interface Props {
  host: HostView | null;
  onCancel: () => void;
  /** `connect` is true when the operator chose "Save & connect". */
  onSaved: (host: HostView, connect: boolean) => void;
  onManageKeys?: () => void;
  onManageProxies?: () => void;
  suspended?: boolean;
}

type RouteChoice = 'direct' | 'proxy' | 'teleport';

interface TeleportDraft {
  proxy: string;
  cluster: string;
  user: string;
}

interface FormState {
  label: string;
  groupId: string;
  proxyId: string;
  hostname: string;
  port: string;
  username: string;
  authMethod: AuthMethod;
  privateKeyPath: string;
  connectTimeoutSeconds: string;
  keepAliveSeconds: string;
  terminalType: string;
  notes: string;
}

function initial(host: HostView | null): FormState {
  return {
    label: host?.label ?? '',
    groupId: host?.groupId ?? '',
    proxyId: host?.proxyId ?? '',
    hostname: host?.hostname ?? '',
    port: String(host?.port ?? 22),
    username: host?.username ?? '',
    authMethod: host?.authMethod ?? 'password',
    privateKeyPath: host?.privateKeyPath ?? '',
    connectTimeoutSeconds: String(host?.connectTimeoutSeconds ?? 15),
    keepAliveSeconds: String(host?.keepAliveSeconds ?? 30),
    terminalType: host?.terminalType ?? 'xterm-256color',
    notes: host?.notes ?? '',
  };
}

function initialRoute(host: HostView | null): RouteChoice {
  if (host?.teleportProfileId) return 'teleport';
  if (host?.proxyId) return 'proxy';
  return 'direct';
}

/** Client-side checks for quick feedback. The Rust core validates again. */
function validate(form: FormState): string | null {
  if (!form.label.trim()) return 'Label is required.';
  if (!form.hostname.trim()) return 'Host name or IP is required.';
  if (!form.username.trim()) return 'Username is required.';
  const port = Number(form.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'Port must be 1 to 65535.';
  if ((form.authMethod === 'private_key' || form.authMethod === 'certificate') && !form.privateKeyPath.trim()) {
    return 'Choose an SSH key for key authentication.';
  }
  return null;
}

/** The stricter server-login rule a Teleport route applies in the core. */
function teleportUsernameProblem(username: string): string | null {
  const value = username.trim();
  if (!value) return 'With Teleport, the SSH username is required.';
  if ([...value].length > 128) return 'With Teleport, the SSH username can be at most 128 characters.';
  if (value.startsWith('-')) return 'With Teleport, the SSH username cannot start with a dash.';
  if (!/^[A-Za-z0-9._@-]+$/.test(value)) {
    return 'With Teleport, the SSH username can use only letters, digits, and . _ @ -.';
  }
  return null;
}

function trimDraft(draft: TeleportDraft): TeleportDraft {
  return { proxy: draft.proxy.trim(), cluster: draft.cluster.trim(), user: draft.user.trim() };
}

function sameDraft(a: TeleportDraft, b: TeleportDraft): boolean {
  return a.proxy === b.proxy && a.cluster === b.cluster && a.user === b.user;
}

export function HostForm({ host, onCancel, onSaved, onManageKeys, onManageProxies, suspended = false }: Props) {
  const [form, setForm] = useState<FormState>(() => initial(host));
  // Secrets live only in this component's local state until submit. They are
  // cleared right after a save. Saved values are revealed only on demand.
  const [password, setPassword] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sudoNote, setSudoNote] = useState<string | null>(null);
  const [keys, setKeys] = useState<SshKeyView[]>([]);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [keysLoading, setKeysLoading] = useState(false);
  const [groups, setGroups] = useState<GroupView[]>([]);
  const [proxies, setProxies] = useState<ProxyProfile[]>([]);
  const [proxyError, setProxyError] = useState<string | null>(null);
  const [route, setRoute] = useState<RouteChoice>(() => initialRoute(host));
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  // Teleport is default-off. The form reads the global toggle and the assigned
  // profile directly rather than widening the drawer props.
  const [teleportEnabled, setTeleportEnabled] = useState<boolean | null>(null);
  const [teleportStatusError, setTeleportStatusError] = useState<string | null>(null);
  const [teleportRouteError, setTeleportRouteError] = useState<string | null>(null);
  const [teleportLoading, setTeleportLoading] = useState(false);
  const [teleportReload, setTeleportReload] = useState(0);
  const [teleportDraft, setTeleportDraft] = useState<TeleportDraft>({ proxy: '', cluster: '', user: '' });
  const [loadedProfile, setLoadedProfile] = useState<TeleportProfile | null>(null);
  const [teleportNodes, setTeleportNodes] = useState<TeleportNode[]>([]);
  const [teleportCandidates, setTeleportCandidates] = useState<TeleportNode[] | null>(null);
  const [teleportPrefillRow, setTeleportPrefillRow] = useState<MatchRow | null>(null);
  const [teleportPrefillHint, setTeleportPrefillHint] = useState<string | null>(null);
  const prefillSeq = useRef(0);
  // Latest values for the async prefill: the request must see edits the user
  // makes while tsh status or node list is still running.
  const formLabelRef = useRef(form.label);
  const formHostnameRef = useRef(form.hostname);
  const clusterRef = useRef(teleportDraft.cluster.trim());
  formLabelRef.current = form.label;
  formHostnameRef.current = form.hostname;
  clusterRef.current = teleportDraft.cluster.trim();
  // A profile created by a save that failed later is reused on retry when its
  // normalized values are unchanged, so a retry never creates a second copy.
  const [createdProfile, setCreatedProfile] = useState<TeleportProfile | null>(null);

  useEffect(() => {
    if (suspended || route !== 'proxy') return;
    let live = true;
    proxyList().then((rows) => { if (live) { setProxies(rows); setProxyError(null); } }).catch((e) => { if (live) setProxyError(describeError(e)); });
    return () => { live = false; };
  }, [suspended, route]);

  useEffect(() => {
    if (suspended) return;
    let live = true;
    setTeleportLoading(true);
    setTeleportStatusError(null);
    setTeleportRouteError(null);
    teleportStatus()
      .then((status) => { if (live) setTeleportEnabled(status.enabled); })
      .catch((err) => {
        if (!live) return;
        setTeleportEnabled(false);
        setTeleportStatusError(describeError(err));
      });
    teleportProfileList()
      .then((rows) => {
        if (!live) return;
        if (!host?.teleportProfileId) {
          setLoadedProfile(null);
          return;
        }
        const assigned = rows.find((profile) => profile.id === host.teleportProfileId);
        if (!assigned) {
          setLoadedProfile(null);
          setTeleportRouteError("This host's Teleport profile was not found. The route stays as saved until you choose another route.");
          return;
        }
        setLoadedProfile(assigned);
        setTeleportDraft({ proxy: assigned.proxy, cluster: assigned.cluster, user: assigned.user });
      })
      .catch((err) => {
        if (!live) return;
        setLoadedProfile(null);
        setTeleportRouteError(`Could not load this host's Teleport profile: ${describeError(err)}. The route stays as saved.`);
      })
      .finally(() => { if (live) setTeleportLoading(false); });
    return () => { live = false; };
  }, [suspended, host?.teleportProfileId, teleportReload]);

  useEffect(() => {
    if (suspended || form.authMethod !== 'private_key') return;
    let active = true;
    setKeysLoading(true);
    setKeyError(null);
    sshKeyList().then((items) => { if (active) setKeys(items); })
      .catch((err) => { if (active) setKeyError(describeError(err)); })
      .finally(() => { if (active) setKeysLoading(false); });
    return () => { active = false; };
  }, [suspended, form.authMethod]);
  useEffect(() => {
    let active = true;
    groupList().then((items) => { if (active) setGroups(items); })
      .catch((err) => { if (active) setError(describeError(err)); });
    return () => { active = false; };
  }, []);

  async function forgetSudo() {
    if (!host) return;
    try {
      await hostForgetSudoPassword(host.id);
      setSudoNote('No sudo password is saved for this host now.');
    } catch (err) {
      setSudoNote(describeError(err));
    }
  }

  const set = (key: keyof FormState) => (value: string) =>
    setForm((prev) => ({ ...prev, [key]: value }));

  const routeLocked = teleportRouteError !== null;
  const teleportEditing = route === 'teleport' && teleportEnabled === true && !routeLocked;
  const draftChanged = loadedProfile !== null && !sameDraft(trimDraft(teleportDraft), loadedProfile);

  function chooseRoute(value: RouteChoice) {
    if (value === route) return;
    prefillSeq.current += 1;
    setRoute(value);
    setTeleportCandidates(null);
    setTeleportPrefillRow(null);
    setTeleportPrefillHint(null);
    if (value === 'teleport') {
      setAuthNotice(null);
      if (form.authMethod === 'password' || form.authMethod === 'private_key') {
        setForm((previous) => ({ ...previous, authMethod: 'auto', privateKeyPath: '' }));
        setAuthNotice('Authentication changed to Automatic (system OpenSSH). Teleport cannot use a saved password or vault key.');
      }
      if (teleportEnabled === true) void prefillTeleport();
    } else {
      setAuthNotice(null);
    }
  }

  /**
   * Fills Host and Port from one strong match, or offers a picker. A late
   * response from an earlier route choice is ignored by the sequence number.
   */
  async function prefillTeleport() {
    const seq = prefillSeq.current;
    const requestedHostname = formHostnameRef.current;
    const requestedCluster = clusterRef.current;
    try {
      const status = await teleportSessionStatus();
      if (seq !== prefillSeq.current) return;
      const active = status.active;
      if (!active || active.expired) return;
      setTeleportDraft((previous) => ({
        proxy: previous.proxy.trim() ? previous.proxy : active.proxy ?? '',
        cluster: previous.cluster.trim() ? previous.cluster : active.cluster,
        user: previous.user.trim() ? previous.user : active.username,
      }));
      const nodes = await teleportNodeList();
      if (seq !== prefillSeq.current) return;
      const hostname = formHostnameRef.current;
      // An empty draft is equivalent to the session cluster we are about to
      // fill in, so that automatic fill is not mistaken for a user edit.
      const cluster = clusterRef.current || active.cluster;
      if (hostname !== requestedHostname || cluster !== (requestedCluster || active.cluster)) {
        return;
      }
      setTeleportNodes(nodes);
      const synthetic: HostView = {
        id: '',
        label: formLabelRef.current,
        groupId: form.groupId || null,
        proxyId: null,
        teleportProfileId: null,
        hostname,
        port: Number(form.port) || 22,
        username: form.username,
        authMethod: form.authMethod,
        privateKeyPath: form.privateKeyPath || null,
        connectTimeoutSeconds: Number(form.connectTimeoutSeconds) || 15,
        keepAliveSeconds: Number(form.keepAliveSeconds) || 0,
        terminalType: form.terminalType,
        notes: null,
        credentialConfigured: false,
        passwordConfigured: false,
        updatedAtMs: 0,
        lastConnectedAtMs: null,
        archived: false,
        kind: 'ssh',
      };
      const row = matchHosts([synthetic], nodes, cluster, active.logins)[0];
      if (!row) return;
      if (row.status === 'match' && row.node && row.target) {
        const target = row.target;
        const was = `${hostname}:${form.port}`;
        setForm((previous) => ({ ...previous, hostname: target.hostname, port: String(target.port) }));
        setTeleportPrefillHint(`Host and Port changed to ${target.hostname}:${target.port} from Teleport server ${row.node.hostname}. Was ${was}.`);
        setTeleportCandidates(null);
        setTeleportPrefillRow(null);
        return;
      }
      setTeleportPrefillHint(null);
      setTeleportPrefillRow(row);
      setTeleportCandidates(row.status === 'none' ? nodes : row.candidates);
    } catch {
      // Prefill is a convenience; a failed lookup leaves the form as typed.
    }
  }

  function chooseTeleportServer(nodeId: string) {
    const node = teleportNodes.find((item) => item.id === nodeId);
    if (!node) return;
    const cluster = teleportDraft.cluster.trim();
    const picked = teleportPrefillRow
      ? pickNode(teleportPrefillRow, node, teleportNodes, cluster)
      : null;
    const target = picked?.target ?? copyTarget(node, teleportNodes, cluster);
    const was = `${form.hostname}:${form.port}`;
    setForm((previous) => ({ ...previous, hostname: target.hostname, port: String(target.port) }));
    setTeleportPrefillHint(`Host and Port changed to ${target.hostname}:${target.port} from Teleport server ${node.hostname}. Was ${was}.`);
    setTeleportPrefillRow(picked);
  }

  function routeProblem(): string | null {
    if (route === 'proxy' && !form.proxyId) return 'Choose a proxy profile or pick another route.';
    if (route !== 'teleport') return null;
    if (isIpLiteral(form.hostname)) {
      const cluster = teleportDraft.cluster.trim() || '<cluster>';
      return `With Teleport, use the server name from Teleport, not an IP address. Teleport hosts are named <server>.${cluster}.`;
    }
    const usernameProblem = teleportUsernameProblem(form.username);
    if (usernameProblem) return usernameProblem;
    if (!teleportEditing) return null;
    if (!teleportDraft.proxy.trim()) return 'Enter the Teleport proxy address, for example teleport.example.com:443.';
    if (!teleportDraft.cluster.trim()) return 'Enter the Teleport cluster name.';
    if (!teleportDraft.user.trim()) return 'Enter your Teleport account name.';
    return null;
  }

  async function save(connect: boolean) {
    const problem = validate(form);
    if (problem) {
      setError(problem);
      return;
    }
    const routeFailure = routeProblem();
    if (routeFailure) {
      setError(routeFailure);
      return;
    }
    setBusy(true);
    try {
      let assignment: HostInput['teleportAssignment'];
      if (!routeLocked) {
        if (route === 'teleport') {
          if (teleportEnabled === true) {
            const draft = trimDraft(teleportDraft);
            const unchanged = loadedProfile !== null && sameDraft(draft, loadedProfile);
            if (!unchanged) {
              const reusable = createdProfile !== null && sameDraft(draft, createdProfile);
              let profile = createdProfile;
              if (!reusable) {
                try {
                  profile = await teleportProfileSave(draft);
                } catch (err) {
                  setError(`Could not save the Teleport profile: ${describeError(err)}. The host was not saved.`);
                  return;
                }
                setCreatedProfile(profile);
              }
              if (!profile) {
                setError('Could not save the Teleport profile. The host was not saved.');
                return;
              }
              assignment = { profileId: profile.id };
            }
          }
        } else if (host?.teleportProfileId) {
          assignment = { profileId: null };
        }
      }
      const input: HostInput = {
        proxyId: route === 'proxy' ? form.proxyId : null,
        id: host?.id,
        expectedUpdatedAtMs: host?.updatedAtMs,
        label: form.label.trim(),
        groupId: form.groupId || null,
        hostname: form.hostname.trim(),
        port: Number(form.port),
        username: form.username.trim(),
        authMethod: form.authMethod,
        privateKeyPath: form.authMethod !== 'password' && form.privateKeyPath.trim() ? form.privateKeyPath.trim() : null,
        connectTimeoutSeconds: Number(form.connectTimeoutSeconds),
        keepAliveSeconds: Number(form.keepAliveSeconds),
        terminalType: form.terminalType.trim(),
        notes: form.notes.trim() ? form.notes : null,
        password: form.authMethod === 'password' && password ? password : undefined,
        keyPassphrase: form.authMethod === 'private_key' && passphrase ? passphrase : undefined,
      };
      if (assignment !== undefined) input.teleportAssignment = assignment;
      const saved = await hostSave(input);
      setPassword('');
      setPassphrase('');
      onSaved(saved, connect);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    void save(false);
  }

  const hasSavedPassword = form.authMethod === 'password' && Boolean(host?.passwordConfigured);
  const savedPlaceholder = hasSavedPassword ? '•••• saved (leave blank to keep)' : '';
  const formId = 'host-form';

  const routeOptions: Array<{ value: RouteChoice; label: string; hint: string }> = [
    { value: 'direct', label: 'Direct', hint: 'Connect straight to the server.' },
    { value: 'proxy', label: 'Proxy', hint: 'HTTP CONNECT or SOCKS5 profile.' },
  ];
  if (teleportEnabled === true || host?.teleportProfileId || route === 'teleport') {
    routeOptions.push({ value: 'teleport', label: 'Teleport', hint: 'Through a Teleport proxy (tsh).' });
  }

  // Keep the draft in component state while the operator visits SSH Keys.
  if (suspended) return null;

  return (
    <Drawer
      title={host ? `Edit ${host.label}` : 'New host'}
      subtitle={host ? `${host.username}@${host.hostname}` : 'The server key is confirmed on first connect.'}
      onClose={onCancel}
      footer={
        <>
          <button type="button" className="btn btn-ghost" onClick={onCancel}>
            Cancel
          </button>
          <span className="spacer" />
          <button type="submit" form={formId} className="btn" disabled={busy}>
            {busy ? 'Saving…' : 'Save'}
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void save(true)}>
            Save & connect
          </button>
        </>
      }
    >
      <form id={formId} aria-label={host ? 'Edit host' : 'New host'} onSubmit={submit}>
        {error && (
          <p role="alert" className="banner" data-tone="danger" style={{ marginBottom: '1rem' }}>
            {error}
          </p>
        )}
        <div className="form-section">
          <h3>Server</h3>
          <Field label="Label" hint="Spaces are fine. Mention it as @Label in the AI Agent.">
            <input
              value={form.label}
              placeholder="Production Web"
              onChange={(e) => set('label')(e.target.value)}
              autoFocus
            />
          </Field>
          <Field label="Group" hint="Create groups with + beside SSH hosts in the sidebar. You can also drag profiles into groups.">
            <ThemedSelect label="Group" value={form.groupId} options={[{ value: '', label: 'Ungrouped' }, ...groups.map((group) => ({ value: group.id, label: group.name }))]} onChange={(value) => set('groupId')(value)} />
          </Field>
          <div className="field-row">
            <label className="field">
              Host name or IP
              <input
                value={form.hostname}
                placeholder={route === 'teleport' ? 'web-1.teleport.example.com' : '10.0.0.5'}
                aria-describedby={route === 'teleport' ? 'teleport-address-hint' : undefined}
                onChange={(e) => set('hostname')(e.target.value)}
              />
            </label>
            <label className="field">
              Port
              <input
                inputMode="numeric"
                value={form.port}
                aria-describedby={route === 'teleport' ? 'teleport-address-hint' : undefined}
                onChange={(e) => set('port')(e.target.value)}
              />
            </label>
          </div>
          {route === 'teleport' && (
            <p className="hint" id="teleport-address-hint">
              {'Use <server>.<cluster>. <server> is the Node Name from tsh ls. <cluster> is the Cluster field below. Example: web-1.teleport.example.com. Do not use the server IP. Servers that run the Teleport agent use 3022. OpenSSH servers in Teleport use the port in the Address column of tsh ls. Direct SSH usually uses 22.'}
            </p>
          )}
        </div>

        <div className="form-section">
          <h3>Connection route</h3>
          <fieldset className="mode-picker">
            <legend>Connection route</legend>
            {routeOptions.map((option) => (
              <label key={option.value} data-selected={route === option.value}>
                <input
                  type="radio"
                  name="connection-route"
                  value={option.value}
                  checked={route === option.value}
                  disabled={routeLocked}
                  onChange={() => chooseRoute(option.value)}
                />
                <strong>{option.label}</strong>
                <span>{option.hint}</span>
              </label>
            ))}
          </fieldset>
          {teleportStatusError && (
            <p className="hint" role="status">
              Teleport status is unavailable: {teleportStatusError} Teleport is treated as off.
            </p>
          )}
          {teleportRouteError && (
            <p role="alert" className="banner" data-tone="danger">
              {teleportRouteError}{' '}
              <button
                type="button"
                className="btn btn-sm"
                disabled={teleportLoading}
                onClick={() => setTeleportReload((value) => value + 1)}
              >
                {teleportLoading ? 'Retrying…' : 'Retry'}
              </button>
            </p>
          )}
          {route === 'proxy' && (
            <>
              <Field label="Proxy profile" hint="Used by terminal, AI Assistant, SFTP, and port forwarding."><ThemedSelect label="Proxy profile" value={form.proxyId} options={[{ value: '', label: 'Choose proxy' }, ...proxies.map((proxy) => ({ value: proxy.id, label: `${proxy.name} / ${proxy.kind === 'http' ? 'HTTP CONNECT' : 'SOCKS5'}` }))]} onChange={(value) => set('proxyId')(value)} /></Field>
              {proxyError && <p role="alert" className="banner" data-tone="danger">{proxyError}</p>}
              {onManageProxies && <button type="button" className="btn btn-sm" onClick={onManageProxies}>{proxies.length ? 'Manage proxies' : 'Add a proxy'}<ChevronIcon size={14} /></button>}
            </>
          )}
          {route === 'teleport' && teleportEnabled !== true && (
            <div className="field">
              <p className="hint">
                {loadedProfile ? `${loadedProfile.proxy} · ${loadedProfile.cluster}` : teleportLoading ? 'Loading the Teleport profile…' : 'Teleport profile unavailable.'}
              </p>
              {teleportEnabled === false && (
                <p className="banner" data-tone="warning" role="status">
                  SSH via Teleport is turned off in Settings, so this host cannot connect. Saving keeps this route.
                </p>
              )}
            </div>
          )}
          {route === 'teleport' && teleportEnabled === true && (
            <>
              <Field label="Teleport proxy" hint="The proxy from tsh login. Include the port.">
                <input value={teleportDraft.proxy} placeholder="teleport.example.com:443" disabled={routeLocked || busy} onChange={(e) => setTeleportDraft({ ...teleportDraft, proxy: e.target.value })} />
              </Field>
              <Field label="Cluster" hint="The cluster name from tsh status. Selai uses it only when you pick Teleport or choose a server. Editing it later does not change Host.">
                <input value={teleportDraft.cluster} placeholder="teleport.example.com" disabled={routeLocked || busy} onChange={(e) => setTeleportDraft({ ...teleportDraft, cluster: e.target.value })} />
              </Field>
              <Field label="Teleport account" hint="For reference only. Selai uses the account signed in to tsh, and logs in to the server with the SSH username under Credentials.">
                <input value={teleportDraft.user} placeholder="alice" disabled={routeLocked || busy} onChange={(e) => setTeleportDraft({ ...teleportDraft, user: e.target.value })} />
              </Field>
              {teleportPrefillHint && <p className="hint" role="status">{teleportPrefillHint}</p>}
              {teleportCandidates && teleportCandidates.length > 0 && !routeLocked && (
                <Field label="Teleport server" hint="Choose the Teleport server that matches this host.">
                  <ThemedSelect
                    label="Teleport server"
                    value={teleportPrefillRow?.node?.id ?? ''}
                    options={teleportCandidates.map((node) => {
                      const target = copyTarget(node, teleportNodes, teleportDraft.cluster.trim());
                      return {
                        value: node.id,
                        label: `${node.hostname} · ${target.hostname}:${target.port}`,
                      };
                    })}
                    onChange={chooseTeleportServer}
                  />
                </Field>
              )}
              {draftChanged && !routeLocked && (
                <p className="hint">
                  Saving creates a separate Teleport profile for this host. Other hosts that use the current profile keep their settings.
                </p>
              )}
            </>
          )}
        </div>
        <div className="form-section"><h3>Credentials</h3>
          <Field label="Username" hint={route === 'teleport' ? 'The login on the server. Your Teleport role must allow it, and it can use only letters, digits, and . _ @ -.' : undefined}>
            <input value={form.username} placeholder="root" onChange={(e) => set('username')(e.target.value)} />
          </Field>
          <div className="field">
            <span id="auth-method">Authentication</span>
            <div className="segmented" role="group" aria-labelledby="auth-method">
              <button
                type="button"
                aria-pressed={form.authMethod === 'password'}
                disabled={route === 'teleport'}
                aria-describedby={route === 'teleport' ? 'teleport-auth-hint' : undefined}
                onClick={() => { setAuthNotice(null); set('authMethod')('password'); }}
              >
                Password
              </button>
              <button
                type="button"
                aria-pressed={form.authMethod === 'private_key'}
                disabled={route === 'teleport'}
                aria-describedby={route === 'teleport' ? 'teleport-auth-hint' : undefined}
                onClick={() => { setAuthNotice(null); set('authMethod')('private_key'); }}
              >
                Private key
              </button>
            </div>
            {route === 'teleport' && (
              <p className="hint" id="teleport-auth-hint">
                Teleport uses system OpenSSH. Choose Automatic or another OpenSSH method; a saved password or vault key cannot be used.
              </p>
            )}
            {authNotice && <p className="hint" role="status">{authNotice}</p>}
          </div>
          <Field label="Additional authentication methods">
            <ThemedSelect label="Additional authentication methods" value={['password', 'private_key'].includes(form.authMethod) ? '' : form.authMethod}
              onChange={(value) => { setAuthNotice(null); if (value) { setForm((previous) => ({ ...previous, authMethod: value as AuthMethod, privateKeyPath: '' })); } }}
              options={[{ value: '', label: 'Password or private key above' },
                { value: 'auto', label: 'Automatic / multi-factor (OpenSSH)' },
                { value: 'keyboard_interactive', label: 'Keyboard-interactive / OTP' },
                { value: 'agent', label: 'SSH agent' },
                { value: 'certificate', label: 'OpenSSH user certificate' },
                { value: 'security_key', label: 'FIDO2 / security key' },
                { value: 'smart_card', label: 'Smart card / PKCS#11' },
                { value: 'gssapi', label: 'Kerberos / GSSAPI' },
                { value: 'host_based', label: 'Host-based authentication' }]} />
          </Field>
          {form.authMethod !== 'password' && form.authMethod !== 'private_key' ? (
            <>
              <p className="hint">Uses your system OpenSSH client and SSH configuration. Passwords, OTPs and PINs are requested when connecting. Server-required MFA steps are supported.</p>
              {form.authMethod === 'agent' && <p className="hint">Start your SSH agent and load the required key. Agent-backed certificates and hardware keys can also be used.</p>}
              {form.authMethod === 'gssapi' && <p className="hint">Requires a GSSAPI-capable OpenSSH build and a valid Kerberos ticket. Use the server DNS name that matches its service principal.</p>}
              {form.authMethod === 'host_based' && <p className="hint">Requires ssh-keysign, local host keys and server-side host-based trust.</p>}
              {form.authMethod === 'security_key' && <p className="hint">Requires a FIDO-capable OpenSSH build and the token. Load its key into your agent or select the local security-key identity file below.</p>}
              {form.authMethod === 'certificate' && <p className="hint">Enter the local private-key path. OpenSSH reads the matching certificate from &lt;key-path&gt;-cert.pub, or CertificateFile in your SSH config.</p>}
              {['auto', 'certificate', 'security_key', 'smart_card'].includes(form.authMethod) && <Field label={form.authMethod === 'smart_card' ? 'PKCS#11 provider path (optional)' : 'Local identity file (optional except for certificates)'}>
                <input value={form.privateKeyPath} onChange={(e) => set('privateKeyPath')(e.target.value)} placeholder={form.authMethod === 'smart_card' ? 'Provider DLL / shared library, or configure PKCS11Provider' : 'Local file path, or use IdentityFile in SSH config'} />
              </Field>}
            </>
          ) : form.authMethod === 'password' ? (
            <Field label="Password" hint={hasSavedPassword ? 'Saved in your encrypted vault. Click the eye to reveal it; leave blank to keep it.' : 'Stored inside your encrypted vault.'}>
              <PasswordInput
                value={password}
                placeholder={savedPlaceholder}
                disabled={busy}
                onChange={setPassword}
                loadSaved={hasSavedPassword && host ? () => hostRevealPassword(host.id) : undefined}
              />
            </Field>
          ) : (
            <>
              <Field label="SSH key" hint="Select a key from your encrypted vault.">
                <ThemedSelect label="SSH key" value={form.privateKeyPath} disabled={keysLoading}
                  options={[{ value: '', label: keysLoading ? 'Loading keys…' : 'Choose an SSH key…' },
                    ...(form.privateKeyPath && !keys.some((key) => form.privateKeyPath === `vault://key:${key.id}`) ? [{ value: form.privateKeyPath, label: form.privateKeyPath.startsWith('vault://key:') ? 'Previously selected key (unavailable)' : form.privateKeyPath.startsWith('vault://') ? 'Existing key saved for this host' : 'Existing key file' }] : []),
                    ...keys.map((key) => ({ value: `vault://key:${key.id}`, label: `${key.name} · ${key.algorithm}` }))]}
                  onChange={(value) => set('privateKeyPath')(value)} />
              </Field>
              {keyError && <p role="alert" className="banner" data-tone="danger">{keyError}</p>}
              {!keysLoading && !keyError && keys.length === 0 && <p className="hint">No managed SSH keys yet. Generate or import one in SSH Keys, then return to this profile.</p>}
              {form.privateKeyPath && !form.privateKeyPath.startsWith('vault://') && <p className="hint">This profile uses an existing key file. Import it in SSH Keys to reuse it across profiles.</p>}
              {onManageKeys && <button className="btn btn-sm" type="button" onClick={onManageKeys}>
                <KeyIcon size={14} /> {keys.length === 0 ? 'Add SSH key' : 'Manage SSH keys'}
              </button>}

            </>
          )}
        </div>

        <div className="form-section">
          <details className="advanced">
            <summary>
              <ChevronIcon size={14} /> Advanced
            </summary>
            <div className="form-section">
              <div className="field-grid">
                <label className="field">
                  Connect timeout (seconds)
                  <input
                    value={form.connectTimeoutSeconds}
                    onChange={(e) => set('connectTimeoutSeconds')(e.target.value)}
                  />
                </label>
                <label className="field">
                  Keepalive (seconds, 0 disables)
                  <input value={form.keepAliveSeconds} onChange={(e) => set('keepAliveSeconds')(e.target.value)} />
                </label>
              </div>
              <label className="field">
                Terminal type
                <input value={form.terminalType} onChange={(e) => set('terminalType')(e.target.value)} />
              </label>
              <label className="field">
                Notes
                <textarea rows={3} value={form.notes} onChange={(e) => set('notes')(e.target.value)} />
              </label>
              {host && (
                <div className="field">
                  <span>Sudo password</span>
                  <span className="hint">
                    Saved only when you tick "Remember for this host" while approving a root command.
                  </span>
                  <div>
                    <button type="button" className="btn btn-sm" onClick={() => void forgetSudo()}>
                      Forget saved sudo password
                    </button>
                  </div>
                  {sudoNote && (
                    <span role="status" className="hint">
                      {sudoNote}
                    </span>
                  )}
                </div>
              )}
            </div>
          </details>
        </div>
      </form>
    </Drawer>
  );
}
