import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as ipc from '../ipc';
import { matchHosts, type MatchRow } from './teleportMatch';
import {
  applyTeleportCopies,
  cancelTeleportOnboarding,
  copyIdentity,
  planTeleportOnboarding,
  readLedger,
  rememberLedger,
  resetTeleportOnboardingForTests,
  runTeleportOnboarding,
  sessionKey,
  teleportNotice,
  TELEPORT_ONBOARDING_EVENT,
  type CopyRow,
  type OnboardingResult,
} from './teleportOnboarding';

const cluster = 'teleport.dwarapala.id';
const identity = `${cluster}|automation.${cluster}|psg`;

const active: ipc.TeleportActiveSession = {
  username: 'tomgre',
  cluster,
  roles: ['access'],
  logins: ['psg'],
  validUntil: '2999-01-01T00:00:00Z',
  expired: false,
  proxy: `${cluster}:443`,
};

const teleportReady: ipc.TeleportStatus = {
  enabled: true,
  updateMode: 'manual',
  customPath: null,
  managedPath: '/home/test/.local/share/selai/teleport/tsh',
  platform: 'linux/amd64',
  supported: true,
  supportMessage: null,
  binary: {
    path: '/home/test/.local/share/selai/teleport/tsh',
    source: 'managed',
    version: '17.1.0',
  },
  recommendedVersion: null,
  latestPublishedAt: null,
  updateAvailable: false,
  autoUpdateReady: false,
  lastCheckAtMs: null,
  lastError: null,
  lastDetails: null,
};

function sessionStatus(
  overrides: Partial<ipc.TeleportActiveSession> = {},
): ipc.TeleportSessionStatus {
  return {
    enabled: true,
    state: 'active',
    verificationUrl: null,
    prompt: null,
    error: null,
    active: { ...active, ...overrides },
  };
}

function host(overrides: Partial<ipc.HostView> = {}): ipc.HostView {
  return {
    id: 'host-1',
    label: 'automation',
    groupId: null,
    proxyId: null,
    teleportProfileId: null,
    hostname: '100.122.81.18',
    port: 22,
    username: 'psg',
    authMethod: 'auto',
    privateKeyPath: null,
    connectTimeoutSeconds: 15,
    keepAliveSeconds: 30,
    terminalType: 'xterm-256color',
    notes: null,
    credentialConfigured: false,
    passwordConfigured: false,
    updatedAtMs: 1,
    lastConnectedAtMs: null,
    archived: false,
    kind: 'ssh',
    ...overrides,
  };
}

function node(overrides: Partial<ipc.TeleportNode> = {}): ipc.TeleportNode {
  return {
    id: 'node-1',
    hostname: 'automation',
    addr: '10.1.1.66:3022',
    subKind: 'agent',
    ...overrides,
  };
}

function profile(overrides: Partial<ipc.TeleportProfile> = {}): ipc.TeleportProfile {
  return {
    id: 'tp-1',
    proxy: `${cluster}:443`,
    cluster,
    user: 'tomgre',
    ...overrides,
  };
}

function listen(): { results: OnboardingResult[]; stop: () => void } {
  const results: OnboardingResult[] = [];
  const listener = (event: Event) => {
    results.push((event as CustomEvent<OnboardingResult>).detail);
  };
  window.addEventListener(TELEPORT_ONBOARDING_EVENT, listener);
  return { results, stop: () => window.removeEventListener(TELEPORT_ONBOARDING_EVENT, listener) };
}

function copyRow(overrides: Partial<ipc.HostView> = {}): CopyRow {
  const source = host(overrides);
  const row = matchHosts([source], [node()], cluster, ['psg'])[0] as MatchRow;
  return { row, identity: copyIdentity(cluster, row.target!, row.host.username) };
}

beforeEach(() => {
  window.localStorage.clear();
  resetTeleportOnboardingForTests();
  vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportReady);
  vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue(sessionStatus());
  vi.spyOn(ipc, 'teleportNodeList').mockResolvedValue([node()]);
  vi.spyOn(ipc, 'hostList').mockResolvedValue({ items: [host()], nextCursor: null });
  vi.spyOn(ipc, 'teleportProfileList').mockResolvedValue([]);
  vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(profile());
  vi.spyOn(ipc, 'hostSave').mockResolvedValue(host({ id: 'copy-1' }));
  vi.spyOn(ipc, 'hostArchive').mockResolvedValue();
  vi.spyOn(ipc, 'sshConfigRead').mockRejectedValue(new Error('the auto path must not read ssh config'));
  vi.spyOn(ipc, 'teleportProfileAssign').mockRejectedValue(new Error('the auto path must not reassign'));
});

afterEach(() => vi.restoreAllMocks());

describe('planTeleportOnboarding', () => {
  function plan(overrides: Partial<Parameters<typeof planTeleportOnboarding>[0]> = {}) {
    return planTeleportOnboarding({
      hosts: [host()],
      nodes: [node()],
      session: active,
      profiles: [],
      ledger: new Set(),
      ...overrides,
    });
  }

  it('writes one copy for a strong label match with the agent port', () => {
    const result = plan();
    expect(result.writes).toHaveLength(1);
    expect(result.writes[0]!.identity).toBe(identity);
    expect(result.writes[0]!.row.target).toEqual({
      hostname: `automation.${cluster}`,
      port: 3022,
    });
    expect(result.remember).toEqual([]);
  });

  it('uses the addr port for an OpenSSH node', () => {
    const result = plan({ nodes: [node({ subKind: 'openssh', addr: '10.1.1.66:2222' })] });
    expect(result.writes[0]!.row.target).toEqual({
      hostname: `automation.${cluster}`,
      port: 2222,
    });
  });

  it('writes for a hostname match whose label does not match', () => {
    const result = plan({
      hosts: [host({ label: 'web box', hostname: `automation.${cluster}` })],
    });
    expect(result.writes).toHaveLength(1);
    expect(result.writes[0]!.row.matchedBy).toBe('hostname');
  });

  it('does not write when Teleport does not allow the login', () => {
    const result = plan({ session: { ...active, logins: ['root'] } });
    expect(result.writes).toEqual([]);
  });

  it('does not write for an IP-only row', () => {
    const result = plan({
      hosts: [host({ label: 'Direct automation', hostname: '10.9.9.9' })],
      nodes: [node({ addr: '10.9.9.9:3022' })],
    });
    expect(result.writes).toEqual([]);
  });

  it('does not write for an ambiguous row', () => {
    const result = plan({
      hosts: [host({ label: 'web', hostname: `web.${cluster}` })],
      nodes: [node({ id: 'web-a', hostname: 'web' }), node({ id: 'web-b', hostname: 'web' })],
    });
    expect(result.writes).toEqual([]);
  });

  it('does not write for a host with no matching server', () => {
    const result = plan({ hosts: [host({ label: 'none', hostname: '10.3.3.3' })] });
    expect(result.writes).toEqual([]);
  });

  it('does not write an existing copy and remembers its identity', () => {
    const copy = host({
      id: 'copy-1',
      label: 'automation teleport',
      teleportProfileId: 'tp-1',
      hostname: `automation.${cluster}`,
      username: 'psg',
    });
    const result = plan({ hosts: [host(), copy], profiles: [profile()] });
    expect(result.writes).toEqual([]);
    expect(result.remember).toEqual([identity]);
  });

  it('does not write an identity the ledger already has', () => {
    const result = plan({ ledger: new Set([identity]) });
    expect(result.writes).toEqual([]);
  });

  it('writes once when two sources share one identity', () => {
    const result = plan({
      hosts: [host(), host({ id: 'host-2' })],
    });
    expect(result.writes).toHaveLength(1);
    expect(result.writes[0]!.row.host.id).toBe('host-1');
  });

  it('never uses archived, proxied, Teleport, or local entries as sources', () => {
    const result = plan({
      hosts: [
        host(),
        host({ id: 'archived', archived: true }),
        host({ id: 'proxied', proxyId: 'proxy-1' }),
        host({ id: 'teleport', teleportProfileId: 'tp-1' }),
        host({ id: 'local', kind: 'local' }),
      ],
    });
    expect(result.writes.map((copy) => copy.row.host.id)).toEqual(['host-1']);
  });

  it('reads a corrupt ledger as an empty set', () => {
    window.localStorage.setItem('selai.teleport.onboarded', '{not json');
    expect(readLedger().size).toBe(0);
  });

  it('round-trips identities through the ledger', () => {
    rememberLedger(['one', 'two']);
    rememberLedger(['two', 'three']);
    expect([...readLedger()].sort()).toEqual(['one', 'three', 'two']);
  });
});

describe('runTeleportOnboarding', () => {
  it('writes the exact hostSave input and records the ledger', async () => {
    const dispatch = vi.spyOn(window, 'dispatchEvent');
    const events = listen();
    const result = await runTeleportOnboarding('start');

    expect(result.reason).toBe('added');
    expect(result.cluster).toBe(cluster);
    expect(result.added).toEqual([{ label: 'automation teleport', identity }]);
    const save = vi.mocked(ipc.hostSave);
    expect(save).toHaveBeenCalledTimes(1);
    const input = save.mock.calls[0]![0];
    expect(input).toEqual({
      label: 'automation teleport',
      groupId: null,
      hostname: `automation.${cluster}`,
      port: 3022,
      username: 'psg',
      authMethod: 'auto',
      privateKeyPath: null,
      connectTimeoutSeconds: 15,
      keepAliveSeconds: 30,
      terminalType: 'xterm-256color',
      notes: 'Teleport copy of automation (psg@100.122.81.18:22). Node node-1.',
      teleportAssignment: { profileId: 'tp-1' },
    });
    expect(JSON.stringify(input)).not.toContain('host-1');
    expect(ipc.hostArchive).not.toHaveBeenCalled();
    expect(ipc.teleportProfileAssign).not.toHaveBeenCalled();
    expect(readLedger().has(identity)).toBe(true);
    expect(dispatch.mock.calls.filter(([event]) => event.type === ipc.HOSTS_CHANGED)).toHaveLength(1);
    expect(events.results).toHaveLength(1);
    expect(events.results[0]?.added).toEqual([{ label: 'automation teleport', identity }]);
    events.stop();
  });

  it('reuses an existing profile instead of saving a new one', async () => {
    vi.mocked(ipc.teleportProfileList).mockResolvedValue([profile()]);
    await runTeleportOnboarding('start');
    expect(ipc.teleportProfileSave).not.toHaveBeenCalled();
    expect(vi.mocked(ipc.hostSave).mock.calls[0]![0].teleportAssignment).toEqual({ profileId: 'tp-1' });
  });

  it('stops at the status check when Teleport is disabled or tsh is missing', async () => {
    vi.mocked(ipc.teleportStatus).mockResolvedValue({ ...teleportReady, enabled: false });
    expect((await runTeleportOnboarding('start')).reason).toBe('no-session');
    expect(ipc.teleportSessionStatus).not.toHaveBeenCalled();

    vi.mocked(ipc.teleportStatus).mockResolvedValue({ ...teleportReady, binary: null });
    expect((await runTeleportOnboarding('start')).reason).toBe('no-session');
    expect(ipc.teleportSessionStatus).not.toHaveBeenCalled();
    expect(ipc.hostSave).not.toHaveBeenCalled();
  });

  it('stops before the node list for expired and idle sessions', async () => {
    vi.mocked(ipc.teleportSessionStatus).mockResolvedValue(sessionStatus({ expired: true }));
    expect((await runTeleportOnboarding('start')).reason).toBe('no-session');

    vi.mocked(ipc.teleportSessionStatus).mockResolvedValue({ ...sessionStatus(), active: null });
    expect((await runTeleportOnboarding('start')).reason).toBe('no-session');
    expect(ipc.teleportNodeList).not.toHaveBeenCalled();
    expect(ipc.hostSave).not.toHaveBeenCalled();
  });

  it('dispatches the actionable notice when tsh reports no proxy', async () => {
    vi.mocked(ipc.teleportSessionStatus).mockResolvedValue(sessionStatus({ proxy: null }));
    const events = listen();
    const result = await runTeleportOnboarding('start');

    expect(result.reason).toBe('no-proxy');
    expect(ipc.teleportNodeList).not.toHaveBeenCalled();
    expect(teleportNotice(result)?.text).toContain('did not report the proxy address');
    expect(events.results[0]?.reason).toBe('no-proxy');
    events.stop();
  });

  it('writes nothing when the session key changes on the second check', async () => {
    const changed = sessionStatus({ validUntil: '2998-01-01T00:00:00Z' });
    vi.mocked(ipc.teleportSessionStatus)
      .mockResolvedValueOnce(sessionStatus())
      .mockResolvedValueOnce(changed)
      .mockResolvedValue(sessionStatus({ validUntil: '2998-01-01T00:00:00Z', expired: true }));
    const result = await runTeleportOnboarding('start');

    expect(result.reason).toBe('no-session');
    expect(ipc.hostSave).not.toHaveBeenCalled();
    // The run asked for a retry, which stops on the now expired session.
    await vi.waitFor(() => expect(ipc.teleportStatus).toHaveBeenCalledTimes(2));
  });

  it('writes nothing when the session changes inside the writer lock', async () => {
    const changed = sessionStatus({ validUntil: '2998-01-01T00:00:00Z' });
    vi.mocked(ipc.teleportSessionStatus)
      .mockResolvedValueOnce(sessionStatus())
      .mockResolvedValueOnce(sessionStatus())
      .mockResolvedValueOnce(changed)
      .mockResolvedValue(sessionStatus({ validUntil: '2998-01-01T00:00:00Z', expired: true }));
    const result = await runTeleportOnboarding('start');

    expect(result.reason).toBe('no-session');
    expect(ipc.hostSave).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(ipc.teleportStatus).toHaveBeenCalledTimes(2));
  });

  it('keeps other rows after one failure and clears the throttle to retry', async () => {
    vi.mocked(ipc.hostList).mockResolvedValue({
      items: [host(), host({ id: 'host-2', label: 'db', hostname: '100.122.81.19' })],
      nextCursor: null,
    });
    vi.mocked(ipc.teleportNodeList).mockResolvedValue([
      node(),
      node({ id: 'node-2', hostname: 'db', addr: '10.1.1.67:3022' }),
    ]);
    const save = vi.mocked(ipc.hostSave);
    save
      .mockRejectedValueOnce({ code: 'STORAGE_BUSY', message: 'database is busy' })
      .mockResolvedValue(host({ id: 'copy-2' }));

    const result = await runTeleportOnboarding('start');
    expect(result.reason).toBe('partial');
    expect(result.added.map((item) => item.label)).toEqual(['db teleport']);
    expect(result.failed).toEqual([{
      label: 'automation',
      identity,
      error: 'STORAGE_BUSY: database is busy',
    }]);
    const ledger = readLedger();
    expect(ledger.has(identity)).toBe(false);
    expect(ledger.has(`${cluster}|db.${cluster}|psg`)).toBe(true);

    save.mockResolvedValue(host({ id: 'copy-1' }));
    const retry = await runTeleportOnboarding('focus');
    expect(retry.reason).toBe('added');
    expect(save).toHaveBeenCalledTimes(3);
  });

  it('writes no host when the profile save fails and retries on focus', async () => {
    vi.mocked(ipc.teleportProfileSave).mockRejectedValue({
      code: 'INTERNAL',
      message: 'profile write failed',
    });
    const result = await runTeleportOnboarding('start');

    expect(result.reason).toBe('profile-failed');
    expect(result.cluster).toBe(cluster);
    expect(ipc.hostSave).not.toHaveBeenCalled();
    expect(teleportNotice(result)?.text).toContain('profile write failed');

    vi.mocked(ipc.teleportProfileSave).mockResolvedValue(profile());
    const retry = await runTeleportOnboarding('focus');
    expect(retry.reason).toBe('added');
    expect(ipc.hostSave).toHaveBeenCalledTimes(1);
  });

  it('shares one run between concurrent triggers', async () => {
    let releaseNodes: (nodes: ipc.TeleportNode[]) => void = () => {};
    vi.mocked(ipc.teleportNodeList).mockReturnValue(new Promise((resolve) => {
      releaseNodes = resolve;
    }));
    const first = runTeleportOnboarding('start');
    const second = runTeleportOnboarding('session');

    expect(second).toBe(first);
    expect(ipc.teleportStatus).toHaveBeenCalledTimes(1);
    releaseNodes([node()]);
    const result = await first;

    expect(result.reason).toBe('added');
    expect(ipc.hostSave).toHaveBeenCalledTimes(1);
    // The trailing run stops on the ledger and writes nothing.
    await vi.waitFor(() => expect(ipc.teleportNodeList).toHaveBeenCalledTimes(2));
    expect(ipc.hostSave).toHaveBeenCalledTimes(1);
  });

  it('writes nothing when cancelled during the node list', async () => {
    let releaseNodes: (nodes: ipc.TeleportNode[]) => void = () => {};
    vi.mocked(ipc.teleportNodeList).mockReturnValue(new Promise((resolve) => {
      releaseNodes = resolve;
    }));
    const events = listen();
    const run = runTeleportOnboarding('start');
    await vi.waitFor(() => expect(ipc.teleportNodeList).toHaveBeenCalled());

    cancelTeleportOnboarding();
    releaseNodes([node()]);
    const result = await run;

    expect(result.reason).toBe('cancelled');
    expect(ipc.hostSave).not.toHaveBeenCalled();
    expect(events.results).toEqual([]);
    events.stop();
  });

  it('does not recreate a copy the ledger already recorded', async () => {
    rememberLedger([identity]);
    const result = await runTeleportOnboarding('start');

    expect(result.reason).toBe('unchanged');
    expect(ipc.hostSave).not.toHaveBeenCalled();
  });

  it('blocks a duplicate found in fresh host and profile data inside the lock', async () => {
    const copy = host({
      id: 'copy-1',
      label: 'automation teleport',
      teleportProfileId: 'tp-1',
      hostname: `automation.${cluster}`,
      username: 'psg',
    });
    vi.mocked(ipc.hostList)
      .mockResolvedValueOnce({ items: [host()], nextCursor: null })
      .mockResolvedValue({ items: [host(), copy], nextCursor: null });
    vi.mocked(ipc.teleportProfileList)
      .mockResolvedValueOnce([])
      .mockResolvedValue([profile()]);

    const result = await runTeleportOnboarding('start');
    expect(result.reason).toBe('unchanged');
    expect(ipc.hostSave).not.toHaveBeenCalled();
  });

  it('serializes manual and automatic writes without a duplicate', async () => {
    let hosts: ipc.HostView[] = [host()];
    let profiles: ipc.TeleportProfile[] = [];
    vi.mocked(ipc.hostList).mockImplementation(async () => ({ items: hosts, nextCursor: null }));
    vi.mocked(ipc.teleportProfileList).mockImplementation(async () => profiles);
    vi.mocked(ipc.teleportProfileSave).mockImplementation(async () => {
      const saved = profile();
      profiles = [...profiles, saved];
      return saved;
    });
    vi.mocked(ipc.hostSave).mockImplementation(async (input) => {
      const saved = host({
        id: `copy-${hosts.length}`,
        label: input.label,
        teleportProfileId: 'tp-1',
        hostname: input.hostname,
        port: input.port,
        username: input.username,
      });
      hosts = [...hosts, saved];
      return saved;
    });

    let releaseSession: () => void = () => {};
    vi.mocked(ipc.teleportSessionStatus)
      .mockResolvedValueOnce(sessionStatus())
      .mockImplementationOnce(() => new Promise((resolve) => {
        releaseSession = () => resolve(sessionStatus());
      }))
      .mockResolvedValue(sessionStatus());

    const automatic = runTeleportOnboarding('start');
    await vi.waitFor(() => expect(ipc.teleportNodeList).toHaveBeenCalled());

    const manual = await applyTeleportCopies({
      session: active,
      proxy: `${cluster}:443`,
      copies: [copyRow()],
      expectedSessionKey: sessionKey(active),
    });
    expect(manual.added).toHaveLength(1);
    expect(ipc.hostSave).toHaveBeenCalledTimes(1);

    releaseSession();
    const result = await automatic;
    expect(result.reason).toBe('unchanged');
    expect(ipc.hostSave).toHaveBeenCalledTimes(1);
  });

  it('stops a focus run when the session key did not change', async () => {
    await runTeleportOnboarding('start');
    expect(ipc.teleportNodeList).toHaveBeenCalledTimes(1);

    const result = await runTeleportOnboarding('focus');
    expect(result.reason).toBe('unchanged');
    expect(ipc.teleportNodeList).toHaveBeenCalledTimes(1);
    expect(ipc.teleportStatus).toHaveBeenCalledTimes(2);
  });

  it('never reads the SSH config from any trigger', async () => {
    await runTeleportOnboarding('start');
    await runTeleportOnboarding('session');
    await runTeleportOnboarding('import');
    await runTeleportOnboarding('focus');
    expect(ipc.sshConfigRead).not.toHaveBeenCalled();
    const source = readFileSync('src/tabs/teleportOnboarding.ts', 'utf8');
    expect(source).not.toContain('parseSshConfig');
  });
});

describe('applyTeleportCopies', () => {
  it('drops a queued write when the vault locks before its turn', async () => {
    let releaseSave: (value: ipc.HostView) => void = () => {};
    vi.mocked(ipc.hostSave).mockImplementationOnce(() => new Promise((resolve) => {
      releaseSave = resolve;
    }));
    let version = 0;
    const first = applyTeleportCopies({
      session: active,
      proxy: `${cluster}:443`,
      copies: [copyRow()],
      expectedSessionKey: sessionKey(active),
      getGeneration: () => version,
    });
    await vi.waitFor(() => expect(ipc.hostSave).toHaveBeenCalledTimes(1));

    const queued = applyTeleportCopies({
      session: active,
      proxy: `${cluster}:443`,
      copies: [copyRow()],
      expectedSessionKey: sessionKey(active),
      getGeneration: () => version,
    });
    version += 1;
    releaseSave(host({ id: 'copy-1' }));

    expect((await first).added).toHaveLength(1);
    await expect(queued).resolves.toEqual({ added: [], failed: [] });
    expect(ipc.hostSave).toHaveBeenCalledTimes(1);
  });
});

describe('teleportNotice', () => {
  function result(overrides: Partial<OnboardingResult>): OnboardingResult {
    return {
      trigger: 'start',
      reason: 'unchanged',
      cluster,
      added: [],
      failed: [],
      ...overrides,
    };
  }

  it('summarizes an added run and keeps the label list bounded', () => {
    const added = Array.from({ length: 20 }, (_, index) => ({
      label: `host ${index + 1}`,
      identity: `id-${index}`,
    }));
    const notice = teleportNotice(result({ reason: 'added', added }));
    expect(notice?.tone).toBe('success');
    expect(notice?.text).toContain('Added 20 Teleport hosts');
    expect(notice?.text).toContain('host 1, host 2, host 3, and 17 more');
    expect(notice?.text).toContain('Your direct hosts are unchanged.');
    expect(notice?.text).not.toContain('host 4');
  });

  it('reports partial and failed runs as danger with the retry sentence', () => {
    const failed = [{ label: 'db', identity: 'id', error: 'SSH_AUTH_FAILED: no' }];
    const partial = teleportNotice(result({
      reason: 'partial',
      added: [{ label: 'web teleport', identity: 'id-2' }],
      failed,
    }));
    expect(partial?.tone).toBe('danger');
    expect(partial?.text).toContain('Could not add 1: db: SSH_AUTH_FAILED: no.');
    expect(partial?.text).toContain('Selai tries again when you return to the window.');

    const failedOnly = teleportNotice(result({ reason: 'failed', failed }));
    expect(failedOnly?.tone).toBe('danger');
    expect(failedOnly?.text).toContain('Could not add Teleport hosts: db: SSH_AUTH_FAILED: no.');
  });

  it('keeps the no-proxy and profile-failed instructions', () => {
    expect(teleportNotice(result({ reason: 'no-proxy' }))?.text)
      .toContain('In Settings > Teleport, select Log out, then sign in again with the proxy address.');
    expect(teleportNotice(result({
      reason: 'profile-failed',
      failed: [{ label: cluster, identity: '', error: 'INTERNAL: no' }],
    }))?.text).toContain('Select Review hosts in Settings > Teleport to try again.');
  });

  it('returns no notice for quiet reasons', () => {
    for (const reason of ['no-session', 'unchanged', 'cancelled', 'error'] as const) {
      expect(teleportNotice(result({ reason }))).toBeNull();
    }
  });
});
