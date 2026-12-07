import { describe, expect, it } from 'vitest';
import type { HostView, TeleportNode, TeleportProfile } from '../ipc';
import {
  addrIp,
  copyLabel,
  copyTarget,
  isDirectHost,
  matchHosts,
} from './teleportMatch';

const cluster = 'teleport.dwarapala.id';

function host(overrides: Partial<HostView> = {}): HostView {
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

function node(overrides: Partial<TeleportNode> = {}): TeleportNode {
  return {
    id: 'node-1',
    hostname: 'automation',
    addr: '10.1.1.66:3022',
    subKind: 'agent',
    ...overrides,
  };
}

function profile(overrides: Partial<TeleportProfile> = {}): TeleportProfile {
  return {
    id: 'tp-1',
    proxy: 'teleport.dwarapala.id:443',
    cluster,
    user: 'tomgre',
    ...overrides,
  };
}

describe('matchHosts', () => {
  it('matches an imported alias by label and builds the Teleport target (AC1)', () => {
    const rows = matchHosts([host()], [node()], cluster, ['psg']);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.status).toBe('match');
    expect(rows[0]!.matchedBy).toBe('label');
    expect(rows[0]!.checked).toBe(true);
    expect(rows[0]!.target).toEqual({ hostname: 'automation.teleport.dwarapala.id', port: 3022 });
  });

  it('keeps an IP-only match unchecked (AC2)', () => {
    const rows = matchHosts(
      [host({ label: 'Direct automation', hostname: '10.9.9.9' })],
      [node({ hostname: 'automation', addr: '10.9.9.9:3022' })],
      cluster,
      ['psg'],
    );
    expect(rows[0]!.status).toBe('ip-only');
    expect(rows[0]!.matchedBy).toBe('ip');
    expect(rows[0]!.checked).toBe(false);
    expect(rows[0]!.note).toContain('Same IP only. Check this match.');
  });

  it('marks two hosts that share one IP through K3 only as ambiguous (AC2)', () => {
    const rows = matchHosts(
      [
        host({ id: 'a', label: 'Direct one', hostname: '10.9.9.9' }),
        host({ id: 'b', label: 'Direct two', hostname: '10.9.9.9' }),
      ],
      [node({ hostname: 'automation', addr: '10.9.9.9:3022' })],
      cluster,
      ['psg'],
    );
    expect(rows.map((row) => row.status)).toEqual(['ambiguous', 'ambiguous']);
    expect(rows.every((row) => !row.checked)).toBe(true);
  });

  it('reports no match and leaves the picker list empty (AC2)', () => {
    const rows = matchHosts([host({ label: 'none', hostname: '10.3.3.3' })], [node()], cluster, ['psg']);
    expect(rows[0]!.status).toBe('none');
    expect(rows[0]!.note).toContain('No matching server.');
    expect(rows[0]!.candidates).toEqual([]);
    expect(rows[0]!.checked).toBe(false);
  });

  it('marks two hostname candidates as ambiguous (AC2)', () => {
    const hostname = 'web.teleport.dwarapala.id';
    const rows = matchHosts(
      [host({ label: 'web', hostname })],
      [
        node({ id: 'web-a', hostname: 'web' }),
        node({ id: 'web-b', hostname: 'web' }),
      ],
      cluster,
      ['psg'],
    );
    expect(rows[0]!.status).toBe('ambiguous');
    expect(rows[0]!.candidates).toHaveLength(2);
    expect(rows[0]!.checked).toBe(false);
  });

  it('warns when the login is missing from the session (AC4)', () => {
    const rows = matchHosts([host()], [node()], cluster, ['root']);
    expect(rows[0]!.status).toBe('match');
    expect(rows[0]!.loginAllowed).toBe(false);
    expect(rows[0]!.checked).toBe(false);
    expect(rows[0]!.note).toContain('Teleport does not allow login psg.');
  });

  it('marks a second review run as already added (AC6)', () => {
    const teleportHost = host({
      id: 'copy-1',
      label: 'automation teleport',
      teleportProfileId: 'tp-1',
      hostname: 'automation.teleport.dwarapala.id',
      username: 'psg',
    });
    const rows = matchHosts([host()], [node()], cluster, ['psg'], {
      hosts: [teleportHost],
      profiles: [profile()],
    });
    expect(rows[0]!.status).toBe('already');
    expect(rows[0]!.checked).toBe(false);
  });

  it('excludes proxy, Teleport, local, and archived hosts', () => {
    const rows = matchHosts(
      [
        host({ id: 'direct' }),
        host({ id: 'proxy', proxyId: 'proxy-1' }),
        host({ id: 'teleport', teleportProfileId: 'tp-1' }),
        host({ id: 'local', kind: 'local' }),
        host({ id: 'archived', archived: true }),
      ],
      [node()],
      cluster,
      ['psg'],
    );
    expect(rows.map((row) => row.host.id)).toEqual(['direct']);
  });

  it('never matches loopback or empty node addresses through K3', () => {
    for (const address of ['', '127.0.0.1:22', '[::1]:3022', '0.0.0.0:3022']) {
      expect(addrIp(address)).toBeNull();
    }
    const rows = matchHosts(
      [host({ label: 'loopback', hostname: '127.0.0.1' })],
      [node({ hostname: 'other', addr: '127.0.0.1:3022' })],
      cluster,
      ['psg'],
    );
    expect(rows[0]!.status).toBe('none');
  });
});

describe('copyTarget', () => {
  it('falls back to the node UUID when two nodes share a hostname (AC3)', () => {
    const nodes = [
      node({ id: 'aaaa-1111', hostname: 'web' }),
      node({ id: 'bbbb-2222', hostname: 'web' }),
    ];
    expect(copyTarget(nodes[0]!, nodes, cluster).hostname).toBe('aaaa-1111.teleport.dwarapala.id');
    expect(copyTarget(nodes[1]!, nodes, cluster).hostname).toBe('bbbb-2222.teleport.dwarapala.id');
  });

  it('falls back to the node UUID when the hostname is not a DNS name (AC3)', () => {
    const nodes = [node({ id: 'my-node', hostname: 'my_box' })];
    expect(copyTarget(nodes[0]!, nodes, cluster).hostname).toBe('my-node.teleport.dwarapala.id');
  });

  it('keeps the addr port for openssh nodes and uses 3022 for agents (AC3)', () => {
    const openssh = [node({ id: 'legacy', hostname: 'legacy', addr: '10.0.0.9:2222', subKind: 'openssh' })];
    expect(copyTarget(openssh[0]!, openssh, cluster).port).toBe(2222);
    const agent = [node({ id: 'agent', hostname: 'agent', addr: '10.1.1.66:3022', subKind: 'agent' })];
    expect(copyTarget(agent[0]!, agent, cluster).port).toBe(3022);
  });
});

describe('isDirectHost', () => {
  it('accepts only unassigned SSH hosts', () => {
    expect(isDirectHost(host())).toBe(true);
    expect(isDirectHost(host({ proxyId: 'proxy-1' }))).toBe(false);
    expect(isDirectHost(host({ teleportProfileId: 'tp-1' }))).toBe(false);
    expect(isDirectHost(host({ archived: true }))).toBe(false);
    expect(isDirectHost(host({ kind: 'local' }))).toBe(false);
  });
});

describe('copyLabel', () => {
  it('adds the teleport suffix and a counter when the label is taken', () => {
    expect(copyLabel('automation', [])).toBe('automation teleport');
    expect(copyLabel('automation', ['automation teleport'])).toBe('automation teleport 2');
    expect(copyLabel('automation', ['automation teleport', 'automation teleport 2']))
      .toBe('automation teleport 3');
  });

  it('truncates a long base so the suffix fits within 48 characters', () => {
    const label = 'a'.repeat(48);
    const result = copyLabel(label, []);
    expect(result).toHaveLength(48);
    expect(result).toBe(`${'a'.repeat(39)} teleport`);
  });
});
