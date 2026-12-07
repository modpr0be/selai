import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as ipc from '../ipc';
import { chooseSelectValue } from '../ui/selectTestUtils';
import { TeleportHostReview } from './TeleportHostReview';

const cluster = 'teleport.dwarapala.id';

const session: ipc.TeleportActiveSession = {
  username: 'tomgre',
  cluster,
  roles: ['access'],
  logins: ['psg'],
  validUntil: '2999-01-01T00:00:00Z',
  expired: false,
  proxy: `${cluster}:443`,
};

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

function provideHosts(hosts: ipc.HostView[]) {
  vi.spyOn(ipc, 'hostList').mockResolvedValue({ items: hosts, nextCursor: null });
}

function renderReview(nodes: ipc.TeleportNode[] = [node()]) {
  return render(
    <TeleportHostReview
      session={session}
      nodes={nodes}
      onClose={vi.fn()}
      onAdded={vi.fn()}
    />,
  );
}

beforeEach(() => {
  vi.spyOn(ipc, 'hostList').mockResolvedValue({ items: [], nextCursor: null });
  vi.spyOn(ipc, 'teleportProfileList').mockResolvedValue([]);
});

afterEach(() => vi.restoreAllMocks());

describe('TeleportHostReview', () => {
  it('creates a new host copy without the original id or credentials (AC1, AC5)', async () => {
    provideHosts([host()]);
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(profile());
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(host({ id: 'copy-1' }));
    const onAdded = vi.fn();
    render(
      <TeleportHostReview session={session} nodes={[node()]} onClose={vi.fn()} onAdded={onAdded} />,
    );

    const checkbox = await screen.findByRole('checkbox', { name: 'Add Teleport copy of automation' });
    expect(checkbox).toBeChecked();
    const button = screen.getByRole('button', { name: 'Add 1 Teleport host' });
    expect(button).toBeEnabled();
    fireEvent.click(button);

    await waitFor(() => expect(onAdded).toHaveBeenCalledWith(
      'Added 1 Teleport host: automation teleport. Your direct profiles are unchanged.',
    ));
    expect(profileSave).toHaveBeenCalledTimes(1);
    expect(profileSave).toHaveBeenCalledWith({
      proxy: `${cluster}:443`,
      cluster,
      user: 'tomgre',
    });
    expect(save).toHaveBeenCalledTimes(1);
    const input = save.mock.calls[0]![0] as ipc.HostInput;
    expect(input).toMatchObject({
      hostname: `automation.${cluster}`,
      port: 3022,
      authMethod: 'auto',
      label: 'automation teleport',
      username: 'psg',
      teleportAssignment: { profileId: 'tp-1' },
    });
    expect(input).not.toHaveProperty('id');
    expect(input).not.toHaveProperty('password');
    expect(input).not.toHaveProperty('keyPassphrase');
    expect(JSON.stringify(input)).not.toContain('host-1');
  });

  it('shows an already added copy and creates nothing (AC6)', async () => {
    const copy = host({
      id: 'copy-1',
      label: 'automation teleport',
      teleportProfileId: 'tp-1',
      hostname: `automation.${cluster}`,
      username: 'psg',
    });
    provideHosts([host(), copy]);
    vi.mocked(ipc.teleportProfileList).mockResolvedValue([profile()]);
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave');
    const save = vi.spyOn(ipc, 'hostSave');
    renderReview();

    expect(await screen.findByText('Already added')).toBeInTheDocument();
    const checkbox = screen.getByRole('checkbox', { name: 'Add Teleport copy of automation' });
    expect(checkbox).toBeDisabled();
    expect(checkbox).not.toBeChecked();
    const button = screen.getByRole('button', { name: 'Add 0 Teleport hosts' });
    expect(button).toBeDisabled();
    fireEvent.click(button);
    expect(save).not.toHaveBeenCalled();
    expect(profileSave).not.toHaveBeenCalled();
  });

  it('reuses an existing profile instead of saving a new one', async () => {
    provideHosts([host()]);
    vi.mocked(ipc.teleportProfileList).mockResolvedValue([profile()]);
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave');
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(host({ id: 'copy-1' }));
    renderReview();

    fireEvent.click(await screen.findByRole('button', { name: 'Add 1 Teleport host' }));

    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(profileSave).not.toHaveBeenCalled();
    expect(save.mock.calls[0]![0]).toMatchObject({ teleportAssignment: { profileId: 'tp-1' } });
  });

  it('starts an ambiguous row unchecked and checks it after a picker choice', async () => {
    provideHosts([host({ label: 'web', hostname: `web.${cluster}` })]);
    renderReview([
      node({ id: 'web-a', hostname: 'web' }),
      node({ id: 'web-b', hostname: 'web' }),
    ]);

    const checkbox = await screen.findByRole('checkbox', { name: 'Add Teleport copy of web' });
    expect(checkbox).not.toBeChecked();
    const disabled = screen.getByRole('button', { name: 'Add 0 Teleport hosts' });
    expect(disabled).toBeDisabled();

    chooseSelectValue('Teleport server for web', 'web-b');

    expect(screen.getByRole('checkbox', { name: 'Add Teleport copy of web' })).toBeChecked();
    expect(screen.getByRole('button', { name: 'Add 1 Teleport host' })).toBeEnabled();
  });

  it('keeps the add button disabled when nothing is checked', async () => {
    provideHosts([host({ label: 'web', hostname: `web.${cluster}` })]);
    renderReview([
      node({ id: 'web-a', hostname: 'web' }),
      node({ id: 'web-b', hostname: 'web' }),
    ]);
    expect(await screen.findByRole('button', { name: 'Add 0 Teleport hosts' })).toBeDisabled();
  });
});
