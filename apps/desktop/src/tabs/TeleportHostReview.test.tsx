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
  localStorage.clear();
  vi.spyOn(ipc, 'hostList').mockResolvedValue({ items: [], nextCursor: null });
  vi.spyOn(ipc, 'teleportProfileList').mockResolvedValue([]);
  vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue({
    enabled: true,
    state: 'active',
    verificationUrl: null,
    prompt: null,
    error: null,
    active: session,
  });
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
      `Added 1 Teleport host in ${cluster}: automation teleport. Your direct hosts are unchanged.`,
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

  it('explains the Teleport host, address, and port, and names the match column', async () => {
    provideHosts([host()]);
    renderReview();

    expect(await screen.findByText(/A Teleport host connects through your Teleport cluster/)).toBeVisible();
    expect(screen.getByText(/Its name is usually <node>\.<cluster>/)).toBeVisible();
    expect(screen.getByText(/The port is 3022 for servers that run the Teleport agent/)).toBeVisible();
    expect(screen.getByText(/This list shows every saved direct host/)).toBeVisible();
    expect(screen.getByText('Host label')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Add 1 Teleport host' })).toBeEnabled();
  });

  it('names a hostname match in the Matched by column', async () => {
    provideHosts([host({ label: 'web box', hostname: `automation.${cluster}` })]);
    renderReview();

    expect(await screen.findByText('Host name')).toBeVisible();
  });

  it('shows the partial notice and keeps the drawer open when one row fails', async () => {
    provideHosts([
      host(),
      host({ id: 'host-2', label: 'db', hostname: '100.122.81.19' }),
    ]);
    vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(profile());
    const save = vi.spyOn(ipc, 'hostSave')
      .mockRejectedValueOnce({ code: 'STORAGE_BUSY', message: 'database is busy' })
      .mockResolvedValue(host({ id: 'copy-2' }));
    const onAdded = vi.fn();
    renderReview([
      node(),
      node({ id: 'node-2', hostname: 'db', addr: '10.1.1.67:3022' }),
    ]);

    fireEvent.click(await screen.findByRole('button', { name: 'Add 2 Teleport hosts' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not add 1: automation: STORAGE_BUSY: database is busy.');
    expect(alert).toHaveTextContent('Selai tries again when you return to the window.');
    expect(save).toHaveBeenCalledTimes(2);
    expect(onAdded).not.toHaveBeenCalled();
  });

  it('shows the no-proxy instruction instead of writing', async () => {
    provideHosts([host()]);
    const save = vi.spyOn(ipc, 'hostSave');
    render(
      <TeleportHostReview
        session={{ ...session, proxy: null }}
        nodes={[node()]}
        onClose={vi.fn()}
        onAdded={vi.fn()}
      />,
    );

    fireEvent.click(await screen.findByRole('button', { name: 'Add 1 Teleport host' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'In Settings > Teleport, select Log out, then sign in again with the proxy address.',
    );
    expect(save).not.toHaveBeenCalled();
  });
});
