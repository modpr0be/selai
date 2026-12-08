import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as ipc from '../ipc';
import { HostForm } from './HostForm';
import { chooseSelectValue } from '../ui/selectTestUtils';

afterEach(() => vi.restoreAllMocks());
beforeEach(() => {
  vi.spyOn(ipc, 'groupList').mockResolvedValue([]);
  vi.spyOn(ipc, 'sshKeyList').mockResolvedValue([{
  id: 'key1', name: 'Work key', algorithm: 'ssh-ed25519', publicKey: 'ssh-ed25519 AAAA',
  fingerprintSha256: 'SHA256:example', createdAtMs: 1,
}]);
  vi.spyOn(ipc, 'teleportStatus').mockResolvedValue({ enabled: false } as ipc.TeleportStatus);
  vi.spyOn(ipc, 'teleportProfileList').mockResolvedValue([]);
});

function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe('HostForm', () => {
  it('preserves an existing key file selection while editing a legacy profile', async () => {
    const host = { id: 'legacy', label: 'Legacy', hostname: 'example.test', username: 'ops', port: 22,
      authMethod: 'private_key', privateKeyPath: 'C:/Users/demo/.ssh/id_ed25519' } as ipc.HostView;
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(host);
    render(<HostForm host={host} onCancel={vi.fn()} onSaved={vi.fn()} />);
    expect(await screen.findByRole('combobox', { name: 'SSH key' })).toHaveAttribute('aria-valuetext', 'Existing key file');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({ privateKeyPath: host.privateKeyPath })));
  });
  it('selects an existing group without offering inline group creation', async () => {
    vi.mocked(ipc.groupList).mockResolvedValue([{ id: 'production', name: 'Production', sortOrder: 0 }]);
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'Web'); fill('Host name or IP', 'example.test'); fill('Username', 'ops');
    await screen.findByRole('combobox', { name: 'Group' });
    chooseSelectValue('Group', 'production');
    expect(screen.queryByRole('button', { name: 'New group' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({ groupId: 'production' })));
  });

  it('reveals a saved password without resubmitting it as an edit', async () => {
    const host = { id: 'saved-host', label: 'Web', hostname: 'example.test', username: 'ops', port: 22,
      authMethod: 'password', credentialConfigured: true, passwordConfigured: true } as ipc.HostView;
    const reveal = vi.spyOn(ipc, 'hostRevealPassword').mockResolvedValue('saved-demo-password');
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(host);
    render(<HostForm host={host} onCancel={vi.fn()} onSaved={vi.fn()} />);
    expect(reveal).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
    await screen.findByDisplayValue('saved-demo-password');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({ password: undefined })));
    expect(screen.queryByDisplayValue('saved-demo-password')).not.toBeInTheDocument();
  });
  it('does not offer a saved password for a key-only profile', () => {
    const host = { id: 'key-host', label: 'Web', hostname: 'example.test', username: 'ops', port: 22,
      authMethod: 'private_key', privateKeyPath: 'vault://key:key1', credentialConfigured: true,
      passwordConfigured: false } as ipc.HostView;
    const reveal = vi.spyOn(ipc, 'hostRevealPassword').mockResolvedValue('should-not-load');
    render(<HostForm host={host} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Password' }));
    const password = screen.getByLabelText('Password') as HTMLInputElement;
    expect(password.placeholder).not.toContain('leave blank to keep');
    expect(screen.queryByText(/Click the eye to reveal it/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(reveal).not.toHaveBeenCalled();
  });
  it('refuses to save an incomplete host without calling Rust', () => {
    const save = vi.spyOn(ipc, 'hostSave');
    render(<HostForm host={null} onCancel={() => {}} onSaved={() => {}} />);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Label is required.');
    expect(save).not.toHaveBeenCalled();
  });

  it('sends the password once and clears it after a successful save', async () => {
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
    const onSaved = vi.fn();
    render(<HostForm host={null} onCancel={() => {}} onSaved={onSaved} />);
    fill('Label', 'production-web');
    fill('Host name or IP', 'web.example.com');
    fill('Username', 'deploy');
    fill('Password', 'correct horse');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(save.mock.calls[0]?.[0]).toMatchObject({ label: "production-web", password: "correct horse" });
    expect(onSaved).toHaveBeenCalledWith(expect.anything(), false);
    expect(screen.queryByDisplayValue('correct horse')).not.toBeInTheDocument();
  });

  it('keeps spaces in the label and opens a terminal with Save & connect', async () => {
    const saved = { id: 'h9', label: 'Production Web' } as ipc.HostView;
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(saved);
    const onSaved = vi.fn();
    render(<HostForm host={null} onCancel={() => {}} onSaved={onSaved} />);
    fill('Label', '  Production Web ');
    fill('Host name or IP', 'web.example.com');
    fill('Username', 'deploy');
    fireEvent.click(screen.getByRole('button', { name: 'Save & connect' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(saved, true));
    expect(save.mock.calls[0]?.[0]).toMatchObject({ label: 'Production Web' });
  });

  it('switches to key authentication without sending a password', async () => {
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
    render(<HostForm host={null} onCancel={() => {}} onSaved={() => {}} />);
    fill('Label', 'db');
    fill('Host name or IP', 'db.example.com');
    fill('Username', 'ops');
    fill('Password', 'typed by mistake');
    fireEvent.click(screen.getByRole('button', { name: 'Private key' }));
    await screen.findByRole('combobox', { name: 'SSH key' });
    chooseSelectValue('SSH key', 'vault://key:key1');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(save.mock.calls[0]?.[0]).toMatchObject({ authMethod: 'private_key', privateKeyPath: 'vault://key:key1', password: undefined });
  });

  it('never prefills a saved secret when editing', () => {
    const host = {
      id: '6f1c2c1e-0b8e-4c2a-9a55-3d2f1a7b9c10',
      label: 'web',
      groupId: null,
      teleportProfileId: null,
      hostname: 'web.example.com',
      port: 22,
      username: 'deploy',
      authMethod: 'password',
      privateKeyPath: null,
      connectTimeoutSeconds: 15,
      keepAliveSeconds: 30,
      terminalType: 'xterm-256color',
      notes: null,
      credentialConfigured: true,
      passwordConfigured: true,
      updatedAtMs: 1,
      lastConnectedAtMs: null,
      archived: false,
      kind: 'ssh',
    } satisfies ipc.HostView;
    render(<HostForm host={host} onCancel={() => {}} onSaved={() => {}} />);
    const password = screen.getByLabelText('Password') as HTMLInputElement;
    expect(password.value).toBe('');
    expect(password).toHaveAttribute('placeholder', expect.stringContaining('saved'));
  });
});

it('saves agent authentication without retaining a password from the previous selection', async () => {
  const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
  render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
  fill('Label', 'Agent'); fill('Host name or IP', 'example.test'); fill('Username', 'ops'); fill('Password', 'discard-me');
  chooseSelectValue('Additional authentication methods', 'agent');
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({ authMethod: 'agent', password: undefined, keyPassphrase: undefined, privateKeyPath: null })));
});

function teleportProfile(overrides: Partial<ipc.TeleportProfile> = {}): ipc.TeleportProfile {
  return {
    id: 'tp-1',
    proxy: 'teleport.example.com:443',
    cluster: 'teleport.example.com',
    user: 'alice',
    ...overrides,
  };
}

function teleportHost(overrides: Partial<ipc.HostView> = {}): ipc.HostView {
  return {
    id: 'tp-host',
    label: 'Teleport node',
    groupId: null,
    teleportProfileId: 'tp-1',
    hostname: 'node.cluster.invalid',
    port: 22,
    username: 'alice',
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

function enableTeleport(profiles: ipc.TeleportProfile[] = [teleportProfile()]) {
  vi.mocked(ipc.teleportStatus).mockResolvedValue({ enabled: true } as ipc.TeleportStatus);
  vi.mocked(ipc.teleportProfileList).mockResolvedValue(profiles);
}

function fillTeleportFields(proxy = 'teleport.example.com:443', cluster = 'teleport.example.com', account = 'alice') {
  fill('Teleport proxy', proxy);
  fill('Cluster', cluster);
  fill('Teleport account', account);
}

describe('Teleport route editing', () => {
  it('offers three native radios that stay mutually exclusive', async () => {
    enableTeleport();
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    await screen.findByRole('radio', { name: /^Teleport/ });
    const radios = screen.getAllByRole('radio');
    expect(radios.map((radio) => (radio as HTMLInputElement).value)).toEqual(['direct', 'proxy', 'teleport']);
    for (const radio of radios) {
      expect(radio).toHaveAttribute('name', 'connection-route');
    }
    expect(radios.filter((radio) => (radio as HTMLInputElement).checked)).toHaveLength(1);
    fireEvent.click(radios[2]!);
    expect((radios[2] as HTMLInputElement).checked).toBe(true);
    expect((radios[0] as HTMLInputElement).checked).toBe(false);
    expect(screen.getByLabelText('Teleport proxy')).not.toHaveFocus();
  });

  it('hides Teleport while the global toggle is off and no route is assigned', async () => {
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    await screen.findByRole('radio', { name: /^Direct/ });
    expect(screen.queryByRole('radio', { name: /^Teleport/ })).not.toBeInTheDocument();
  });

  it('keeps a disabled Teleport route selected, shows its summary, and omits the intent', async () => {
    vi.mocked(ipc.teleportProfileList).mockResolvedValue([teleportProfile()]);
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost());
    render(<HostForm host={teleportHost()} onCancel={vi.fn()} onSaved={vi.fn()} />);
    const teleport = await screen.findByRole('radio', { name: /^Teleport/ });
    expect(teleport).toBeChecked();
    expect(await screen.findByText('teleport.example.com:443 · teleport.example.com')).toBeInTheDocument();
    expect(screen.getByText(/turned off in Settings/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    const input = save.mock.calls[0]![0] as ipc.HostInput;
    expect(input).not.toHaveProperty('teleportAssignment');
    expect(input.proxyId).toBeNull();
  });

  it('switches password authentication to automatic and announces it', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
    vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(teleportProfile());
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'Web');
    fill('Host name or IP', 'node.cluster.invalid');
    fill('Username', 'alice');
    fill('Password', 'typed-before-teleport');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    expect(await screen.findByRole('status')).toHaveTextContent('Authentication changed to Automatic');
    expect(screen.getByRole('button', { name: 'Password' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Private key' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Password' })).toHaveAttribute('aria-describedby', 'teleport-auth-hint');
    fillTeleportFields();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({
      authMethod: 'auto',
      password: undefined,
      keyPassphrase: undefined,
    })));
  });

  it('clears a vault private-key path when Teleport switches auth to automatic', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost({ teleportProfileId: 'tp-new' }));
    vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(teleportProfile({ id: 'tp-new' }));
    const host = teleportHost({
      id: 'vault-key-host',
      teleportProfileId: null,
      authMethod: 'private_key',
      privateKeyPath: 'vault://key:unit-test',
    });
    render(<HostForm host={host} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    fillTeleportFields();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({
      authMethod: 'auto',
      privateKeyPath: null,
    })));
  });

  it('preserves an already-native authentication method when Teleport is selected', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
    vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(teleportProfile());
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'Web');
    fill('Host name or IP', 'node.cluster.invalid');
    fill('Username', 'alice');
    chooseSelectValue('Additional authentication methods', 'agent');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    fillTeleportFields();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith(expect.objectContaining({ authMethod: 'agent' })));
  });

  it('requires the proxy, cluster, account, and a Teleport-safe SSH username', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave');
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave');
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'Web');
    fill('Host name or IP', 'node.cluster.invalid');
    fill('Username', 'alice');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the Teleport proxy address');
    expect(save).not.toHaveBeenCalled();
    expect(profileSave).not.toHaveBeenCalled();
    fill('Teleport proxy', 'teleport.example.com:443');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the Teleport cluster name');
    fill('Cluster', 'teleport.example.com');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Enter your Teleport account name');
    fill('Teleport account', 'alice');
    fill('Username', 'alice/bob');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(screen.getByRole('alert')).toHaveTextContent('letters, digits');
    expect(save).not.toHaveBeenCalled();
    expect(profileSave).not.toHaveBeenCalled();
  });

  it('keeps unchanged values on the existing profile without an assignment', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost());
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave');
    render(<HostForm host={teleportHost()} onCancel={vi.fn()} onSaved={vi.fn()} />);
    await screen.findByDisplayValue('teleport.example.com:443');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(profileSave).not.toHaveBeenCalled();
    expect(save.mock.calls[0]![0]).not.toHaveProperty('teleportAssignment');
  });

  it('copies changed values into a new profile without sending the existing ID', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost({ teleportProfileId: 'tp-2' }));
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(teleportProfile({ id: 'tp-2', cluster: 'other.example.com' }));
    render(<HostForm host={teleportHost()} onCancel={vi.fn()} onSaved={vi.fn()} />);
    await screen.findByDisplayValue('teleport.example.com:443');
    fill('Cluster', 'other.example.com');
    expect(await screen.findByText(/creates a separate Teleport profile/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(profileSave).toHaveBeenCalledWith({
      proxy: 'teleport.example.com:443',
      cluster: 'other.example.com',
      user: 'alice',
    });
    expect(profileSave.mock.calls[0]![0]).not.toHaveProperty('id');
    expect(save.mock.calls[0]![0]).toMatchObject({ teleportAssignment: { profileId: 'tp-2' } });
  });

  it('treats whitespace-only and reverted edits as unchanged', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost());
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave');
    render(<HostForm host={teleportHost()} onCancel={vi.fn()} onSaved={vi.fn()} />);
    await screen.findByDisplayValue('teleport.example.com:443');
    fill('Teleport proxy', '  teleport.example.com:443  ');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(profileSave).not.toHaveBeenCalled();
    fill('Cluster', 'other.example.com');
    fill('Cluster', 'teleport.example.com');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
    expect(profileSave).not.toHaveBeenCalled();
  });

  it('sends an explicit clear when a Teleport host switches to Direct', async () => {
    vi.mocked(ipc.teleportProfileList).mockResolvedValue([teleportProfile()]);
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost({ teleportProfileId: null }));
    render(<HostForm host={teleportHost()} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(await screen.findByRole('radio', { name: /^Direct/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(save.mock.calls[0]![0]).toMatchObject({
      proxyId: null,
      teleportAssignment: { profileId: null },
    });
  });

  it('treats a failed status check as Teleport off and omits the assignment', async () => {
    vi.mocked(ipc.teleportStatus).mockRejectedValue(new Error('status unavailable'));
    vi.mocked(ipc.teleportProfileList).mockResolvedValue([teleportProfile()]);
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost());
    render(<HostForm host={teleportHost()} onCancel={vi.fn()} onSaved={vi.fn()} />);
    expect(await screen.findByText(/Teleport status is unavailable/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Teleport proxy')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(save.mock.calls[0]![0]).not.toHaveProperty('teleportAssignment');
  });

  it('disables route controls and still saves other fields when the profile list fails', async () => {
    vi.mocked(ipc.teleportStatus).mockResolvedValue({ enabled: true } as ipc.TeleportStatus);
    vi.mocked(ipc.teleportProfileList).mockRejectedValueOnce(new Error('profile list unavailable')).mockResolvedValue([]);
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load this host\'s Teleport profile');
    for (const radio of screen.getAllByRole('radio')) {
      expect(radio).toBeDisabled();
    }
    fill('Label', 'Web');
    fill('Host name or IP', 'example.test');
    fill('Username', 'ops');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(save.mock.calls[0]![0]).not.toHaveProperty('teleportAssignment');
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.queryByText(/Could not load this host's Teleport profile/)).not.toBeInTheDocument());
    expect(screen.getAllByRole('radio').every((radio) => !(radio as HTMLInputElement).disabled)).toBe(true);
  });

  it('disables route controls when the assigned profile is missing', async () => {
    vi.mocked(ipc.teleportStatus).mockResolvedValue({ enabled: true } as ipc.TeleportStatus);
    vi.mocked(ipc.teleportProfileList).mockResolvedValue([]);
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost());
    render(<HostForm host={teleportHost()} onCancel={vi.fn()} onSaved={vi.fn()} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('was not found');
    for (const radio of screen.getAllByRole('radio')) {
      expect(radio).toBeDisabled();
    }
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(save.mock.calls[0]![0]).not.toHaveProperty('teleportAssignment');
  });

  it('reports a profile-save failure without saving the host', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave');
    const onSaved = vi.fn();
    vi.spyOn(ipc, 'teleportProfileSave').mockRejectedValue(new Error('profile write failed'));
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={onSaved} />);
    fill('Label', 'Web');
    fill('Host name or IP', 'node.cluster.invalid');
    fill('Username', 'alice');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    fillTeleportFields();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Could not save the Teleport profile: .*profile write failed.*The host was not saved\./);
    expect(save).not.toHaveBeenCalled();
    expect(onSaved).not.toHaveBeenCalled();
  });

  it('reuses a created profile after a failed host save and keeps the call order', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave')
      .mockRejectedValueOnce(new Error('host save failed'))
      .mockResolvedValue(teleportHost({ teleportProfileId: 'tp-new' }));
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(teleportProfile({ id: 'tp-new' }));
    const onSaved = vi.fn();
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={onSaved} />);
    fill('Label', 'Web');
    fill('Host name or IP', 'node.cluster.invalid');
    fill('Username', 'alice');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    fillTeleportFields();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('host save failed'));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(expect.anything(), false));
    expect(profileSave).toHaveBeenCalledTimes(1);
    expect(profileSave.mock.invocationCallOrder[0]).toBeLessThan(save.mock.invocationCallOrder[0]!);
    expect(save.mock.calls[1]![0]).toMatchObject({ teleportAssignment: { profileId: 'tp-new' } });
  });

  it('disables both save buttons while the profile save is pending', async () => {
    enableTeleport();
    let release: (profile: ipc.TeleportProfile) => void = () => {};
    vi.spyOn(ipc, 'teleportProfileSave').mockImplementation(() => new Promise((resolve) => {
      release = resolve;
    }));
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue({} as ipc.HostView);
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'Web');
    fill('Host name or IP', 'node.cluster.invalid');
    fill('Username', 'alice');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    fillTeleportFields();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Saving…' })).toBeDisabled());
    expect(screen.getByRole('button', { name: 'Save & connect' })).toBeDisabled();
    release(teleportProfile({ id: 'tp-new' }));
    await waitFor(() => expect(save).toHaveBeenCalled());
  });

  it('creates a profile and saves the host for Save & connect in that order', async () => {
    enableTeleport();
    const save = vi.spyOn(ipc, 'hostSave').mockResolvedValue(teleportHost({ teleportProfileId: 'tp-new' }));
    const profileSave = vi.spyOn(ipc, 'teleportProfileSave').mockResolvedValue(teleportProfile({ id: 'tp-new' }));
    const onSaved = vi.fn();
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={onSaved} />);
    fill('Label', 'Web');
    fill('Host name or IP', 'node.cluster.invalid');
    fill('Username', 'alice');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    fillTeleportFields();
    fireEvent.click(screen.getByRole('button', { name: 'Save & connect' }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(expect.anything(), true));
    expect(profileSave.mock.invocationCallOrder[0]).toBeLessThan(save.mock.invocationCallOrder[0]!);
    expect(save.mock.calls[0]![0]).toMatchObject({
      proxyId: null,
      teleportAssignment: { profileId: 'tp-new' },
    });
  });
});

function enableMigrationSession(nodes: ipc.TeleportNode[]) {
  vi.mocked(ipc.teleportStatus).mockResolvedValue({ enabled: true } as ipc.TeleportStatus);
  vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue({
    enabled: true,
    state: 'active',
    verificationUrl: null,
    prompt: null,
    error: null,
    active: {
      username: 'tomgre',
      cluster: 'teleport.dwarapala.id',
      roles: ['access'],
      logins: ['psg'],
      validUntil: '2999-01-01T00:00:00Z',
      expired: false,
      proxy: 'teleport.dwarapala.id:443',
    },
  });
  vi.spyOn(ipc, 'teleportNodeList').mockResolvedValue(nodes);
}

describe('Teleport host migration prefill', () => {
  it('fills Host and Port from one strong label match (AC8)', async () => {
    enableMigrationSession([
      { id: 'node-1', hostname: 'automation', addr: '10.1.1.66:3022', subKind: 'agent' },
    ]);
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'automation');
    fill('Host name or IP', '100.122.81.18');
    fill('Username', 'psg');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));

    await waitFor(() =>
      expect(screen.getByLabelText('Host name or IP')).toHaveValue('automation.teleport.dwarapala.id'));
    expect(screen.getByLabelText('Port')).toHaveValue('3022');
    expect(screen.getByLabelText('Cluster')).toHaveValue('teleport.dwarapala.id');
    expect(screen.getByText(
      'Host and Port changed to automation.teleport.dwarapala.id:3022 from Teleport server automation. Was 100.122.81.18:22.',
    )).toBeVisible();
  });

  it('shows one combined address hint, the Teleport placeholder, and the cluster hint', async () => {
    enableTeleport();
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    await screen.findByLabelText('Cluster');

    const hostname = screen.getByLabelText('Host name or IP');
    const port = screen.getByLabelText('Port');
    expect(hostname).toHaveAttribute('placeholder', 'web-1.teleport.example.com');
    expect(hostname).toHaveAttribute('aria-describedby', 'teleport-address-hint');
    expect(port).toHaveAttribute('aria-describedby', 'teleport-address-hint');

    const hints = document.querySelectorAll('#teleport-address-hint');
    expect(hints).toHaveLength(1);
    expect(hints[0]).toHaveTextContent(
      'Use <server>.<cluster>. <server> is the Node Name from tsh ls.',
    );
    expect(hints[0]).toHaveTextContent('Servers that run the Teleport agent use 3022.');
    expect(hints[0]).toHaveTextContent('Direct SSH usually uses 22.');
    expect(screen.getByText(/The cluster name from tsh status\./)).toBeVisible();
    expect(screen.getByText(/Editing it later does not change Host\./)).toBeVisible();
  });

  it('does not show the Teleport hints on the direct or proxy route', async () => {
    enableTeleport();
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    await screen.findByRole('radio', { name: /^Direct/ });

    expect(screen.getByLabelText('Host name or IP')).toHaveAttribute('placeholder', '10.0.0.5');
    expect(screen.getByLabelText('Host name or IP')).not.toHaveAttribute('aria-describedby');
    expect(screen.queryByText(/Use <server>\.<cluster>\./)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('radio', { name: /^Proxy/ }));
    expect(screen.queryByText(/Use <server>\.<cluster>\./)).not.toBeInTheDocument();
    expect(screen.queryByText(/The cluster name from tsh status\./)).not.toBeInTheDocument();
  });

  it('blocks a raw IP on the Teleport route when no node matches (AC8)', async () => {
    enableMigrationSession([]);
    const save = vi.spyOn(ipc, 'hostSave');
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'automation');
    fill('Host name or IP', '100.122.81.18');
    fill('Username', 'psg');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));
    await waitFor(() => expect(screen.getByLabelText('Cluster')).toHaveValue('teleport.dwarapala.id'));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(screen.getByRole('alert')).toHaveTextContent(
      'Teleport hosts are named <server>.teleport.dwarapala.id.',
    );
    expect(save).not.toHaveBeenCalled();
  });

  it('offers a picker for two candidates and fills the chosen target (AC8)', async () => {
    enableMigrationSession([
      { id: 'web-a', hostname: 'web', addr: '10.1.1.70:3022', subKind: 'agent' },
      { id: 'web-b', hostname: 'web', addr: '10.1.1.71:3022', subKind: 'agent' },
    ]);
    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'web');
    fill('Host name or IP', '10.9.9.9');
    fill('Username', 'psg');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));

    await screen.findByRole('combobox', { name: 'Teleport server' });
    chooseSelectValue('Teleport server', 'web-b');
    expect(screen.getByLabelText('Host name or IP')).toHaveValue('web-b.teleport.dwarapala.id');
    expect(screen.getByLabelText('Port')).toHaveValue('3022');
  });

  it('does not apply a stale prefill after Host or Cluster changes in flight', async () => {
    vi.mocked(ipc.teleportStatus).mockResolvedValue({ enabled: true } as ipc.TeleportStatus);
    let resolveStatus: (value: ipc.TeleportSessionStatus) => void = () => {};
    const statusPromise = new Promise<ipc.TeleportSessionStatus>((resolve) => {
      resolveStatus = resolve;
    });
    vi.spyOn(ipc, 'teleportSessionStatus').mockReturnValue(statusPromise);
    let resolveNodes: (value: ipc.TeleportNode[]) => void = () => {};
    const nodesPromise = new Promise<ipc.TeleportNode[]>((resolve) => {
      resolveNodes = resolve;
    });
    const nodeList = vi.spyOn(ipc, 'teleportNodeList').mockReturnValue(nodesPromise);

    render(<HostForm host={null} onCancel={vi.fn()} onSaved={vi.fn()} />);
    fill('Label', 'automation');
    fill('Host name or IP', '100.122.81.18');
    fill('Username', 'psg');
    fireEvent.click(await screen.findByRole('radio', { name: /^Teleport/ }));

    // Both requests are still pending while the operator changes the values.
    fill('Host name or IP', 'manual.example.test');
    fill('Cluster', 'other.example.com');

    await act(async () => {
      resolveStatus({
        enabled: true,
        state: 'active',
        verificationUrl: null,
        prompt: null,
        error: null,
        active: {
          username: 'tomgre',
          cluster: 'teleport.dwarapala.id',
          roles: ['access'],
          logins: ['psg'],
          validUntil: '2999-01-01T00:00:00Z',
          expired: false,
          proxy: 'teleport.dwarapala.id:443',
        },
      });
    });
    await waitFor(() => expect(nodeList).toHaveBeenCalledTimes(1));
    expect(screen.getByLabelText('Cluster')).toHaveValue('other.example.com');

    await act(async () => {
      resolveNodes([
        { id: 'node-1', hostname: 'automation', addr: '10.1.1.66:3022', subKind: 'agent' },
      ]);
    });

    expect(screen.getByLabelText('Host name or IP')).toHaveValue('manual.example.test');
    expect(screen.getByLabelText('Cluster')).toHaveValue('other.example.com');
    expect(screen.queryByText('Filled from Teleport server automation.')).not.toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'Teleport server' })).not.toBeInTheDocument();
  });
});
