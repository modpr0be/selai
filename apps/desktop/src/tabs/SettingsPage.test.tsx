import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as ipc from '../ipc';
import { SettingsPage } from './SettingsPage';

beforeEach(() => {
  vi.spyOn(ipc, 'preferencesGet').mockResolvedValue(preferences);
  vi.spyOn(ipc, 'appPaths').mockResolvedValue({
    vaultDirectory: '/home/test/.local/share/selai',
    installDirectory: '/opt/selai',
    executablePath: '/opt/selai/selai',
  });
  vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportOff);
  vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue(sessionIdle);
  vi.spyOn(ipc, 'teleportSessionDetails').mockResolvedValue(null);
});

afterEach(() => vi.restoreAllMocks());

const preferences: ipc.AiPreferences = {
  lastProviderId: null,
  outputRetentionDays: 30,
  pinnedHostId: null,
  taskMaxSteps: 30,
  taskMaxMinutes: 30,
};

const teleportOff: ipc.TeleportStatus = {
  enabled: false,
  updateMode: 'manual',
  customPath: null,
  managedPath: '/home/test/.local/share/selai/teleport/tsh',
  platform: 'linux/amd64',
  supported: true,
  supportMessage: null,
  binary: null,
  recommendedVersion: null,
  latestPublishedAt: null,
  updateAvailable: false,
  autoUpdateReady: false,
  lastCheckAtMs: null,
  lastError: null,
  lastDetails: null,
};

const teleportMissing: ipc.TeleportStatus = {
  ...teleportOff,
  enabled: true,
  recommendedVersion: '17.1.0',
  latestPublishedAt: '2026-11-01T00:00:00Z',
};

const teleportInstalled: ipc.TeleportStatus = {
  ...teleportMissing,
  binary: {
    path: '/home/test/.local/share/selai/teleport/tsh',
    source: 'managed',
    version: '17.1.0',
  },
};

const sessionIdle: ipc.TeleportSessionStatus = {
  enabled: true,
  state: 'idle',
  verificationUrl: null,
  prompt: null,
  active: null,
  error: null,
};

const sessionActive: ipc.TeleportSessionStatus = {
  ...sessionIdle,
  state: 'active',
  active: {
    username: 'alice',
    cluster: 'teleport.example.com',
    roles: ['access', 'editor'],
    logins: ['alice'],
    validUntil: '2999-01-01T00:00:00Z',
    expired: false,
    proxy: 'teleport.example.com:443',
  },
};

describe('SettingsPage', () => {
  it('loads and saves the AI task budget', async () => {
    vi.spyOn(ipc, 'preferencesGet').mockResolvedValue(preferences);
    const save = vi.spyOn(ipc, 'preferencesSet').mockResolvedValue({
      ...preferences,
      taskMaxSteps: 120,
      taskMaxMinutes: 90,
    });
    render(<SettingsPage />);

    const steps = await screen.findByLabelText('Maximum steps');
    const minutes = screen.getByLabelText('Time limit (minutes)');
    fireEvent.change(steps, { target: { value: '120' } });
    fireEvent.change(minutes, { target: { value: '90' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save task budget' }));

    await waitFor(() => expect(save).toHaveBeenCalledWith({ taskMaxSteps: 120, taskMaxMinutes: 90 }));
    expect(await screen.findByRole('status')).toHaveTextContent('120 steps or 90 minutes');
  });

  it('opens vault security settings', () => {
    const dispatch = vi.spyOn(window, 'dispatchEvent');
    render(<SettingsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Open vault security' }));
    expect(dispatch).toHaveBeenCalledWith(expect.objectContaining({ type: 'selai:security' }));
  });

  it('leaves Teleport off by default and checks no version while disabled', async () => {
    const check = vi.spyOn(ipc, 'teleportCheckUpdate');
    render(<SettingsPage />);

    const toggle = await screen.findByLabelText('Enable SSH via Teleport');
    expect(toggle).not.toBeChecked();
    expect(screen.queryByRole('button', { name: 'Install Teleport' })).not.toBeInTheDocument();
    expect(check).not.toHaveBeenCalled();
    expect(ipc.teleportSessionStatus).not.toHaveBeenCalled();
  });

  it('saves the toggle and starts a background check when enabled', async () => {
    const save = vi.spyOn(ipc, 'teleportSettingsSet').mockResolvedValue({
      ...teleportOff,
      enabled: true,
      recommendedVersion: '17.1.0',
    });
    const check = vi.spyOn(ipc, 'teleportCheckUpdate').mockResolvedValue(teleportMissing);
    render(<SettingsPage />);

    fireEvent.click(await screen.findByLabelText('Enable SSH via Teleport'));

    await waitFor(() => expect(save).toHaveBeenCalledWith({ enabled: true }));
    await waitFor(() => expect(check).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('tsh is not installed. Install Teleport 17.1.0 for linux/amd64.')).toBeVisible();
  });

  it('shows the check error when enabling Teleport starts a failing check', async () => {
    vi.spyOn(ipc, 'teleportSettingsSet').mockResolvedValue({
      ...teleportOff,
      enabled: true,
    });
    vi.spyOn(ipc, 'teleportCheckUpdate').mockRejectedValue({
      code: 'INTERNAL',
      message: 'Could not reach the Teleport download server.',
    });
    render(<SettingsPage />);

    fireEvent.click(await screen.findByLabelText('Enable SSH via Teleport'));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'INTERNAL: Could not reach the Teleport download server.',
    );
  });

  it('installs the recommended tsh when the binary is missing', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportMissing);
    const install = vi.spyOn(ipc, 'teleportInstall').mockResolvedValue(teleportInstalled);
    render(<SettingsPage />);

    expect(await screen.findByText('tsh is not installed. Install Teleport 17.1.0 for linux/amd64.')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Install Teleport' }));

    await waitFor(() => expect(install).toHaveBeenCalledWith('17.1.0'));
    expect(await screen.findByText('Using tsh 17.1.0 from the managed copy.')).toBeVisible();
  });

  it('shows a one-sentence update error and keeps raw output behind a details control', async () => {
    const updateAvailable: ipc.TeleportStatus = {
      ...teleportInstalled,
      recommendedVersion: '17.2.0',
      updateAvailable: true,
      autoUpdateReady: true,
    };
    const failed: ipc.TeleportStatus = {
      ...updateAvailable,
      lastError: 'The Teleport checksum did not match; the installed binary was not changed.',
      lastDetails: 'GET https://cdn.teleport.dev/teleport-v17.2.0-linux-amd64-bin.tar.gz\nSHA256 mismatch\n',
    };
    vi.spyOn(ipc, 'teleportStatus')
      .mockResolvedValueOnce(updateAvailable)
      .mockResolvedValueOnce(failed);
    vi.spyOn(ipc, 'teleportInstall').mockRejectedValue({
      code: 'INTERNAL',
      message: 'The Teleport checksum did not match and the installed binary was not changed; try the install again.',
    });
    render(<SettingsPage />);

    fireEvent.click(await screen.findByRole('button', { name: 'Update Teleport' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'INTERNAL: The Teleport checksum did not match and the installed binary was not changed; try the install again.',
    );
    const details = screen.getByText('Technical details').closest('details');
    expect(details).not.toBeNull();
    expect(details?.open).toBe(false);
    expect(details).toHaveTextContent('SHA256 mismatch');
  });

  it('fetches redacted session details only after the details control opens', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue({
      ...sessionActive,
      details: 'ZZ_STATUS_VIEW_DETAILS',
    } as unknown as ipc.TeleportSessionStatus);
    const details = vi.spyOn(ipc, 'teleportSessionDetails')
      .mockResolvedValue('$ tsh login\nVisit [redacted-url]\n');
    render(<SettingsPage />);

    const summary = await screen.findByText('Session details', { selector: 'summary' });
    expect(details).not.toHaveBeenCalled();
    expect(screen.queryByText(/ZZ_STATUS_VIEW_DETAILS/)).not.toBeInTheDocument();

    fireEvent.click(summary);

    await waitFor(() => expect(details).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/\[redacted-url\]/)).toBeVisible();
  });

  it('saves the update mode and a custom absolute tsh path', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    const save = vi.spyOn(ipc, 'teleportSettingsSet').mockResolvedValue({
      ...teleportInstalled,
      updateMode: 'auto',
      customPath: '/opt/teleport/tsh',
    });
    render(<SettingsPage />);

    fireEvent.change(await screen.findByLabelText('Update mode'), { target: { value: 'auto' } });
    await waitFor(() => expect(save).toHaveBeenCalledWith({ updateMode: 'auto' }));

    fireEvent.change(screen.getByLabelText('Custom tsh path'), { target: { value: '/opt/teleport/tsh' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save path' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith({ customPath: '/opt/teleport/tsh' }));
  });

  it('explains an unsupported platform instead of offering an install', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue({
      ...teleportOff,
      enabled: true,
      supported: false,
      platform: 'windows/arm64',
      supportMessage: 'Teleport does not publish a Windows ARM64 client; install tsh manually and set its path.',
    });
    render(<SettingsPage />);

    expect(await screen.findByText(
      'Teleport does not publish a Windows ARM64 client; install tsh manually and set its path.',
    )).toBeVisible();
    expect(screen.getByRole('button', { name: 'Install Teleport' })).toBeDisabled();
  });

  it('signs in with the proxy and username and opens the verification link', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    const waiting: ipc.TeleportSessionStatus = {
      ...sessionIdle,
      state: 'waiting',
      verificationUrl: 'https://teleport.example.com:3080/web/launch/abc123',
    };
    const login = vi.spyOn(ipc, 'teleportSessionLogin').mockResolvedValue(waiting);
    const open = vi.spyOn(ipc, 'teleportSessionOpenUrl').mockResolvedValue();
    render(<SettingsPage />);

    fireEvent.change(await screen.findByLabelText('Teleport proxy'), {
      target: { value: 'teleport.example.com:443' },
    });
    fireEvent.change(screen.getByLabelText('Teleport username'), { target: { value: 'alice' } });
    fireEvent.change(screen.getByLabelText('Auth connector (optional)'), { target: { value: 'github' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    await waitFor(() => expect(login).toHaveBeenCalledWith({
      proxy: 'teleport.example.com:443',
      user: 'alice',
      authConnector: 'github',
    }));
    fireEvent.click(await screen.findByRole('button', { name: 'Open sign-in page' }));
    await waitFor(() => expect(open).toHaveBeenCalledTimes(1));
  });

  it('shows the one-sentence error when a Teleport login fails', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    const message = 'tsh login failed; open the technical details for the last output.';
    vi.spyOn(ipc, 'teleportSessionLogin').mockRejectedValue({
      code: 'INTERNAL',
      message,
    });
    render(<SettingsPage />);

    fireEvent.change(await screen.findByLabelText('Teleport proxy'), {
      target: { value: 'teleport.example.com:443' },
    });
    fireEvent.change(screen.getByLabelText('Teleport username'), { target: { value: 'alice' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toBeVisible();
    expect(alert).toHaveTextContent(`INTERNAL: ${message}`);
  });

  it('submits one prompt answer and does not render it again', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue({
      ...sessionIdle,
      state: 'prompt',
      prompt: { id: 'prompt-1', kind: 'otp', text: 'Enter your OTP token:' },
    });
    const answer = vi.spyOn(ipc, 'teleportSessionAnswer').mockResolvedValue({
      ...sessionIdle,
      state: 'waiting',
    });
    render(<SettingsPage />);

    fireEvent.change(await screen.findByLabelText('Verification code'), { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit answer' }));

    await waitFor(() => expect(answer).toHaveBeenCalledWith('prompt-1', '123456'));
    expect(screen.queryByText('123456')).not.toBeInTheDocument();
  });

  it('shows the session summary, roles, and expiry in local time', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue(sessionActive);
    render(<SettingsPage />);

    const summary = await screen.findByText(/Signed in as/);
    expect(summary).toHaveTextContent('alice');
    expect(summary).toHaveTextContent('teleport.example.com');
    expect(summary).toHaveTextContent('Roles: access, editor.');
    const expiry = new Date(sessionActive.active!.validUntil).toLocaleString();
    expect(screen.getByText(`Expires ${expiry} (local time).`)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Log out' })).toBeEnabled();
  });

  it('shows an expired session and offers a new sign-in', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue({
      ...sessionActive,
      state: 'expired',
      active: {
        ...sessionActive.active!,
        validUntil: '2000-01-01T00:00:00Z',
        expired: true,
      },
    });
    render(<SettingsPage />);

    const expiry = new Date('2000-01-01T00:00:00Z').toLocaleString();
    expect(await screen.findByText(`The Teleport session expired at ${expiry}. Sign in again.`)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled();
  });

  it('logs out and returns the card to the sign-in form', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue(sessionActive);
    const logout = vi.spyOn(ipc, 'teleportSessionLogout').mockResolvedValue(sessionIdle);
    render(<SettingsPage />);

    fireEvent.click(await screen.findByRole('button', { name: 'Log out' }));

    await waitFor(() => expect(logout).toHaveBeenCalledTimes(1));
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeEnabled();
    expect(screen.queryByText(/Signed in as/)).not.toBeInTheDocument();
  });

  it('does not load Teleport nodes or show the migration banner while signed out (AC7)', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    const nodes = vi.spyOn(ipc, 'teleportNodeList');
    const hosts = vi.spyOn(ipc, 'hostList');
    render(<SettingsPage />);

    expect(await screen.findByLabelText('Teleport proxy')).toBeVisible();
    expect(nodes).not.toHaveBeenCalled();
    expect(hosts).not.toHaveBeenCalled();
    expect(screen.queryByText(/saved host/i)).not.toBeInTheDocument();
  });

  it('does not show the migration banner for an expired session (AC7)', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue({
      ...sessionActive,
      state: 'expired',
      active: {
        ...sessionActive.active!,
        validUntil: '2000-01-01T00:00:00Z',
        expired: true,
      },
    });
    const nodes = vi.spyOn(ipc, 'teleportNodeList');
    const hosts = vi.spyOn(ipc, 'hostList');
    render(<SettingsPage />);

    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeEnabled();
    expect(nodes).not.toHaveBeenCalled();
    expect(hosts).not.toHaveBeenCalled();
    expect(screen.queryByText(/saved host/i)).not.toBeInTheDocument();
  });

  it('shows the migration banner, opens the review, and hides on Not now (AC7)', async () => {
    vi.spyOn(ipc, 'teleportStatus').mockResolvedValue(teleportInstalled);
    vi.spyOn(ipc, 'teleportSessionStatus').mockResolvedValue(sessionActive);
    vi.spyOn(ipc, 'teleportNodeList').mockResolvedValue([
      { id: 'node-1', hostname: 'automation', addr: '10.1.1.66:3022', subKind: 'agent' },
    ]);
    vi.spyOn(ipc, 'hostList').mockResolvedValue({
      items: [{
        id: 'host-1',
        label: 'automation',
        groupId: null,
        proxyId: null,
        teleportProfileId: null,
        hostname: '100.122.81.18',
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
      }],
      nextCursor: null,
    });
    vi.spyOn(ipc, 'teleportProfileList').mockResolvedValue([]);
    render(<SettingsPage />);

    expect(await screen.findByText(/1 saved host matches servers in teleport.example.com/)).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Review hosts' }));
    expect(await screen.findByRole('dialog')).toHaveTextContent('Use Teleport for saved hosts');
    fireEvent.click(screen.getByRole('button', { name: 'Close panel' }));

    fireEvent.click(screen.getByRole('button', { name: 'Not now' }));
    await waitFor(() =>
      expect(screen.queryByText(/saved host matches servers in teleport.example.com/)).not.toBeInTheDocument());
  });
});
