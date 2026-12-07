import { useEffect, useMemo, useState } from 'react';
import {
  describeError,
  teleportProfileList,
  type TeleportActiveSession,
  type TeleportNode,
  type TeleportProfile,
} from '../ipc';
import { Drawer } from '../ui/Overlay';
import { ThemedSelect } from '../ui/ThemedSelect';
import { useSshHosts } from './useSshHosts';
import {
  applyTeleportCopies,
  copyIdentity,
  sessionKey,
  teleportNotice,
  TeleportProfileSaveError,
  TeleportSessionChangedError,
  type CopyRow,
  type OnboardingReason,
} from './teleportOnboarding';
import { copyTarget, matchHosts, type MatchRow, type MatchedBy } from './teleportMatch';

interface Props {
  session: TeleportActiveSession;
  nodes: TeleportNode[];
  onClose: () => void;
  onAdded: (message: string) => void;
}

interface RowOverride {
  checked: boolean;
  nodeId: string | null;
}

function matchedByLabel(matchedBy: MatchedBy): string {
  switch (matchedBy) {
    case 'label':
      return 'Host label';
    case 'hostname':
      return 'Host name';
    case 'ip':
      return 'IP address';
    case null:
      return '—';
  }
}

const EXPLANATION = 'A Teleport host connects through your Teleport cluster instead of straight to '
  + 'the server. Its name is usually <node>.<cluster>; when two servers share a name, Selai uses the '
  + 'server ID instead. The port is 3022 for servers that run the Teleport agent, or the port from '
  + 'tsh ls for OpenSSH servers. Selai adds strong matches by itself when Teleport allows the login. '
  + 'This list shows every saved direct host: copies already added, weaker matches, hosts with no '
  + 'server, and copies you deleted. Check a row to add or re-add its copy.';

export function TeleportHostReview({ session, nodes, onClose, onAdded }: Props) {
  const { hosts } = useSshHosts(true);
  const [profiles, setProfiles] = useState<TeleportProfile[]>([]);
  const [overrides, setOverrides] = useState<Record<string, RowOverride>>({});
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    teleportProfileList()
      .then((rows) => {
        if (live) setProfiles(rows);
      })
      .catch(() => {
        // Saving reports a profile problem; the review list itself still works.
      });
    return () => {
      live = false;
    };
  }, []);

  const baseRows = useMemo(
    () => matchHosts(hosts, nodes, session.cluster, session.logins, { hosts, profiles }),
    [hosts, nodes, session.cluster, session.logins, profiles],
  );

  // Checkbox and picker choices survive a reload of the host list.
  const rows: MatchRow[] = baseRows.map((row) => {
    const override = overrides[row.host.id];
    if (!override) return row;
    const node = override.nodeId
      ? nodes.find((item) => item.id === override.nodeId) ?? row.node
      : row.node;
    const target = node ? copyTarget(node, nodes, session.cluster) : row.target;
    return {
      ...row,
      node,
      target,
      checked: override.checked && row.loginAllowed && row.status !== 'already',
      note: row.loginAllowed ? null : `Teleport does not allow login ${row.host.username}.`,
    };
  });

  const selected = rows.filter((row) => row.checked && row.target !== null && row.node !== null);

  function toggle(row: MatchRow, checked: boolean) {
    setOverrides((previous) => ({
      ...previous,
      [row.host.id]: { checked, nodeId: previous[row.host.id]?.nodeId ?? row.node?.id ?? null },
    }));
  }

  function chooseNode(row: MatchRow, nodeId: string) {
    setOverrides((previous) => ({
      ...previous,
      [row.host.id]: { checked: row.loginAllowed, nodeId },
    }));
  }

  async function addCopies() {
    if (busy || selected.length === 0) return;
    if (!session.proxy) {
      const notice = teleportNotice({
        trigger: 'session',
        reason: 'no-proxy',
        cluster: session.cluster,
        added: [],
        failed: [],
      });
      setFailure(notice?.text ?? null);
      return;
    }
    const proxy = session.proxy;
    setBusy(true);
    setFailure(null);
    try {
      const copies: CopyRow[] = [];
      const seen = new Set<string>();
      for (const row of selected) {
        if (!row.target) continue;
        const identity = copyIdentity(session.cluster, row.target, row.host.username);
        if (seen.has(identity)) continue;
        seen.add(identity);
        copies.push({ row, identity });
      }
      const applied = await applyTeleportCopies({
        session,
        proxy,
        copies,
        expectedSessionKey: sessionKey(session),
      });
      const reason: OnboardingReason | null = applied.added.length > 0
        ? (applied.failed.length > 0 ? 'partial' : 'added')
        : (applied.failed.length > 0 ? 'failed' : null);
      if (reason === 'added') {
        const notice = teleportNotice({
          trigger: 'session',
          reason,
          cluster: session.cluster,
          added: applied.added,
          failed: [],
        });
        onAdded(notice?.text ?? '');
        return;
      }
      if (reason !== null) {
        const notice = teleportNotice({
          trigger: 'session',
          reason,
          cluster: session.cluster,
          added: applied.added,
          failed: applied.failed,
        });
        setFailure(notice?.text ?? null);
        return;
      }
      setFailure('No new Teleport hosts were added. Every selected copy already exists.');
    } catch (err) {
      if (err instanceof TeleportSessionChangedError) {
        setFailure('The Teleport session changed before the hosts were saved. Sign in again and select Review hosts to try again.');
      } else if (err instanceof TeleportProfileSaveError) {
        setFailure(`Could not prepare the Teleport profile: ${err.message}`);
      } else {
        setFailure(describeError(err));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer
      title="Use Teleport for saved hosts"
      subtitle="Selai adds a Teleport copy of each selected host. The original direct host is not changed."
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <span className="spacer" />
          <button
            type="button"
            className="btn btn-primary"
            disabled={selected.length === 0 || busy}
            onClick={() => void addCopies()}
          >
            {busy
              ? 'Adding…'
              : `Add ${selected.length} Teleport host${selected.length === 1 ? '' : 's'}`}
          </button>
        </>
      }
    >
      <p className="hint">{EXPLANATION}</p>
      {failure && <p role="alert" className="banner" data-tone="danger">{failure}</p>}
      {rows.length === 0 ? (
        <p className="muted">No saved direct SSH hosts.</p>
      ) : (
        <table className="history-table">
          <thead>
            <tr>
              <th aria-label="Add" />
              <th>Saved host</th>
              <th>Teleport server</th>
              <th>Matched by</th>
              <th>Connects as</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const picker = row.status === 'none' || row.status === 'ambiguous';
              const options = row.status === 'none' ? nodes : row.candidates;
              return (
                <tr key={row.host.id}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Add Teleport copy of ${row.host.label}`}
                      checked={row.checked}
                      disabled={row.status === 'already' || !row.loginAllowed || busy}
                      onChange={(event) => toggle(row, event.target.checked)}
                    />
                  </td>
                  <td>
                    <strong>{row.host.label}</strong>
                    <span className="muted">
                      {row.host.username}@{row.host.hostname}:{row.host.port}
                    </span>
                    {row.note && <span className="hint" role="status">{row.note}</span>}
                  </td>
                  <td>
                    {picker ? (
                      <ThemedSelect
                        label={`Teleport server for ${row.host.label}`}
                        value={row.node?.id ?? ''}
                        options={options.map((node) => {
                          const target = copyTarget(node, nodes, session.cluster);
                          return {
                            value: node.id,
                            label: `${node.hostname} · ${target.hostname}:${target.port}`,
                          };
                        })}
                        onChange={(value) => chooseNode(row, value)}
                      />
                    ) : row.status === 'already' ? (
                      'Already added'
                    ) : row.target ? (
                      `${row.target.hostname}:${row.target.port}`
                    ) : (
                      '—'
                    )}
                  </td>
                  <td>{matchedByLabel(row.matchedBy)}</td>
                  <td>
                    {row.host.username}
                    {!row.loginAllowed && <span className="hint">Not in your Teleport logins.</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Drawer>
  );
}
