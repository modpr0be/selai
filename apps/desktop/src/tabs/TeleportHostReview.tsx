import { useEffect, useMemo, useState } from 'react';
import {
  describeError,
  hostSave,
  HOSTS_CHANGED,
  teleportProfileList,
  teleportProfileSave,
  type TeleportActiveSession,
  type TeleportNode,
  type TeleportProfile,
} from '../ipc';
import { Drawer } from '../ui/Overlay';
import { ThemedSelect } from '../ui/ThemedSelect';
import { useSshHosts } from './useSshHosts';
import {
  copyLabel,
  copyNotes,
  copyTarget,
  matchHosts,
  type MatchRow,
  type MatchedBy,
} from './teleportMatch';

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
      return 'Label';
    case 'hostname':
      return 'Hostname';
    case 'ip':
      return 'IP address';
    case null:
      return '—';
  }
}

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
      setFailure('The Teleport proxy is not available from tsh status. Sign in to Teleport again.');
      return;
    }
    const proxy = session.proxy;
    setBusy(true);
    setFailure(null);
    try {
      let profile = profiles.find((item) =>
        item.proxy === proxy && item.cluster === session.cluster && item.user === session.username) ?? null;
      if (!profile) {
        const saved = await teleportProfileSave({
          proxy,
          cluster: session.cluster,
          user: session.username,
        });
        profile = saved;
        setProfiles((previous) => [...previous, saved]);
      }
      const profileId = profile.id;
      const taken = hosts.map((item) => item.label);
      const seen = new Set<string>();
      const added: string[] = [];
      const failed: string[] = [];
      for (const row of selected) {
        const target = row.target;
        const node = row.node;
        if (!target || !node) continue;
        const key = `${target.hostname.toLowerCase()}|${row.host.username}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const label = copyLabel(row.host.label, taken);
        try {
          await hostSave({
            label,
            groupId: row.host.groupId,
            hostname: target.hostname,
            port: target.port,
            username: row.host.username,
            authMethod: 'auto',
            privateKeyPath: null,
            connectTimeoutSeconds: row.host.connectTimeoutSeconds,
            keepAliveSeconds: row.host.keepAliveSeconds,
            terminalType: row.host.terminalType,
            notes: copyNotes(row.host, node),
            teleportAssignment: { profileId },
          });
          taken.push(label);
          added.push(label);
        } catch (err) {
          failed.push(`${row.host.label}: ${describeError(err)}`);
        }
      }
      window.dispatchEvent(new Event(HOSTS_CHANGED));
      if (failed.length > 0) {
        setFailure(`Could not add ${failed.length} Teleport host${failed.length === 1 ? '' : 's'}: ${failed.join('; ')}`);
        return;
      }
      onAdded(`Added ${added.length} Teleport host${added.length === 1 ? '' : 's'}: ${added.join(', ')}. Your direct profiles are unchanged.`);
    } catch (err) {
      setFailure(`Could not prepare the Teleport profile: ${describeError(err)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer
      title="Use Teleport for saved hosts"
      subtitle="Selai adds a Teleport copy of each selected host. The original direct profile is not changed."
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
