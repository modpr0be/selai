import type { HostView, TeleportNode, TeleportProfile } from '../ipc';

/** How strongly one saved direct host maps to one Teleport node. */
export type MatchStatus = 'match' | 'ip-only' | 'ambiguous' | 'none' | 'already';
export type MatchedBy = 'label' | 'hostname' | 'ip' | null;

export interface MatchTarget {
  hostname: string;
  port: number;
}

export interface MatchRow {
  host: HostView;
  status: MatchStatus;
  candidates: TeleportNode[];
  node: TeleportNode | null;
  matchedBy: MatchedBy;
  target: MatchTarget | null;
  loginAllowed: boolean;
  checked: boolean;
  note: string | null;
}

/** Teleport hosts and profiles that already exist, for "Already added". */
export interface ExistingTeleport {
  hosts: HostView[];
  profiles: TeleportProfile[];
}

const AGENT_PORT = 3022;
const DEFAULT_SSH_PORT = 22;

function lower(value: string): string {
  return value.trim().toLowerCase();
}

function isIpv4(value: string): boolean {
  const parts = value.split('.');
  return parts.length === 4 && parts.every((part) => {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
    return Number(part) <= 255;
  });
}

function isIpv6(value: string): boolean {
  if (!value.includes(':')) return false;
  try {
    // The URL parser validates the literal and rejects host names and ports.
    const url = new URL(`http://[${value}]/`);
    return url.hostname.startsWith('[');
  } catch {
    return false;
  }
}

/** An IPv4 or IPv6 literal, with optional IPv6 brackets. */
export function isIpLiteral(value: string): boolean {
  const raw = value.trim();
  if (!raw) return false;
  const bare = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  return isIpv4(bare) || isIpv6(bare);
}

function isLoopback(ip: string): boolean {
  if (ip === '::1' || ip === '0.0.0.0') return true;
  return ip.split('.')[0] === '127';
}

/**
 * The IP part of a node address such as `10.1.1.66:3022`, or null when the
 * address is empty, not an IP literal, or a loopback address.
 */
export function addrIp(addr: string): string | null {
  const value = addr.trim();
  if (!value) return null;
  let ip: string | null = null;
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end > 1) ip = value.slice(1, end);
  } else if (isIpLiteral(value)) {
    ip = value;
  } else {
    const colon = value.lastIndexOf(':');
    if (colon > 0) {
      const host = value.slice(0, colon);
      if (isIpLiteral(host)) ip = host;
    }
  }
  if (!ip || !isIpLiteral(ip) || isLoopback(ip)) return null;
  return ip.toLowerCase();
}

function hostIp(hostname: string): string | null {
  const raw = hostname.trim();
  const bare = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw;
  if (!isIpLiteral(bare) || isLoopback(bare)) return null;
  return bare.toLowerCase();
}

/** Mirrors `selai_domain::Hostname::parse` for DNS names. */
export function validDnsName(name: string): boolean {
  if (name.length > 253) return false;
  return name.split('.').every((label) =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

function portFromAddr(addr: string): number {
  const value = addr.trim();
  const tail = value.startsWith('[')
    ? value.slice(value.indexOf(']') + 1)
    : value;
  const match = /:(\d+)$/.exec(tail);
  if (!match) return DEFAULT_SSH_PORT;
  const port = Number(match[1]);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : DEFAULT_SSH_PORT;
}

/**
 * The new host name and port for a Teleport copy. A duplicated node hostname,
 * or a name that fails host validation, falls back to `<UUID>.<cluster>`.
 */
export function copyTarget(node: TeleportNode, nodes: TeleportNode[], cluster: string): MatchTarget {
  const hostname = lower(node.hostname);
  const clusterName = lower(cluster);
  const duplicated = nodes.some((other) => other.id !== node.id && lower(other.hostname) === hostname);
  const named = `${hostname}.${clusterName}`;
  const target = !duplicated && validDnsName(named)
    ? named
    : `${lower(node.id)}.${clusterName}`;
  const port = node.subKind === 'openssh' ? portFromAddr(node.addr) : AGENT_PORT;
  return { hostname: target, port };
}

export function isDirectHost(host: HostView): boolean {
  return host.kind === 'ssh' && !host.teleportProfileId && !host.proxyId && !host.archived;
}

function k2Matches(host: HostView, node: TeleportNode, cluster: string): boolean {
  const hostname = lower(host.hostname);
  const nodeHost = lower(node.hostname);
  const clusterName = lower(cluster);
  return hostname === nodeHost
    || hostname === `${nodeHost}.${clusterName}`
    || hostname === `${lower(node.id)}.${clusterName}`;
}

function dedupeNodes(nodes: TeleportNode[]): TeleportNode[] {
  const seen = new Set<string>();
  return nodes.filter((node) => {
    if (seen.has(node.id)) return false;
    seen.add(node.id);
    return true;
  });
}

function joinNotes(notes: Array<string | null>): string | null {
  const text = notes.filter((note): note is string => Boolean(note)).join(' ');
  return text || null;
}

function loginNote(username: string, logins: string[]): string | null {
  return logins.includes(username)
    ? null
    : `Teleport does not allow login ${username}.`;
}

/** True when a saved Teleport host already covers this target and login. */
export function isAlreadyAdded(
  host: HostView,
  target: MatchTarget,
  cluster: string,
  existing: ExistingTeleport,
): boolean {
  const clusterName = lower(cluster);
  return existing.hosts.some((candidate) => {
    if (!candidate.teleportProfileId || candidate.archived) return false;
    if (lower(candidate.hostname) !== lower(target.hostname)) return false;
    if (candidate.username !== host.username) return false;
    const profile = existing.profiles.find((item) => item.id === candidate.teleportProfileId);
    return profile !== undefined && lower(profile.cluster) === clusterName;
  });
}

/**
 * Maps every saved direct host to at most one strong Teleport candidate.
 * K1 (label) and K2 (hostname) beat K3 (IP), so an IP match can never make a
 * strong match ambiguous.
 */
export function matchHosts(
  hosts: HostView[],
  nodes: TeleportNode[],
  cluster: string,
  logins: string[],
  existing: ExistingTeleport = { hosts: [], profiles: [] },
): MatchRow[] {
  const rows = hosts
    .filter(isDirectHost)
    .map((host) => buildRow(host, nodes, cluster, logins, existing));

  // One node claimed by more than one host through K3 only is ambiguous for
  // every one of those hosts.
  const ipClaims = new Map<string, number>();
  for (const row of rows) {
    if (row.status === 'ip-only' && row.node) {
      ipClaims.set(row.node.id, (ipClaims.get(row.node.id) ?? 0) + 1);
    }
  }
  for (const row of rows) {
    if (row.status !== 'ip-only' || !row.node) continue;
    if ((ipClaims.get(row.node.id) ?? 0) < 2) continue;
    row.status = 'ambiguous';
    row.checked = false;
    row.matchedBy = null;
    row.note = joinNotes(['Ambiguous. Choose a server.', loginNote(row.host.username, logins)]);
    row.target = null;
  }
  return rows;
}

function buildRow(
  host: HostView,
  nodes: TeleportNode[],
  cluster: string,
  logins: string[],
  existing: ExistingTeleport,
): MatchRow {
  const labelHits = nodes.filter((node) => lower(node.hostname) === lower(host.label));
  const hostnameHits = nodes.filter((node) => k2Matches(host, node, cluster));
  const ip = hostIp(host.hostname);
  const ipHits = ip === null
    ? []
    : nodes.filter((node) => addrIp(node.addr) === ip);
  const strong = dedupeNodes([...labelHits, ...hostnameHits]);
  const candidates = strong.length > 0 ? strong : dedupeNodes(ipHits);
  const matchedBy: MatchedBy = strong.length > 0
    ? (labelHits.length > 0 ? 'label' : 'hostname')
    : (candidates.length > 0 ? 'ip' : null);
  const loginAllowed = logins.includes(host.username);
  const warning = loginNote(host.username, logins);

  let status: MatchStatus;
  let note: string | null;
  let node: TeleportNode | null = null;
  let target: MatchTarget | null = null;
  if (candidates.length === 0) {
    status = 'none';
    note = joinNotes(['No matching server.', warning]);
  } else if (candidates.length > 1) {
    status = 'ambiguous';
    note = joinNotes(['Ambiguous. Choose a server.', warning]);
  } else {
    node = candidates[0]!;
    target = copyTarget(node, nodes, cluster);
    if (strong.length > 0) {
      status = 'match';
      note = warning;
    } else {
      status = 'ip-only';
      note = joinNotes(['Same IP only. Check this match.', warning]);
    }
  }

  if (target !== null && node !== null && isAlreadyAdded(host, target, cluster, existing)) {
    status = 'already';
    note = warning;
  }

  return {
    host,
    status,
    candidates,
    node,
    matchedBy,
    target,
    loginAllowed,
    checked: status === 'match' && loginAllowed,
    note,
  };
}

/** Applies a picker choice to a row. */
export function pickNode(
  row: MatchRow,
  node: TeleportNode,
  nodes: TeleportNode[],
  cluster: string,
): MatchRow {
  return {
    ...row,
    status: 'match',
    node,
    target: copyTarget(node, nodes, cluster),
    checked: row.loginAllowed,
    note: row.loginAllowed ? null : `Teleport does not allow login ${row.host.username}.`,
  };
}

function cleanLabel(value: string): string {
  return value
    .replace(/[^A-Za-z0-9 ._-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/** `<label> teleport`, then ` teleport 2`, ` teleport 3`, within 48 characters. */
export function copyLabel(label: string, taken: string[]): string {
  const takenLower = new Set(taken.map((value) => value.toLowerCase()));
  let base = cleanLabel(label);
  if (!base) base = 'host';
  if (!/^[A-Za-z0-9]/.test(base)) base = `host ${base}`;
  base = base.slice(0, 48).trim();
  for (let attempt = 1; ; attempt += 1) {
    const suffix = attempt === 1 ? ' teleport' : ` teleport ${attempt}`;
    const room = Math.max(0, 48 - suffix.length);
    const candidate = `${base.slice(0, room).trim()}${suffix}`;
    if (!takenLower.has(candidate.toLowerCase())) return candidate;
  }
}

export function copyNotes(host: HostView, node: TeleportNode): string {
  return `Teleport copy of ${host.label} (${host.username}@${host.hostname}:${host.port}). Node ${node.id}.`;
}
