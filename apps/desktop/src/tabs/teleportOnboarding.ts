import {
  describeError,
  hostList,
  hostSave,
  HOSTS_CHANGED,
  teleportNodeList,
  teleportProfileList,
  teleportProfileSave,
  teleportSessionStatus,
  teleportStatus,
  type HostView,
  type TeleportActiveSession,
  type TeleportNode,
  type TeleportProfile,
} from '../ipc';
import { collectPages } from '../ui/collectPages';
import {
  copyLabel,
  copyNotes,
  isAlreadyAdded,
  matchHosts,
  type MatchRow,
  type MatchTarget,
} from './teleportMatch';

export type OnboardingTrigger = 'start' | 'session' | 'import' | 'focus';

export type OnboardingReason =
  | 'added' | 'partial' | 'failed' | 'no-proxy'
  | 'profile-failed' | 'no-session' | 'unchanged'
  | 'cancelled' | 'error';

export interface OnboardingResult {
  trigger: OnboardingTrigger;
  reason: OnboardingReason;
  cluster: string | null;
  added: Array<{ label: string; identity: string }>;
  failed: Array<{ label: string; identity: string; error: string }>;
}

export interface CopyRow {
  row: MatchRow;
  identity: string;
}

export interface ApplyCopiesInput {
  session: TeleportActiveSession;
  proxy: string;
  copies: CopyRow[];
  expectedSessionKey: string;
  getGeneration?: () => number;
}

export interface ApplyCopiesResult {
  added: Array<{ label: string; identity: string }>;
  failed: Array<{ label: string; identity: string; error: string }>;
}

export interface OnboardingInput {
  hosts: HostView[];
  nodes: TeleportNode[];
  session: TeleportActiveSession;
  profiles: TeleportProfile[];
  ledger: ReadonlySet<string>;
}

export interface OnboardingPlan {
  writes: CopyRow[];
  remember: string[];
}

/** Fired on the window after every finished run that was not cancelled. */
export const TELEPORT_ONBOARDING_EVENT = 'selai:teleport-onboarding';

const LEDGER_KEY = 'selai.teleport.onboarded';

/** The saved copy is identified by cluster, destination, and login, not by label. */
export const copyIdentity = (
  cluster: string,
  target: MatchTarget,
  username: string,
) =>
  `${cluster.trim().toLowerCase()}|${target.hostname.trim().toLowerCase()}|${username}`;

export const sessionKey = (active: TeleportActiveSession) =>
  `${active.username}|${active.cluster.trim().toLowerCase()}|${(active.proxy ?? '').trim().toLowerCase()}|${active.validUntil}`;

/** Canonical identities the user already received a copy for. Corrupt data is empty. */
export function readLedger(): ReadonlySet<string> {
  try {
    const raw = window.localStorage.getItem(LEDGER_KEY);
    if (!raw) return new Set();
    const value: unknown = JSON.parse(raw);
    if (!Array.isArray(value)) return new Set();
    return new Set(value.filter((item): item is string => typeof item === 'string'));
  } catch {
    return new Set();
  }
}

export function rememberLedger(identities: string[]): void {
  if (identities.length === 0) return;
  try {
    const next = new Set(readLedger());
    for (const identity of identities) next.add(identity);
    window.localStorage.setItem(LEDGER_KEY, JSON.stringify([...next]));
  } catch {
    // A full or unavailable storage keeps the current session working.
  }
}

/**
 * Selects the strong matches that still need a copy. `checked` belongs to the
 * review table, so the planner ignores it. No IPC, storage, or clock reads.
 */
export function planTeleportOnboarding(input: OnboardingInput): OnboardingPlan {
  const rows = matchHosts(
    input.hosts,
    input.nodes,
    input.session.cluster,
    input.session.logins,
    { hosts: input.hosts, profiles: input.profiles },
  );
  const seen = new Set<string>();
  const writes: CopyRow[] = [];
  const remember: string[] = [];
  for (const row of rows) {
    if (row.node === null || row.target === null) continue;
    const identity = copyIdentity(input.session.cluster, row.target, row.host.username);
    if (row.status === 'already') {
      remember.push(identity);
      continue;
    }
    if (row.status !== 'match' || !row.loginAllowed) continue;
    if (input.ledger.has(identity) || seen.has(identity)) continue;
    seen.add(identity);
    writes.push({ row, identity });
  }
  return { writes, remember };
}

export interface TeleportNotice {
  text: string;
  tone: 'success' | 'danger';
}

function hostCount(count: number): string {
  return `${count} Teleport host${count === 1 ? '' : 's'}`;
}

/** At most three labels, so a long list cannot fill the sidebar. */
function labelSummary(labels: string[]): string {
  if (labels.length <= 3) return labels.join(', ');
  return `${labels.slice(0, 3).join(', ')}, and ${labels.length - 3} more`;
}

export function teleportNotice(result: OnboardingResult): TeleportNotice | null {
  switch (result.reason) {
    case 'added':
      return {
        text: `Added ${hostCount(result.added.length)} in ${result.cluster ?? 'your Teleport cluster'}: `
          + `${labelSummary(result.added.map((item) => item.label))}. Your direct hosts are unchanged.`,
        tone: 'success',
      };
    case 'partial': {
      const first = result.failed[0];
      return {
        text: `Added ${hostCount(result.added.length)}. Could not add ${result.failed.length}: `
          + `${first?.label ?? 'a host'}: ${first?.error ?? 'unknown error'}. `
          + 'Selai tries again when you return to the window.',
        tone: 'danger',
      };
    }
    case 'failed': {
      const first = result.failed[0];
      return {
        text: `Could not add Teleport hosts: ${first?.label ?? 'a host'}: ${first?.error ?? 'unknown error'}. `
          + 'Selai tries again when you return to the window.',
        tone: 'danger',
      };
    }
    case 'no-proxy':
      return {
        text: 'Teleport is signed in, but tsh did not report the proxy address, so Selai added no '
          + 'Teleport hosts. In Settings > Teleport, select Log out, then sign in again with the '
          + 'proxy address.',
        tone: 'danger',
      };
    case 'profile-failed':
      return {
        text: `Selai could not save the Teleport profile for ${result.cluster ?? 'your Teleport cluster'}, `
          + `so no Teleport hosts were added: ${result.failed[0]?.error ?? 'unknown error'}. `
          + 'Select Review hosts in Settings > Teleport to try again.',
        tone: 'danger',
      };
    default:
      return null;
  }
}

/** A detected session change inside the writer. Nothing was saved. */
export class TeleportSessionChangedError extends Error {
  constructor() {
    super('The Teleport session changed before the hosts were saved.');
    this.name = 'TeleportSessionChangedError';
  }
}

/** The route profile could not be saved, so no host was written. */
export class TeleportProfileSaveError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TeleportProfileSaveError';
  }
}

// ---- module state -----------------------------------------------------------

let inFlight: Promise<OnboardingResult> | null = null;
let rerun = false;
let generation = 0;
let writeLock: Promise<unknown> = Promise.resolve();
let lastSessionKey: string | null = null;

/** ponytail: test-only reset for module state; no product path calls it. */
export function resetTeleportOnboardingForTests(): void {
  inFlight = null;
  rerun = false;
  generation = 0;
  writeLock = Promise.resolve();
  lastSessionKey = null;
}

/**
 * Stops the current run before its next write and makes every later check see
 * a new generation. Called on vault lock and unmount.
 */
export function cancelTeleportOnboarding(): void {
  generation += 1;
  rerun = false;
  lastSessionKey = null;
}

function emptyResult(
  trigger: OnboardingTrigger,
  reason: OnboardingReason,
  cluster: string | null,
): OnboardingResult {
  return { trigger, reason, cluster, added: [], failed: [] };
}

function dispatchResult(result: OnboardingResult): void {
  window.dispatchEvent(new CustomEvent<OnboardingResult>(TELEPORT_ONBOARDING_EVENT, { detail: result }));
}

async function sessionMatches(expected: string): Promise<boolean> {
  const status = await teleportSessionStatus();
  const active = status.active;
  return active !== null && !active.expired && sessionKey(active) === expected;
}

/**
 * The one write path for automatic onboarding and manual review. Runs inside a
 * promise chain shared by both, reloads hosts and profiles, and rechecks the
 * session and generation before each write.
 */
export function applyTeleportCopies(input: ApplyCopiesInput): Promise<ApplyCopiesResult> {
  const startGeneration = input.getGeneration?.();
  const task = writeLock.then(() => {
    // The vault may lock while this call waits, so compare against the
    // generation from the call, not from the moment the lock was granted.
    if (generationChanged(input, startGeneration)) return { added: [], failed: [] };
    return writeCopies(input, startGeneration);
  });
  writeLock = task.then(() => undefined, () => undefined);
  return task;
}

function generationChanged(
  input: ApplyCopiesInput,
  startGeneration: number | undefined,
): boolean {
  return input.getGeneration !== undefined && input.getGeneration() !== startGeneration;
}

async function writeCopies(
  input: ApplyCopiesInput,
  startGeneration: number | undefined,
): Promise<ApplyCopiesResult> {
  const { session } = input;
  const stopRequested = () => generationChanged(input, startGeneration);
  const [hosts, profiles] = await Promise.all([
    collectPages((cursor) => hostList(undefined, false, cursor)),
    teleportProfileList(),
  ]);
  const copies = input.copies.filter((copy) => copy.row.target !== null
    && !isAlreadyAdded(copy.row.host, copy.row.target, session.cluster, { hosts, profiles }));
  if (copies.length === 0) return { added: [], failed: [] };
  if (stopRequested() || !(await sessionMatches(input.expectedSessionKey))) {
    throw new TeleportSessionChangedError();
  }
  let profile = profiles.find((item) => item.proxy === input.proxy
    && item.cluster === session.cluster && item.user === session.username) ?? null;
  if (!profile) {
    if (stopRequested() || !(await sessionMatches(input.expectedSessionKey))) {
      throw new TeleportSessionChangedError();
    }
    try {
      profile = await teleportProfileSave({
        proxy: input.proxy,
        cluster: session.cluster,
        user: session.username,
      });
    } catch (err) {
      throw new TeleportProfileSaveError(describeError(err));
    }
  }
  const profileId = profile.id;
  const taken = hosts.map((host) => host.label);
  const added: ApplyCopiesResult['added'] = [];
  const failed: ApplyCopiesResult['failed'] = [];
  for (const copy of copies) {
    const target = copy.row.target;
    const node = copy.row.node;
    if (!target || !node) continue;
    if (stopRequested() || !(await sessionMatches(input.expectedSessionKey))) {
      lastSessionKey = null;
      break;
    }
    const label = copyLabel(copy.row.host.label, taken);
    try {
      await hostSave({
        label,
        groupId: copy.row.host.groupId,
        hostname: target.hostname,
        port: target.port,
        username: copy.row.host.username,
        authMethod: 'auto',
        privateKeyPath: null,
        connectTimeoutSeconds: copy.row.host.connectTimeoutSeconds,
        keepAliveSeconds: copy.row.host.keepAliveSeconds,
        terminalType: copy.row.host.terminalType,
        notes: copyNotes(copy.row.host, node),
        teleportAssignment: { profileId },
      });
      taken.push(label);
      added.push({ label, identity: copy.identity });
      rememberLedger([copy.identity]);
    } catch (err) {
      failed.push({ label: copy.row.host.label, identity: copy.identity, error: describeError(err) });
    }
  }
  if (added.length > 0) window.dispatchEvent(new Event(HOSTS_CHANGED));
  return { added, failed };
}

async function executeRun(trigger: OnboardingTrigger): Promise<OnboardingResult> {
  const runGeneration = generation;
  let status;
  try {
    status = await teleportStatus();
  } catch {
    return emptyResult(trigger, 'error', null);
  }
  if (!status.enabled || !status.binary) return emptyResult(trigger, 'no-session', null);
  let first;
  try {
    first = await teleportSessionStatus();
  } catch {
    return emptyResult(trigger, 'error', null);
  }
  const active = first.active;
  if (!active || active.expired) return emptyResult(trigger, 'no-session', active?.cluster ?? null);
  const key = sessionKey(active);
  if (generation !== runGeneration) return emptyResult(trigger, 'cancelled', active.cluster);
  // Focus runs are cheap only when the session did not change since the last run.
  if (trigger === 'focus' && lastSessionKey === key) {
    return emptyResult(trigger, 'unchanged', active.cluster);
  }
  lastSessionKey = key;
  if (!active.proxy) return emptyResult(trigger, 'no-proxy', active.cluster);
  const proxy = active.proxy;
  let nodes: TeleportNode[];
  let hosts: HostView[];
  let profiles: TeleportProfile[];
  try {
    [nodes, hosts, profiles] = await Promise.all([
      teleportNodeList(),
      collectPages((cursor) => hostList(undefined, false, cursor))
        .then((rows) => rows.filter((host) => host.kind === 'ssh')),
      teleportProfileList(),
    ]);
  } catch {
    return emptyResult(trigger, 'error', active.cluster);
  }
  if (generation !== runGeneration) return emptyResult(trigger, 'cancelled', active.cluster);
  const plan = planTeleportOnboarding({
    hosts,
    nodes,
    session: active,
    profiles,
    ledger: readLedger(),
  });
  rememberLedger(plan.remember);
  if (plan.writes.length === 0) return emptyResult(trigger, 'unchanged', active.cluster);
  let second;
  try {
    second = await teleportSessionStatus();
  } catch {
    return emptyResult(trigger, 'error', active.cluster);
  }
  const next = second.active;
  if (!next || next.expired || sessionKey(next) !== key) {
    if (lastSessionKey === key) lastSessionKey = null;
    rerun = true;
    return emptyResult(trigger, 'no-session', active.cluster);
  }
  try {
    const applied = await applyTeleportCopies({
      session: active,
      proxy,
      copies: plan.writes,
      expectedSessionKey: key,
      getGeneration: () => generation,
    });
    if (generation !== runGeneration) return emptyResult(trigger, 'cancelled', active.cluster);
    // A failed row keeps the throttle open so the next focus can retry it.
    if (applied.failed.length > 0) lastSessionKey = null;
    const reason: OnboardingReason = applied.added.length > 0
      ? (applied.failed.length > 0 ? 'partial' : 'added')
      : (applied.failed.length > 0 ? 'failed' : 'unchanged');
    return { trigger, reason, cluster: active.cluster, added: applied.added, failed: applied.failed };
  } catch (err) {
    if (err instanceof TeleportSessionChangedError) {
      if (generation !== runGeneration) return emptyResult(trigger, 'cancelled', active.cluster);
      lastSessionKey = null;
      rerun = true;
      return emptyResult(trigger, 'no-session', active.cluster);
    }
    if (err instanceof TeleportProfileSaveError) {
      lastSessionKey = null;
      return {
        trigger,
        reason: 'profile-failed',
        cluster: active.cluster,
        added: [],
        failed: [{ label: active.cluster, identity: '', error: err.message }],
      };
    }
    return emptyResult(trigger, 'error', active.cluster);
  }
}

/**
 * Starts one run. A call while a run is active returns that run and requests
 * one trailing run, so four triggers can fire close together without piling up
 * node lists or writes.
 */
export function runTeleportOnboarding(trigger: OnboardingTrigger): Promise<OnboardingResult> {
  if (inFlight) {
    rerun = true;
    return inFlight;
  }
  const task = executeRun(trigger).then(
    (result) => {
      if (result.reason !== 'cancelled') dispatchResult(result);
      return result;
    },
    () => {
      const result = emptyResult(trigger, 'error', null);
      dispatchResult(result);
      return result;
    },
  );
  inFlight = task;
  void task.finally(() => {
    if (inFlight === task) inFlight = null;
    if (rerun) {
      rerun = false;
      void runTeleportOnboarding('session');
    }
  });
  return task;
}
