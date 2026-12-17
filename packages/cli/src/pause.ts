import { join } from 'node:path';
import { AgentRegistry, AuditLog, SessionStateRepo, withItemSigner } from '@aab/core';
import { AdminCallError, adminCall } from '@aab/signer/admin-wire';
import { getPassphrase } from './daemon.ts';
import type { Unlock } from './passphrase.ts';
import { appendAudit, withDb } from './policy.ts';

type Out = (text: string) => void;

export const DEV_ADMIN_SOCKET = 'admin.sock';

export function devAdminSocketPath(dataDir: string): string {
  return join(dataDir, 'run', DEV_ADMIN_SOCKET);
}

export interface PauseOutcome {
  paused: true;
  pausedAt: number;
  alreadyPaused: boolean;
  grantsCleared: number;
  approvalsCancelled: number;
  handoffsEnded: number;
  agents: number;
  cookies: number;
  pages: number;
  offline?: boolean;
  coreUnreachable?: boolean;
}

export interface ResumeOutcome {
  paused: false;
  wasPaused: boolean;
  offline?: boolean;
}

export function formatPauseOutcome(r: PauseOutcome, json: boolean, resumeCmd: string): string {
  if (json) return `${JSON.stringify(r, null, 2)}\n`;
  const parts: string[] = [];
  if (r.grantsCleared > 0) parts.push(`${r.grantsCleared} allow-for grant(s) cleared`);
  if (r.approvalsCancelled > 0) parts.push(`${r.approvalsCancelled} pending approval(s) cancelled`);
  if (r.handoffsEnded > 0) parts.push(`${r.handoffsEnded} live handoff(s) ended`);
  if (r.coreUnreachable) {
    parts.push(
      "keyflap-core is not running (saved sessions will be wiped when it starts; broker.paused was not written to core's audit log)",
    );
  } else if (r.offline) {
    parts.push(`queued session clear for ${r.agents} agent(s) on next start`);
  } else {
    parts.push(
      `wiped sessions for ${r.agents} agent(s) (${r.cookies} cookies, ${r.pages} pages closed)`,
    );
  }
  const lead = r.alreadyPaused
    ? `Keyflap is already paused (since ${new Date(r.pausedAt).toISOString()}).`
    : 'Keyflap paused. Signer latch active (survives restarts and reboots).';
  return `${lead}\n${parts.join('; ')}.\nRun \`${resumeCmd}\` to resume (every site will require a fresh approval).\n`;
}

export function formatResumeOutcome(r: ResumeOutcome, json: boolean): string {
  if (json) return `${JSON.stringify(r, null, 2)}\n`;
  if (!r.wasPaused) return 'Keyflap was not paused.\n';
  return 'Keyflap resumed. Every site will require a fresh approval.\n';
}

export async function queryDevPauseStatus(
  dataDir: string,
): Promise<{ paused: boolean; pausedAt: number | null } | null> {
  try {
    return await adminCall<{ paused: boolean; pausedAt: number | null }>(
      devAdminSocketPath(dataDir),
      'broker.pause_status',
    );
  } catch {
    return null;
  }
}

export async function brokerPause(
  opts: { dataDir: string; json: boolean; unlock?: Unlock },
  out: Out,
): Promise<PauseOutcome> {
  const sock = devAdminSocketPath(opts.dataDir);
  try {
    const res = await adminCall<PauseOutcome>(sock, 'broker.pause');
    out(formatPauseOutcome(res, opts.json, 'keyflap resume'));
    return res;
  } catch (err) {
    if (!(err instanceof AdminCallError) || err.code !== 'unreachable') throw err;
  }
  const passphrase = await (opts.unlock ? opts.unlock() : getPassphrase(opts.dataDir));
  const signerRes = await withItemSigner(opts.dataDir, passphrase, (s) => s.pause(), {
    pauseAdmin: true,
  });
  const agents = withDb(opts.dataDir, (db) => {
    const ids = new AgentRegistry(db)
      .list()
      .filter((a) => a.revokedAt === null)
      .map((a) => a.id);
    const repo = new SessionStateRepo(db);
    const now = Date.now();
    for (const id of ids) repo.queueClear({ agentId: id, site: null, via: 'cli', now });
    appendAudit(new AuditLog(db), 'broker.paused', {
      via: 'cli',
      offline: true,
      agents: ids.length,
      pausedAt: signerRes.pausedAt,
    });
    return ids.length;
  });
  const res: PauseOutcome = {
    paused: true,
    pausedAt: signerRes.pausedAt,
    alreadyPaused: signerRes.alreadyPaused,
    grantsCleared: signerRes.grantsCleared,
    approvalsCancelled: 0,
    handoffsEnded: 0,
    agents,
    cookies: 0,
    pages: 0,
    offline: true,
  };
  out(formatPauseOutcome(res, opts.json, 'keyflap resume'));
  return res;
}

export async function brokerResume(
  opts: { dataDir: string; json: boolean; unlock?: Unlock },
  out: Out,
): Promise<ResumeOutcome> {
  const sock = devAdminSocketPath(opts.dataDir);
  try {
    const res = await adminCall<ResumeOutcome>(sock, 'broker.resume');
    out(formatResumeOutcome(res, opts.json));
    return res;
  } catch (err) {
    if (!(err instanceof AdminCallError) || err.code !== 'unreachable') throw err;
  }
  const passphrase = await (opts.unlock ? opts.unlock() : getPassphrase(opts.dataDir));
  const signerRes = await withItemSigner(opts.dataDir, passphrase, (s) => s.resume(), {
    pauseAdmin: true,
  });
  withDb(opts.dataDir, (db) => {
    appendAudit(new AuditLog(db), 'broker.resumed', {
      via: 'cli',
      offline: true,
      wasPaused: signerRes.wasPaused,
    });
  });
  const res: ResumeOutcome = {
    paused: false,
    wasPaused: signerRes.wasPaused,
    offline: true,
  };
  out(formatResumeOutcome(res, opts.json));
  return res;
}
