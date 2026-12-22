import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import {
  AgentRegistry,
  ALL_AGENTS,
  AuditLog,
  type DefaultPolicyMode,
  openDb,
  type PolicyMode,
  type PolicyRule,
  PolicyStore,
  printable,
} from '@aab/core';
import { formatDuration } from './format.ts';

type Out = (text: string) => void;

export class PolicyCliError extends Error {}

export function withDb<T>(target: string | DatabaseSync, fn: (db: DatabaseSync) => T): T {
  if (typeof target !== 'string') return fn(target);
  const dataDir = target;
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const db = openDb(join(dataDir, 'broker.sqlite'));
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

export function appendAudit(audit: AuditLog, type: string, payload: Record<string, unknown>) {
  let lastErr: unknown;
  for (let i = 0; i < 5; i++) {
    try {
      audit.append(type, payload);
      return;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

function agentScope(db: DatabaseSync, agent: string | null): string {
  if (agent === null) return ALL_AGENTS;
  if (!new AgentRegistry(db).byId(agent)) {
    throw new PolicyCliError(`no active agent with id ${agent} (see keyflap agent list)`);
  }
  return agent;
}

function describeRule(r: PolicyRule): string {
  const mode =
    r.mode === 'allow-for'
      ? `allow-for ${formatDuration(r.allowForMs ?? 0)}`
      : r.mode === 'none'
        ? 'no mode of its own'
        : r.mode;
  const ttl = r.sessionTtlMs === null ? '' : `, session TTL ${formatDuration(r.sessionTtlMs)}`;
  return `${mode}${ttl}`;
}

function runImmediateTransaction<T>(db: DatabaseSync, fn: () => T): T {
  let lastErr: unknown;
  for (let i = 0; i < 5; i++) {
    try {
      db.exec('BEGIN IMMEDIATE');
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      if (db.isTransaction) db.exec('ROLLBACK');
      lastErr = err;
      const msg = err instanceof Error ? err.message : '';
      if (!msg.includes('SQLITE_BUSY') && !msg.includes('database is locked')) throw err;
    }
  }
  throw lastErr;
}

export function policySet(
  opts: {
    dataDir: string;
    db?: DatabaseSync;
    site: string;
    agent: string | null;
    mode: PolicyMode | null;
    allowForMs: number | null;
    sessionTtlMs: number | null | undefined;
  },
  out: Out,
): PolicyRule | null {
  return withDb(opts.db ?? opts.dataDir, (db) => {
    const agentId = agentScope(db, opts.agent);
    const rule = runImmediateTransaction(db, () => {
      const next = new PolicyStore(db).set(opts.site, agentId, {
        ...(opts.mode !== null ? { mode: opts.mode } : {}),
        ...(opts.allowForMs !== null ? { allowForMs: opts.allowForMs } : {}),
        ...(opts.sessionTtlMs !== undefined ? { sessionTtlMs: opts.sessionTtlMs } : {}),
      });
      if (next === null) {
        new AuditLog(db).append('policy.removed', { pattern: opts.site, agentId });
      } else {
        new AuditLog(db).append('policy.set', {
          pattern: next.pattern,
          agentId,
          mode: next.mode,
          ...(next.allowForMs !== null ? { allowForMs: next.allowForMs } : {}),
          ...(next.sessionTtlMs !== null ? { sessionTtlMs: next.sessionTtlMs } : {}),
        });
      }
      return next;
    });
    const who = agentId === ALL_AGENTS ? 'all agents' : `agent ${printable(agentId)}`;
    if (rule === null) {
      out(`Removed the rule for ${printable(opts.site)} (${who}): it set nothing.\n`);
      return null;
    }
    out(
      `${printable(rule.pattern)} (${who}): ${describeRule(rule)}. Applies from the next request.\n`,
    );
    return rule;
  });
}

export function policyRemove(
  opts: { dataDir: string; db?: DatabaseSync; site: string; agent: string | null },
  out: Out,
): boolean {
  return withDb(opts.db ?? opts.dataDir, (db) => {
    const agentId = opts.agent ?? ALL_AGENTS;
    const removed = runImmediateTransaction(db, () => {
      const ok = new PolicyStore(db).remove(opts.site, agentId);
      if (!ok) {
        throw new PolicyCliError(
          `no rule for ${printable(opts.site)} (${agentId === ALL_AGENTS ? 'all agents' : `agent ${printable(agentId)}`})`,
        );
      }
      new AuditLog(db).append('policy.removed', { pattern: opts.site, agentId });
      return ok;
    });
    out(`Removed the rule for ${printable(opts.site)}.\n`);
    return removed;
  });
}

export interface PolicyListing {
  site: string;
  agentId: string;
  agentName: string | null;
  mode: PolicyRule['mode'];
  allowForMs: number | null;
  sessionTtlMs: number | null;
  updatedAt: number;
}

export function listPolicies(db: DatabaseSync, agent: string | null): PolicyListing[] {
  const names = new Map(new AgentRegistry(db).list().map((a) => [a.id, a.name]));
  return new PolicyStore(db)
    .list()
    .filter((r) => agent === null || r.agentId === agent || r.agentId === ALL_AGENTS)
    .map((r) => ({
      site: r.pattern,
      agentId: r.agentId,
      agentName: r.agentId === ALL_AGENTS ? null : (names.get(r.agentId) ?? null),
      mode: r.mode,
      allowForMs: r.allowForMs,
      sessionTtlMs: r.sessionTtlMs,
      updatedAt: r.updatedAt,
    }));
}

export function policyTable(rows: PolicyListing[]): string {
  const table = [
    ['SITE', 'AGENT', 'MODE', 'SESSION TTL'],
    ...rows.map((r) => [
      printable(r.site),
      r.agentId === ALL_AGENTS
        ? '* (all)'
        : `${printable(r.agentName ?? '(revoked)')} ${printable(r.agentId)}`,
      r.mode === 'allow-for'
        ? `allow-for ${formatDuration(r.allowForMs ?? 0)}`
        : r.mode === 'none'
          ? '-'
          : r.mode,
      r.sessionTtlMs === null ? '-' : formatDuration(r.sessionTtlMs),
    ]),
  ];
  const widths = [0, 1, 2].map((i) => Math.max(...table.map((r) => (r[i] as string).length)));
  return `${table
    .map((r) =>
      r
        .map((c, i) => (i < 3 ? c.padEnd(widths[i] as number) : c))
        .join('  ')
        .trimEnd(),
    )
    .join('\n')}\n`;
}

export function policyList(
  opts: {
    dataDir: string;
    db?: DatabaseSync;
    agent: string | null;
    json: boolean;
    defaultPolicy?: DefaultPolicyMode;
  },
  out: Out,
): PolicyListing[] {
  const rows = withDb(opts.db ?? opts.dataDir, (db) => listPolicies(db, opts.agent));
  const defaultDeny = opts.defaultPolicy === 'deny';
  if (opts.json) out(`${JSON.stringify(rows, null, 2)}\n`);
  else if (rows.length === 0) {
    out(
      defaultDeny
        ? 'No policy rules: default-deny is active (every site is denied until allowlisted with keyflap policy set).\n'
        : 'No policy rules: every site asks (high-risk sites ask with user verification).\n',
    );
  } else {
    if (defaultDeny) {
      out('Default policy: deny (sites without a matching rule below are denied).\n');
    }
    out(policyTable(rows));
  }
  return rows;
}
