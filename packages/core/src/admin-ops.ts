import { AdminError, type AdminOps } from '@aab/signer/admin-wire';
import { type IntentMode, isIntentMode } from './agents.ts';
import { siteOfHost } from './browser-state.ts';
import type { Daemon } from './daemon.ts';
import { ALL_AGENTS_OPTIN, CredentialRepo } from './db.ts';
import { hasUnsafeText } from './display-text.ts';
import { registrableDomain } from './origin.ts';
import { normalizePattern } from './policy.ts';

function siteParam(p: Record<string, unknown>): string {
  const raw = str(p, 'site') as string;
  const pattern = normalizePattern(raw);
  return siteOfHost(pattern.includes('://') ? new URL(pattern).hostname : pattern);
}

export interface CoreAdminInfo {
  intentSocketPath: string;
  passwordSource: string | null;
  onPause?: () => void;
}

export interface CorePauseResult {
  agents: number;
  cookies: number;
  pages: number;
  grantsCleared: number;
  approvalsCancelled: number;
  handoffsEnded: number;
}

export async function pauseCore(
  daemon: Daemon,
  opts: {
    via: 'admin' | 'cli';
    pausedAt?: number | null;
    grantsCleared?: number;
    onPause?: () => void;
  },
): Promise<CorePauseResult> {
  const approvalsCancelled = daemon.broker.cancelPendingApprovals('broker_paused');
  try {
    opts.onPause?.();
  } catch {}
  const handoffsEnded = daemon.handoffs.cancelAll();
  const coreGrants = daemon.broker.grants.clear();
  const grantsCleared = Math.max(opts.grantsCleared ?? 0, coreGrants);
  const agents = daemon.registry
    .list()
    .filter((a) => a.revokedAt === null)
    .map((a) => a.id);
  let cookies = 0;
  let pages = 0;
  for (const id of agents) {
    const r = await daemon.sessions.clearAgent(id, 'admin');
    cookies += r.cookies;
    pages += r.pages;
  }
  const pausedAt = typeof opts.pausedAt === 'number' ? opts.pausedAt : null;
  daemon.broker.audit.append('broker.paused', {
    via: opts.via,
    agents: agents.length,
    cookies,
    pages,
    grantsCleared,
    approvalsCancelled,
    handoffsEnded,
    ...(pausedAt !== null ? { pausedAt } : {}),
  });
  return {
    agents: agents.length,
    cookies,
    pages,
    grantsCleared,
    approvalsCancelled,
    handoffsEnded,
  };
}

function str(params: Record<string, unknown>, key: string, opts: { optional?: boolean } = {}) {
  const v = params[key];
  if (v === undefined || v === null) {
    if (opts.optional) return null;
    throw new AdminError(`missing ${key}`);
  }
  if (typeof v !== 'string' || v.length === 0 || v.length > 4096) {
    throw new AdminError(`bad ${key}`);
  }
  return v;
}

async function asAdmin<T>(fn: () => T | Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof AdminError) throw err;
    throw new AdminError(err instanceof Error ? err.message : 'failed');
  }
}

export function registerCoreAdminOps(ops: AdminOps, daemon: Daemon, info: CoreAdminInfo): void {
  const audit = (event: string, fields: Record<string, unknown>) =>
    daemon.broker.audit.append(event, fields);

  ops.register('status', async () => {
    const agents = daemon.registry.list().filter((a) => a.revokedAt === null).length;
    const passwords = new CredentialRepo(daemon.db).allPasswords().length;
    let signer = 'ok';
    let paused = false;
    let pausedAt: number | null = null;
    try {
      await daemon.signer.client.ping();
      const ps = await daemon.signer.client.pauseStatus();
      paused = ps.paused;
      pausedAt = ps.pausedAt;
    } catch {
      signer = 'unreachable';
    }
    return {
      mode: 'service',
      mcpUrl: daemon.mcpUrl,
      intentSocket: info.intentSocketPath,
      agents,
      passwords,
      passwordSource: info.passwordSource,
      signer,
      paused,
      pausedAt,
    };
  });

  ops.register('agent.add', (p) =>
    asAdmin(() => {
      const rawMode = str(p, 'intentMode', { optional: true });
      if (rawMode !== null && !isIntentMode(rawMode)) throw new AdminError('bad intentMode');
      const intentMode: IntentMode = (rawMode as IntentMode | null) ?? 'hook';
      const a = daemon.registry.add(str(p, 'name') as string, { intentMode });
      audit('agent.added', {
        agentId: a.id,
        name: a.name,
        ...(intentMode === 'direct' ? { intentMode } : {}),
        via: 'admin',
      });
      return { id: a.id, name: a.name, token: a.token, intentMode };
    }),
  );
  ops.register('agent.list', () => ({ agents: daemon.registry.list() }));
  ops.register('agent.modes', () => ({ agents: daemon.registry.listDetails() }));
  ops.register('agent.mode', (p) =>
    asAdmin(() => {
      const id = str(p, 'id') as string;
      const rawMode = str(p, 'mode', { optional: true });
      if (rawMode === null) {
        if (!daemon.registry.byId(id)) throw new AdminError(`no active agent with id ${id}`);
        return { id, intentMode: daemon.registry.intentMode(id) };
      }
      if (!isIntentMode(rawMode)) throw new AdminError('bad intentMode');
      if (!daemon.registry.setIntentMode(id, rawMode)) {
        throw new AdminError(`no active agent with id ${id}`);
      }
      audit('agent.mode_changed', { agentId: id, intentMode: rawMode, via: 'admin' });
      return { id, intentMode: rawMode };
    }),
  );
  ops.register('agent.resume', (p) =>
    asAdmin(() => {
      const id = str(p, 'id') as string;
      const res = daemon.registry.resume(id);
      if (!res.resumed) throw new AdminError(`no active agent with id ${id}`);
      daemon.broker.clearDirectBurst?.(id);
      audit('agent.resumed', {
        agentId: id,
        wasPaused: res.wasPaused,
        hadCooldown: res.hadCooldown,
        via: 'admin',
      });
      return { id, ...res };
    }),
  );
  ops.register('agent.revoke', (p) =>
    asAdmin(() => {
      const id = str(p, 'id') as string;
      const revoked = daemon.registry.revoke(id);
      if (revoked) audit('agent.revoked', { agentId: id, via: 'admin' });
      return { revoked };
    }),
  );

  ops.register('password.register', (p) =>
    asAdmin(async () => {
      const itemId = str(p, 'itemId') as string;
      if (!/^pw_[A-Za-z0-9_-]{16,64}$/.test(itemId)) throw new AdminError('bad itemId');
      const domain = str(p, 'domain') as string;
      if (registrableDomain(domain) !== domain) throw new AdminError('bad domain');
      const username = str(p, 'username', { optional: true });
      if (username !== null && (username.length > 256 || hasUnsafeText(username))) {
        throw new AdminError('username must be at most 256 printable characters');
      }
      const hasTotp = p.hasTotp === true;
      new CredentialRepo(daemon.db).insertPassword({
        itemId,
        domain,
        username,
        hasTotp,
        now: Date.now(),
      });
      audit('credential.added', {
        credentialId: itemId,
        type: 'password',
        domain,
        totp: hasTotp,
      });
      return { id: itemId, domain };
    }),
  );
  ops.register('password.list', () => ({
    passwords: new CredentialRepo(daemon.db).allPasswords(),
  }));
  ops.register('password.remove', (p) =>
    asAdmin(async () => {
      const id = str(p, 'id') as string;
      const repo = new CredentialRepo(daemon.db);
      const row = repo.allPasswords().find((r) => r.id === id);
      if (!row) return { removed: false };
      if (row.source !== 'signer') {
        throw new AdminError(`that item comes from ${row.source}; remove or edit it there`);
      }
      repo.deletePassword(id);
      audit('credential.removed', { credentialId: id, type: 'password' });
      return { removed: true, signerRef: row.signer_ref };
    }),
  );

  ops.register('sessions.clear', (p) =>
    asAdmin(async () => {
      const all = p.all === true;
      const agent = str(p, 'agent', { optional: true });
      if (all === (agent !== null)) throw new AdminError('give exactly one of agent / all');
      const site = p.site === undefined || p.site === null ? null : siteParam(p);
      const agents = all
        ? daemon.registry
            .list()
            .filter((a) => a.revokedAt === null)
            .map((a) => a.id)
        : [agent as string];
      if (!all && !daemon.registry.byId(agent))
        throw new AdminError('no active agent with that id');
      audit('session.clear_requested', {
        agentId: all ? '*' : agent,
        ...(site !== null ? { site } : {}),
        via: 'admin',
      });
      let cookies = 0;
      let pages = 0;
      for (const id of agents) {
        const r =
          site === null
            ? await daemon.sessions.clearAgent(id, 'admin')
            : await daemon.sessions.clearSite(id, site, 'admin');
        cookies += r.cookies;
        pages += r.pages;
      }
      return { agents: agents.length, site, cookies, pages };
    }),
  );
  const optinAgent = (p: Record<string, unknown>) => {
    const agent = str(p, 'agent', { optional: true });
    if (agent !== null && !daemon.registry.byId(agent)) {
      throw new AdminError('no active agent with that id');
    }
    return agent ?? ALL_AGENTS_OPTIN;
  };
  ops.register('sessions.keep', (p) =>
    asAdmin(() => {
      const site = siteParam(p);
      const added = daemon.optins.add(optinAgent(p), site, 'admin');
      return { site, added };
    }),
  );
  ops.register('sessions.unkeep', (p) =>
    asAdmin(async () => {
      const site = siteParam(p);
      const agent = optinAgent(p);
      const removed = daemon.optins.remove(agent, site, 'admin');
      if (removed) {
        const ids =
          agent === ALL_AGENTS_OPTIN
            ? daemon.registry
                .list()
                .filter((a) => a.revokedAt === null)
                .map((a) => a.id)
            : [agent];
        for (const id of ids) await daemon.sessions.refilter(id);
      }
      return { site, removed };
    }),
  );

  ops.register('broker.pause', (p) =>
    asAdmin(() =>
      pauseCore(daemon, {
        via: 'admin',
        pausedAt: typeof p.pausedAt === 'number' ? p.pausedAt : null,
        ...(info.onPause ? { onPause: info.onPause } : {}),
      }),
    ),
  );

  ops.register('broker.resume', (p) =>
    asAdmin(() => {
      const wasPaused = p.wasPaused === true;
      audit('broker.resumed', { via: 'admin', wasPaused });
      return { resumed: true, wasPaused };
    }),
  );
}
