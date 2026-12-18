import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AgentIdentity } from './broker.ts';
import { hasUnsafeText } from './display-text.ts';

export const AGENT_TOKEN_PREFIX = 'aab_agent_';
const TOKEN_RE = /^aab_agent_[A-Za-z0-9_-]{43}$/;
const MAX_NAME = 64;

export type IntentMode = 'hook' | 'direct';

export const DIRECT_COOLDOWN_LADDER_MS = [60_000, 5 * 60_000, 15 * 60_000, 60 * 60_000] as const;
export const DIRECT_PAUSE_STRIKES = 5;
export const DIRECT_PAUSED_UNTIL = Number.MAX_SAFE_INTEGER;

export interface NewAgent extends AgentIdentity {
  token: string;
}

export interface AgentListing extends AgentIdentity {
  createdAt: number;
  revokedAt: number | null;
}

export interface AgentCooldownState {
  strikes: number;
  cooldownUntil: number | null;
  pausedUntil: number | null;
}

export interface AgentDetails extends AgentListing {
  intentMode: IntentMode;
  cooldownStrikes: number;
  cooldownUntil: number | null;
  pausedUntil: number | null;
}

export function isIntentMode(v: unknown): v is IntentMode {
  return v === 'hook' || v === 'direct';
}

const tokenHash = (token: string) => createHash('sha256').update(token).digest('hex');

export class AgentRegistry {
  private readonly db: DatabaseSync;
  private readonly now: () => number;
  private readonly revokeListeners = new Set<(id: string) => void>();

  constructor(db: DatabaseSync, opts: { now?: () => number } = {}) {
    this.db = db;
    this.now = opts.now ?? Date.now;
  }

  add(name: string, opts: { intentMode?: IntentMode } = {}): NewAgent {
    if (
      typeof name !== 'string' ||
      name.length === 0 ||
      name.length > MAX_NAME ||
      name.trim() !== name ||
      hasUnsafeText(name)
    ) {
      throw new Error(`agent name must be 1..${MAX_NAME} printable characters, no outer spaces`);
    }
    const mode = opts.intentMode ?? 'hook';
    if (!isIntentMode(mode)) {
      throw new Error(`invalid intent mode: ${String(mode)}`);
    }
    const clash = this.db
      .prepare(
        'SELECT 1 FROM agents WHERE name = ? AND revoked_at IS NULL AND token_hash IS NOT NULL',
      )
      .get(name);
    if (clash) throw new Error(`an active agent named "${name}" already exists`);
    const id = randomUUID();
    const token = AGENT_TOKEN_PREFIX + randomBytes(32).toString('base64url');
    this.db
      .prepare(
        'INSERT INTO agents (id, name, created_at, token_hash, intent_mode) VALUES (?, ?, ?, ?, ?)',
      )
      .run(id, name, this.now(), tokenHash(token), mode);
    return { id, name, token };
  }

  intentMode(id: unknown): IntentMode {
    if (typeof id !== 'string' || id.length === 0 || id.length > 128) return 'hook';
    const row = this.db
      .prepare(
        'SELECT intent_mode FROM agents WHERE id = ? AND revoked_at IS NULL AND token_hash IS NOT NULL',
      )
      .get(id) as { intent_mode?: unknown } | undefined;
    return row?.intent_mode === 'direct' ? 'direct' : 'hook';
  }

  setIntentMode(id: string, mode: IntentMode): boolean {
    if (!isIntentMode(mode)) throw new Error(`invalid intent mode: ${String(mode)}`);
    const res = this.db
      .prepare(
        'UPDATE agents SET intent_mode = ? WHERE id = ? AND revoked_at IS NULL AND token_hash IS NOT NULL',
      )
      .run(mode, id);
    return Number(res.changes) > 0;
  }

  cooldownState(id: unknown): AgentCooldownState | null {
    if (typeof id !== 'string' || id.length === 0 || id.length > 128) return null;
    const row = this.db
      .prepare(
        `SELECT cooldown_strikes, cooldown_until, paused_until
         FROM agents WHERE id = ? AND revoked_at IS NULL AND token_hash IS NOT NULL`,
      )
      .get(id) as
      | { cooldown_strikes: number; cooldown_until: number | null; paused_until: number | null }
      | undefined;
    if (!row) return null;
    return {
      strikes: row.cooldown_strikes,
      cooldownUntil: row.cooldown_until,
      pausedUntil: row.paused_until,
    };
  }

  recordStrike(id: string, at = this.now()): AgentCooldownState | null {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db
        .prepare(
          `SELECT cooldown_strikes FROM agents
           WHERE id = ? AND revoked_at IS NULL AND token_hash IS NOT NULL`,
        )
        .get(id) as { cooldown_strikes: number } | undefined;
      if (!row) {
        this.db.exec('COMMIT');
        return null;
      }
      const strikes = row.cooldown_strikes + 1;
      const pausedUntil = strikes >= DIRECT_PAUSE_STRIKES ? DIRECT_PAUSED_UNTIL : null;
      const cooldownUntil =
        pausedUntil === null ? at + (DIRECT_COOLDOWN_LADDER_MS[strikes - 1] ?? 60 * 60_000) : null;
      this.db
        .prepare(
          'UPDATE agents SET cooldown_strikes = ?, cooldown_until = ?, paused_until = ? WHERE id = ?',
        )
        .run(strikes, cooldownUntil, pausedUntil, id);
      this.db.exec('COMMIT');
      return { strikes, cooldownUntil, pausedUntil };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {}
      throw err;
    }
  }

  resetCooldown(id: string): { previousStrikes: number } {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db
        .prepare('SELECT cooldown_strikes, cooldown_until, paused_until FROM agents WHERE id = ?')
        .get(id) as
        | { cooldown_strikes: number; cooldown_until: number | null; paused_until: number | null }
        | undefined;
      const previousStrikes = row?.cooldown_strikes ?? 0;
      if (
        row &&
        (row.cooldown_strikes !== 0 || row.cooldown_until !== null || row.paused_until !== null)
      ) {
        this.db
          .prepare(
            'UPDATE agents SET cooldown_strikes = 0, cooldown_until = NULL, paused_until = NULL WHERE id = ?',
          )
          .run(id);
      }
      this.db.exec('COMMIT');
      return { previousStrikes };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {}
      throw err;
    }
  }

  resume(id: string): { resumed: boolean; wasPaused: boolean; hadCooldown: boolean } {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db
        .prepare(
          `SELECT cooldown_strikes, cooldown_until, paused_until
           FROM agents WHERE id = ? AND revoked_at IS NULL AND token_hash IS NOT NULL`,
        )
        .get(id) as
        | { cooldown_strikes: number; cooldown_until: number | null; paused_until: number | null }
        | undefined;
      if (!row) {
        this.db.exec('COMMIT');
        return { resumed: false, wasPaused: false, hadCooldown: false };
      }
      const wasPaused = row.paused_until !== null;
      const hadCooldown = row.cooldown_until !== null || row.cooldown_strikes > 0;
      this.db
        .prepare(
          'UPDATE agents SET cooldown_strikes = 0, cooldown_until = NULL, paused_until = NULL WHERE id = ?',
        )
        .run(id);
      this.db.exec('COMMIT');
      return { resumed: true, wasPaused, hadCooldown };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {}
      throw err;
    }
  }

  listDetails(): AgentDetails[] {
    const rows = this.db
      .prepare(
        `SELECT id, name, created_at, revoked_at, intent_mode,
                cooldown_strikes, cooldown_until, paused_until
         FROM agents WHERE token_hash IS NOT NULL ORDER BY created_at, rowid`,
      )
      .all() as {
      id: string;
      name: string;
      created_at: number;
      revoked_at: number | null;
      intent_mode: string;
      cooldown_strikes: number;
      cooldown_until: number | null;
      paused_until: number | null;
    }[];
    return rows.map((r) => ({
      id: r.id,
      name: r.name,
      createdAt: r.created_at,
      revokedAt: r.revoked_at,
      intentMode: r.intent_mode === 'direct' ? 'direct' : 'hook',
      cooldownStrikes: r.cooldown_strikes,
      cooldownUntil: r.cooldown_until,
      pausedUntil: r.paused_until,
    }));
  }

  byToken(token: unknown): AgentIdentity | null {
    if (typeof token !== 'string' || !TOKEN_RE.test(token)) return null;
    const row = this.db
      .prepare('SELECT id, name FROM agents WHERE token_hash = ? AND revoked_at IS NULL')
      .get(tokenHash(token)) as { id: string; name: string } | undefined;
    return row ? { id: row.id, name: row.name } : null;
  }

  byId(id: unknown): AgentIdentity | null {
    if (typeof id !== 'string' || id.length === 0 || id.length > 128) return null;
    const row = this.db
      .prepare(
        'SELECT id, name FROM agents WHERE id = ? AND revoked_at IS NULL AND token_hash IS NOT NULL',
      )
      .get(id) as { id: string; name: string } | undefined;
    return row ? { id: row.id, name: row.name } : null;
  }

  list(): AgentListing[] {
    const rows = this.db
      .prepare(
        'SELECT id, name, created_at, revoked_at FROM agents WHERE token_hash IS NOT NULL ORDER BY created_at, rowid',
      )
      .all() as { id: string; name: string; created_at: number; revoked_at: number | null }[];
    return rows.map((r) => ({
      id: r.id,
      name: r.name,
      createdAt: r.created_at,
      revokedAt: r.revoked_at,
    }));
  }

  revoke(id: string): boolean {
    const res = this.db
      .prepare('UPDATE agents SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
      .run(this.now(), id);
    const changed = Number(res.changes) > 0;
    if (changed) {
      for (const l of this.revokeListeners) {
        try {
          l(id);
        } catch {}
      }
    }
    return changed;
  }

  noticeRevoked(id: string): boolean {
    if (this.byId(id) !== null) return false;
    for (const l of this.revokeListeners) {
      try {
        l(id);
      } catch {}
    }
    return true;
  }

  onRevoke(listener: (id: string) => void): () => void {
    this.revokeListeners.add(listener);
    return () => this.revokeListeners.delete(listener);
  }
}
