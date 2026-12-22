import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Broker } from '../src/broker.ts';
import { openDb, SessionStateRepo } from '../src/db.ts';
import { SessionTtl } from '../src/session-ttl.ts';
import type { AgentSession, AgentSessions } from '../src/sessions.ts';

describe('SessionTtl fail-closed handling', () => {
  const dirs: string[] = [];
  afterEach(() => {
    while (dirs.length > 0) rmSync(dirs.pop() as string, { recursive: true, force: true });
  });

  function setup(clearSite: () => Promise<{ cookies: number; pages: number }>) {
    const dir = mkdtempSync(join(tmpdir(), 'kf-ttl-'));
    dirs.push(dir);
    const db = openDb(join(dir, 'broker.sqlite'));
    const repo = new SessionStateRepo(db);
    let now = 100_000;
    const audited: { event: string; fields: Record<string, unknown> }[] = [];
    const close = vi.fn(async () => {});
    const session = {
      clearSite,
      markDirty: vi.fn(),
      originsOnSite: () => ['https://a.example', 'https://b.example'],
    } as unknown as AgentSession;
    const sessions = {
      applyQueuedClears: async () => {},
      peek: () => session,
      save: async () => {},
      close,
      persistence: undefined,
    } as unknown as AgentSessions;
    const broker = {
      onLogin: () => () => {},
      policy: { resolve: () => ({ sessionTtlMs: 1_000 }) },
      audit: {
        append: (event: string, fields: Record<string, unknown>) => audited.push({ event, fields }),
      },
    } as unknown as Broker;
    const ttl = new SessionTtl({
      broker,
      sessions,
      repo,
      isActive: () => true,
      sweepMs: 60 * 60_000,
      now: () => now,
    });
    return {
      db,
      repo,
      ttl,
      audited,
      close,
      advance: (ms: number) => {
        now += ms;
      },
    };
  }

  it('preserves sibling clocks on clear failure and closes session after MAX_FAILURES instead of abandoning', async () => {
    const s = setup(async () => {
      throw new Error('cdp_error');
    });
    try {
      s.repo.upsertClock({
        agentId: 'a1',
        origin: 'https://a.example',
        host: 'a.example',
        startedAt: 1_000,
      });
      s.repo.upsertClock({
        agentId: 'a1',
        origin: 'https://b.example',
        host: 'b.example',
        startedAt: 1_000,
      });

      await s.ttl.sweep();
      expect(s.repo.clocks('a1')).toHaveLength(2);
      expect(s.close).not.toHaveBeenCalled();

      s.advance(60_000);
      await s.ttl.sweep();
      expect(s.repo.clocks('a1')).toHaveLength(2);
      expect(s.close).not.toHaveBeenCalled();

      s.advance(120_000);
      await s.ttl.sweep();
      expect(s.repo.clocks('a1')).toHaveLength(2);
      expect(s.close).toHaveBeenCalledWith('a1');
    } finally {
      s.ttl.close();
      s.db.close();
    }
  });

  it('keeps a newer concurrent clock when clearing an older expired clock succeeds', async () => {
    let s!: ReturnType<typeof setup>;
    s = setup(async () => {
      s.repo.upsertClock({
        agentId: 'a1',
        origin: 'https://a.example',
        host: 'a.example',
        startedAt: 50_000,
      });
      return { cookies: 1, pages: 0 };
    });
    try {
      s.repo.upsertClock({
        agentId: 'a1',
        origin: 'https://a.example',
        host: 'a.example',
        startedAt: 1_000,
      });
      await s.ttl.sweep();
      expect(s.repo.clocks('a1')).toEqual([
        { agentId: 'a1', origin: 'https://a.example', host: 'a.example', startedAt: 50_000 },
      ]);
    } finally {
      s.ttl.close();
      s.db.close();
    }
  });
});
