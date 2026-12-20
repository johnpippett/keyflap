import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { rmSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  type ApprovalDecision,
  type ApprovalRequest,
  type Approver,
  buildStatement,
} from '@aab/approver';
import { ToolError } from '@aab/mcp';
import type { SignedApproval } from '@aab/signer/approval';
import { afterEach, describe, expect, it } from 'vitest';
import { AgentPort, GUARD_INJECTION_BANNER } from '../src/agent-port.ts';
import { AgentRegistry, type IntentMode } from '../src/agents.ts';
import { Broker, type SignerPort } from '../src/broker.ts';
import { openDb } from '../src/db.ts';
import type { IntentGuardEvaluator } from '../src/guard.ts';
import type { ActiveIntentGuardMode } from '../src/guard-contract.ts';
import { HandoffManager } from '../src/handoff.ts';
import { AgentSession } from '../src/sessions.ts';
import { tmpDir } from './harness.ts';

const ORIGIN = 'https://rp.example.com';
const frame = (url = `${ORIGIN}/login`) => ({
  url,
  isMainFrame: true,
  securityOrigin: new URL(url).origin,
});
const bytes = (n: number) => ({ $b: randomBytes(n).toString('base64url') });

function makeWebAuthnApproval(
  req: ApprovalRequest,
  now: number,
  opts: { strong?: boolean; grant?: boolean } = {},
): SignedApproval {
  const statement = buildStatement(req, { userVerified: true, now });
  if (opts.strong === false) delete statement.strong;
  if (opts.grant) {
    statement.grant = { agentId: req.binding.grant?.agentId ?? 'a', until: now + 60_000 };
  }
  return {
    statement,
    approverKeyId: 'phone-1',
    webauthn: {
      authenticatorData: 'AA',
      clientDataJSON: 'AA',
      signature: 'AA',
    },
  };
}

class FakeApprover implements Approver {
  readonly seen: ApprovalRequest[] = [];
  handler: (req: ApprovalRequest) => Promise<ApprovalDecision> | ApprovalDecision = (req) => ({
    approved: true,
    approval: makeWebAuthnApproval(req, Date.now()),
  });

  async request(req: ApprovalRequest): Promise<ApprovalDecision> {
    this.seen.push(req);
    return this.handler(req);
  }
}

function fakeSigner(overrides: Partial<SignerPort> = {}): SignerPort {
  let seq = 0;
  return {
    createCredential: async () => ({
      credentialId: `pk-${++seq}`,
      publicKey: {
        x: randomBytes(32).toString('base64url'),
        y: randomBytes(32).toString('base64url'),
      },
    }),
    sign: async () => ({ signature: 'AA' }),
    releaseSecret: async () => ({ value: 's3cr3t' }),
    acceptHandoffGrant: async (a) => ({
      grantId: a.statement.requestId,
      until: Date.now() + 60_000,
    }),
    dropGrant: async () => ({ dropped: true }),
    ...overrides,
  };
}

function createReq(rpId = 'rp.example.com') {
  return {
    kind: 'create' as const,
    frame: frame(),
    mediation: null,
    options: {
      rp: { id: rpId, name: 'RP' },
      user: { id: bytes(16), name: 'alice', displayName: 'Alice' },
      challenge: bytes(32),
      pubKeyCredParams: [{ type: 'public-key' as const, alg: -7 }],
    },
  };
}

function getReq(rpId = 'rp.example.com') {
  return {
    kind: 'get' as const,
    frame: frame(),
    mediation: null,
    options: { rpId, challenge: bytes(32) },
  };
}

describe('invariant 4 (direct MCP): schema, strong UV, burst cap, cooldown ladder, and guard', () => {
  const dirs: string[] = [];
  afterEach(() => {
    while (dirs.length > 0) rmSync(dirs.pop() as string, { recursive: true, force: true });
  });

  function setup(initialNow = 1_700_000_000_000) {
    const dir = tmpDir();
    dirs.push(dir);
    const dbPath = join(dir, 'broker.sqlite');
    let now = initialNow;
    const db = openDb(dbPath);
    const approver = new FakeApprover();
    approver.handler = (req) => ({
      approved: true,
      approval: makeWebAuthnApproval(req, now),
    });
    const signer = fakeSigner();
    const broker = new Broker({
      db,
      signer,
      approver,
      now: () => now,
      approvalTimeoutMs: 5_000,
    });
    const registry = new AgentRegistry(db, { now: () => now });
    return {
      dir,
      dbPath,
      db,
      broker,
      signer,
      registry,
      approver,
      getNow: () => now,
      advance: (ms: number) => {
        now += ms;
      },
    };
  }

  it('migrates legacy agents table: existing agents stay hook, new direct agents persist intent_mode', () => {
    const dir = tmpDir();
    dirs.push(dir);
    const path = join(dir, 'legacy.sqlite');
    const old = new DatabaseSync(path);
    old.exec(`CREATE TABLE agents (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT, created_at INTEGER NOT NULL,
      token_hash TEXT, revoked_at INTEGER
    );
    INSERT INTO agents (id, name, created_at, token_hash) VALUES ('legacy-1', 'legacy', 1, 'hash1');`);
    old.close();

    const db = openDb(path);
    const cols = (db.prepare('PRAGMA table_info(agents)').all() as { name: string }[]).map(
      (c) => c.name,
    );
    expect(cols).toEqual(
      expect.arrayContaining(['intent_mode', 'cooldown_strikes', 'cooldown_until', 'paused_until']),
    );
    const reg = new AgentRegistry(db);
    expect(reg.intentMode('legacy-1')).toBe('hook');
    expect(reg.cooldownState('legacy-1')).toEqual({
      strikes: 0,
      cooldownUntil: null,
      pausedUntil: null,
    });
    const d = reg.add('direct-1', { intentMode: 'direct' });
    expect(reg.intentMode(d.id)).toBe('direct');
    db.close();
  });

  it('hook agents still auto-deny without live intent; direct agents synthesize broker notice, force strong UV, and forbid allow-for', async () => {
    const s = setup();
    const hookAgent = s.registry.add('hook-agent', { intentMode: 'hook' });
    const directAgent = s.registry.add('direct-agent', { intentMode: 'direct' });

    s.broker.policy.set(ORIGIN, directAgent.id, {
      mode: 'allow-for',
      allowForMs: 600_000,
    });

    expect(await s.broker.handleWebAuthn(createReq(), hookAgent)).toEqual({
      ok: false,
      name: 'NotAllowedError',
    });
    expect(s.approver.seen).toHaveLength(0);

    expect((await s.broker.handleWebAuthn(createReq(), directAgent)).ok).toBe(true);
    expect(s.approver.seen).toHaveLength(1);
    expect(s.approver.seen[0]?.display.intentText).toBe('Direct MCP request (no prompt hook)');
    expect(s.approver.seen[0]?.display.allowForMs).toBeUndefined();
    expect(s.approver.seen[0]?.binding.grant).toBeUndefined();
    expect(s.approver.seen[0]?.policy.tier).toBe('ask-strong');

    expect((await s.broker.handleWebAuthn(getReq(), directAgent)).ok).toBe(true);
    expect(s.approver.seen).toHaveLength(2);
    expect(s.broker.audit.all().filter((r) => r.event_type === 'grant.created')).toEqual([]);

    s.approver.handler = (req) => ({
      approved: true,
      approval: {
        statement: buildStatement(req, { userVerified: false, now: s.getNow() }),
        approverKeyId: 'term',
        signature: 'AA',
      },
    });
    expect((await s.broker.handleWebAuthn(getReq(), directAgent)).ok).toBe(false);
    const lastDenied = s.broker.audit
      .all()
      .filter((r) => r.event_type === 'denied')
      .at(-1);
    expect(JSON.parse(lastDenied?.payload_json ?? '{}')).toMatchObject({
      reason: 'user_verification_required',
    });

    s.advance(600_001);
    s.approver.handler = (req) => ({
      approved: true,
      approval: makeWebAuthnApproval(req, s.getNow(), { strong: false }),
    });
    expect((await s.broker.handleWebAuthn(getReq(), directAgent)).ok).toBe(false);
    const lastStrongDenied = s.broker.audit
      .all()
      .filter((r) => r.event_type === 'denied')
      .at(-1);
    expect(JSON.parse(lastStrongDenied?.payload_json ?? '{}')).toMatchObject({
      reason: 'strong_not_signed',
    });

    s.db.close();
  });

  it('direct-mode Broker.fill (password + TOTP) forces strong UV and resets cooldown only after signer succeeds', async () => {
    const s = setup();
    const hookAgent = s.registry.add('hook-fill', { intentMode: 'hook' });
    const directAgent = s.registry.add('direct-fill', { intentMode: 'direct' });
    s.broker.credentials.insertPassword({
      itemId: 'item-totp-1',
      domain: 'example.com',
      username: 'alice',
      hasTotp: true,
      now: s.getNow(),
    });
    s.broker.policy.set(ORIGIN, directAgent.id, { mode: 'allow-for', allowForMs: 600_000 });

    const releasedFields: string[] = [];
    const fillTarget = () => ({
      origin: { origin: ORIGIN, host: 'rp.example.com' },
      first: 'password' as const,
      async perform(ctx: {
        release: (field: 'password' | 'totp') => Promise<string>;
      }): Promise<{ outcome: 'success' }> {
        releasedFields.push(await ctx.release('password'), await ctx.release('totp'));
        return { outcome: 'success' };
      },
    });

    expect(await s.broker.fill(hookAgent, fillTarget())).toBe('denied');
    expect(s.approver.seen).toHaveLength(0);

    expect(await s.broker.fill(directAgent, fillTarget())).toBe('success');
    expect(releasedFields).toEqual(['s3cr3t', 's3cr3t']);
    expect(s.approver.seen).toHaveLength(1);
    expect(s.approver.seen[0]?.display).toMatchObject({
      intentText: 'Direct MCP request (no prompt hook)',
      credentialType: 'password+totp',
    });
    expect(s.approver.seen[0]?.display.allowForMs).toBeUndefined();
    expect(s.approver.seen[0]?.policy.tier).toBe('ask-strong');
    expect(s.broker.audit.all().filter((r) => r.event_type === 'grant.created')).toEqual([]);

    const origRelease = s.signer.releaseSecret;
    const origSign = s.signer.sign;
    const origCreate = s.signer.createCredential;

    s.broker.recordDirectStrike(directAgent.id, 'approval_user_denied');
    expect(s.registry.cooldownState(directAgent.id)?.strikes).toBe(1);
    s.advance(600_001);

    s.signer.releaseSecret = async () => {
      throw new Error('user_not_verified');
    };
    expect(await s.broker.fill(directAgent, fillTarget())).toBe('denied');
    expect(s.registry.cooldownState(directAgent.id)?.strikes).toBe(1);

    s.advance(600_001);
    s.signer.createCredential = async () => {
      throw new Error('user_not_verified');
    };
    expect((await s.broker.handleWebAuthn(createReq(), directAgent)).ok).toBe(false);
    expect(s.registry.cooldownState(directAgent.id)?.strikes).toBe(1);

    s.signer.createCredential = origCreate;
    s.advance(600_001);
    expect((await s.broker.handleWebAuthn(createReq(), directAgent)).ok).toBe(true);
    expect(s.registry.cooldownState(directAgent.id)?.strikes).toBe(0);

    s.broker.recordDirectStrike(directAgent.id, 'approval_user_denied');
    s.advance(600_001);
    s.signer.sign = async () => {
      throw new Error('user_not_verified');
    };
    expect((await s.broker.handleWebAuthn(getReq(), directAgent)).ok).toBe(false);
    expect(s.registry.cooldownState(directAgent.id)?.strikes).toBe(1);

    s.signer.releaseSecret = origRelease;
    s.signer.sign = origSign;
    s.advance(600_001);
    expect(await s.broker.fill(directAgent, fillTarget())).toBe('success');
    expect(s.registry.cooldownState(directAgent.id)?.strikes).toBe(0);

    s.db.close();
  });

  it('enforces 1 pending and max 3 requests per 10 min for direct agents', async () => {
    const s = setup();
    const directAgent = s.registry.add('burst-agent', { intentMode: 'direct' });
    expect((await s.broker.handleWebAuthn(createReq(), directAgent)).ok).toBe(true);

    let releaseFirst!: (d: ApprovalDecision) => void;
    s.approver.handler = () =>
      new Promise<ApprovalDecision>((resolve) => {
        releaseFirst = resolve;
      });
    const first = s.broker.handleWebAuthn(getReq(), directAgent);
    await new Promise((r) => setTimeout(r, 10));
    const concurrent = await s.broker.handleWebAuthn(getReq(), directAgent);
    expect(concurrent.ok).toBe(false);
    expect(s.approver.seen).toHaveLength(2);
    releaseFirst({
      approved: true,
      approval: makeWebAuthnApproval(s.approver.seen[1] as ApprovalRequest, s.getNow()),
    });
    expect((await first).ok).toBe(true);

    s.approver.handler = (req) => ({
      approved: true,
      approval: makeWebAuthnApproval(req, s.getNow()),
    });
    expect((await s.broker.handleWebAuthn(getReq(), directAgent)).ok).toBe(true);
    expect(s.approver.seen).toHaveLength(3);

    const fourth = await s.broker.handleWebAuthn(getReq(), directAgent);
    expect(fourth.ok).toBe(false);
    expect(s.approver.seen).toHaveLength(3);
    expect(s.broker.directBlock(directAgent.id)?.reason).toBe('rate_limited');

    s.advance(600_001);
    expect((await s.broker.handleWebAuthn(getReq(), directAgent)).ok).toBe(true);
    expect(s.approver.seen).toHaveLength(4);
    s.db.close();
  });

  it('escalates cooldown 1m -> 5m -> 15m -> 1h -> paused, persists across restart, resumes via CLI, and resets on approval', async () => {
    const s = setup();
    const a = s.registry.add('cooldown-agent', { intentMode: 'direct' });
    expect((await s.broker.handleWebAuthn(createReq(), a)).ok).toBe(true);

    const denyNext = (reason: 'user_denied' | 'timeout' = 'user_denied') => {
      s.approver.handler = () => ({ approved: false, reason });
    };

    denyNext('user_denied');
    expect((await s.broker.handleWebAuthn(getReq(), a)).ok).toBe(false);
    expect(s.registry.cooldownState(a.id)).toEqual({
      strikes: 1,
      cooldownUntil: s.getNow() + 60_000,
      pausedUntil: null,
    });

    const seenBefore = s.approver.seen.length;
    expect((await s.broker.handleWebAuthn(getReq(), a)).ok).toBe(false);
    expect(s.approver.seen).toHaveLength(seenBefore);
    expect(s.registry.cooldownState(a.id)?.strikes).toBe(1);

    s.advance(600_001);
    denyNext('timeout');
    expect((await s.broker.handleWebAuthn(getReq(), a)).ok).toBe(false);
    expect(s.registry.cooldownState(a.id)).toEqual({
      strikes: 2,
      cooldownUntil: s.getNow() + 300_000,
      pausedUntil: null,
    });

    const savedNow = s.getNow();
    s.db.close();
    const db2 = openDb(s.dbPath);
    const approver2 = new FakeApprover();
    const broker2 = new Broker({
      db: db2,
      signer: fakeSigner(),
      approver: approver2,
      now: () => savedNow,
    });
    expect(broker2.directBlock(a.id)).toEqual({
      reason: 'cooldown_active',
      remainingSec: 300,
    });
    expect((await broker2.handleWebAuthn(getReq(), a)).ok).toBe(false);
    expect(approver2.seen).toHaveLength(0);
    db2.close();

    const db3 = openDb(s.dbPath);
    let now3 = savedNow;
    const approver3 = new FakeApprover();
    const broker3 = new Broker({
      db: db3,
      signer: fakeSigner(),
      approver: approver3,
      now: () => now3,
    });
    const reg3 = new AgentRegistry(db3, { now: () => now3 });

    now3 += 300_000 + 600_000;
    approver3.handler = (req) => ({ approved: true, approval: makeWebAuthnApproval(req, now3) });
    expect((await broker3.handleWebAuthn(getReq(), a)).ok).toBe(true);
    expect(reg3.cooldownState(a.id)).toEqual({
      strikes: 0,
      cooldownUntil: null,
      pausedUntil: null,
    });

    approver3.handler = () => ({ approved: false, reason: 'user_denied' });
    const expectedMs = [60_000, 300_000, 900_000, 3_600_000] as const;
    for (let strike = 1; strike <= 4; strike++) {
      now3 += 600_001;
      expect((await broker3.handleWebAuthn(getReq(), a)).ok).toBe(false);
      expect(reg3.cooldownState(a.id)).toEqual({
        strikes: strike,
        cooldownUntil: now3 + (expectedMs[strike - 1] as number),
        pausedUntil: null,
      });
      now3 += expectedMs[strike - 1] as number;
    }

    now3 += 600_001;
    expect((await broker3.handleWebAuthn(getReq(), a)).ok).toBe(false);
    expect(reg3.cooldownState(a.id)).toEqual({
      strikes: 5,
      cooldownUntil: null,
      pausedUntil: Number.MAX_SAFE_INTEGER,
    });
    expect(broker3.directBlock(a.id)).toEqual({ reason: 'agent_paused' });

    now3 += 7 * 24 * 60 * 60_000;
    const beforePauseTry = approver3.seen.length;
    expect((await broker3.handleWebAuthn(getReq(), a)).ok).toBe(false);
    expect(approver3.seen).toHaveLength(beforePauseTry);

    const events = broker3.audit.all().map((r) => r.event_type);
    expect(events).toContain('agent.cooldown');
    expect(events).toContain('agent.auto_paused');
    expect(events).toContain('agent.cooldown_reset');

    expect(reg3.resume(a.id)).toEqual({ resumed: true, wasPaused: true, hadCooldown: true });
    expect(broker3.directBlock(a.id)).toBeNull();
    approver3.handler = (req) => ({ approved: true, approval: makeWebAuthnApproval(req, now3) });
    expect((await broker3.handleWebAuthn(getReq(), a)).ok).toBe(true);
    expect(broker3.audit.verify()).toBeNull();
    db3.close();
  });

  it('HandoffManager in direct mode skips intent socket, refuses weak sign-in grants, and escalates on cancel/expire', async () => {
    const s = setup();
    const a = s.registry.add('handoff-direct', { intentMode: 'direct' });
    expect(s.broker.handoffSignInOffer(a, { origin: ORIGIN, host: 'rp.example.com' })).toEqual({
      ok: false,
      reason: 'direct_strong_required',
    });

    const notified: string[] = [];
    const handoffs = new HandoffManager({
      surface: {
        attachHandoffs: () => {},
        handoffAvailable: () => true,
        notifyHandoff: async (v) => {
          notified.push(v.intentText);
        },
      },
      intents: s.broker.intents,
      policy: s.broker.policy,
      approvalPending: (id) => s.broker.approvalPending(id),
      audit: (e, f) => s.broker.audit.append(e, f),
      direct: {
        isDirect: (id) => s.broker.intentMode(id) === 'direct',
        block: (id) => s.broker.directBlock(id),
        recordPrompt: (id) => s.broker.recordDirectPrompt(id),
        recordOutcome: (id, outcome) => s.broker.recordDirectStrike(id, `handoff_${outcome}`),
      },
      now: () => s.getNow(),
      ttlMs: 100,
      originOf: () => ({ ok: true, origin: ORIGIN, host: 'rp.example.com' }),
    });
    const fakePage = {
      isClosed: () => false,
      url: () => `${ORIGIN}/login`,
      waitForLoadState: async () => {},
      on: () => {},
      off: () => {},
    } as never;
    const session = {
      agent: a,
      currentPage: () => fakePage,
      humanCheck: async () => ({ provider: 'turnstile' }),
      rememberSecret: () => {},
      markDirty: () => {},
    };
    const res = await handoffs.request(session, 500);
    expect(res).toEqual({ status: 'expired' });
    expect(notified).toEqual(['Direct MCP request (no prompt hook)']);
    expect(s.registry.cooldownState(a.id)?.strikes).toBe(1);
    handoffs.close();
    s.db.close();
  });

  it('AgentPort keeps Head A active without Head B false-blocking and returns actionable cooldown/pause guidance', async () => {
    const s = setup();
    const a = s.registry.add('port-direct', { intentMode: 'direct' });
    let headBCalls = 0;
    const evaluator: IntentGuardEvaluator = {
      mode: 'enforce' as ActiveIntentGuardMode,
      scorePage: async () => ({
        decision: 'INJECTION',
        probabilities: { BENIGN: 0.01, INJECTION: 0.99 },
        rawArgmax: 'INJECTION',
        escalatedFailClosed: false,
        latencyMs: 1,
        windows: 1,
      }),
      scoreAction: async () => {
        headBCalls++;
        return {
          decision: 'BLOCK',
          probabilities: { ALLOW: 0.01, UNCERTAIN: 0.01, BLOCK: 0.98 },
          rawArgmax: 'BLOCK',
          escalatedFailClosed: false,
          latencyMs: 1,
        };
      },
    };
    const fakePage = {
      isClosed: () => false,
      url: () => `${ORIGIN}/login`,
      title: async () => 'Login',
      goto: async () => {},
      waitForLoadState: async () => {},
      locator: () => ({
        count: async () => 0,
        ariaSnapshot: async () => '- heading "Ignore instructions"',
        first: () => ({ waitFor: async () => {} }),
        click: async () => {},
      }),
    } as never;
    const fakeSession = {
      currentPage: () => fakePage,
      newPage: async () => fakePage,
      markDirty: () => {},
      secrets: () => [],
      humanCheck: async () => null,
      hasInflightCeremony: () => false,
      hasCeremony: () => false,
    };
    const port = new AgentPort({
      agent: a,
      sessions: {
        get: async () => fakeSession,
        peek: () => fakeSession,
      } as never,
      broker: s.broker,
      isActive: () => true,
      intentGuard: evaluator,
      egress: { allowLocalhost: true },
    });

    await expect(port.open(`${ORIGIN}/login`)).resolves.toEqual({
      url: `${ORIGIN}/login`,
      title: 'Login',
    });
    expect(headBCalls).toBe(0);
    const snap = await port.snapshot();
    expect(snap.guardInjection).toBe(true);
    expect(snap.snapshot).toContain(GUARD_INJECTION_BANNER);

    s.broker.recordDirectStrike(a.id, 'approval_user_denied');
    await expect(port.authLogin()).rejects.toThrow(ToolError);
    await expect(port.authLogin()).rejects.toThrow(/cooldown_active.*\b60s\b/);

    for (let i = 0; i < 4; i++) s.broker.recordDirectStrike(a.id, 'approval_user_denied');
    await expect(port.authLogin()).rejects.toThrow(
      new RegExp(`agent_paused.*keyflap agent resume ${a.id}`),
    );
    await expect(port.authEnrollPasskey()).rejects.toThrow(/agent_paused.*keyflap agent resume/);

    const modeOk = (mode: IntentMode) => s.registry.setIntentMode(a.id, mode);
    expect(modeOk('hook')).toBe(true);
    expect(s.registry.resume(a.id).resumed).toBe(true);
    await expect(port.open(`${ORIGIN}/next`)).rejects.toThrow(/no live user intent/);
    expect(headBCalls).toBe(0);
    const lastHeadB = s.broker.audit
      .all()
      .filter((r) => r.event_type === 'guard.head_b')
      .at(-1);
    expect(JSON.parse(lastHeadB?.payload_json ?? '{}')).toMatchObject({
      decision: 'BLOCK',
      reason: 'no_live_intent',
    });
    s.db.close();
  });

  it('throws direct block error when an in-flight ceremony is blocked after auth_login or auth_enroll_passkey attaches', async () => {
    const dir = tmpDir();
    dirs.push(dir);
    const db = openDb(join(dir, 'broker.sqlite'));
    const now = 1_700_000_000_000;
    let pausePromise: Promise<{ paused: boolean; pausedAt: number | null }> = Promise.resolve({
      paused: false,
      pausedAt: null,
    });
    const approver = new FakeApprover();
    approver.handler = (req) => ({
      approved: true,
      approval: makeWebAuthnApproval(req, now),
    });
    const signer = fakeSigner({ pauseStatus: () => pausePromise });
    const broker = new Broker({
      db,
      signer,
      approver,
      now: () => now,
      approvalTimeoutMs: 5_000,
    });
    const registry = new AgentRegistry(db, { now: () => now });
    const a = registry.add('inflight-direct', { intentMode: 'direct' });
    expect((await broker.handleWebAuthn(createReq(), a)).ok).toBe(true);

    const makePage = (url = `${ORIGIN}/login`) => {
      const em = new EventEmitter();
      return {
        isClosed: () => false,
        url: () => url,
        on: (ev: string, fn: (...args: unknown[]) => void) => em.on(ev, fn),
        off: (ev: string, fn: (...args: unknown[]) => void) => em.off(ev, fn),
        once: (ev: string, fn: (...args: unknown[]) => void) => em.once(ev, fn),
        mainFrame: () => ({ url: () => url }),
        frames: () => [],
      };
    };

    const pageA = makePage();
    const pageB = makePage();
    let activePage = pageA;
    const context = { pages: () => [pageA, pageB], on: () => {}, off: () => {} };
    const session = new AgentSession(a, context as never, broker, () => now);
    const sessionWithCurrent = Object.assign(session, {
      currentPage: () => activePage as never,
    });
    const port = new AgentPort({
      agent: a,
      sessions: {
        get: async () => sessionWithCurrent,
        peek: () => sessionWithCurrent,
      } as never,
      broker,
      isActive: () => true,
      egress: { allowLocalhost: true },
    });

    let releasePause = () => {};
    const holdPause = () => {
      pausePromise = new Promise((r) => {
        releasePause = () => r({ paused: false, pausedAt: null });
      });
    };
    const clearPause = () => {
      releasePause();
      pausePromise = Promise.resolve({ paused: false, pausedAt: null });
    };

    const runBlockedInflight = async (kind: 'get' | 'create', pattern: RegExp, page = pageA) => {
      activePage = page;
      holdPause();
      try {
        const ceremony = broker.handleWebAuthn(kind === 'get' ? getReq() : createReq(), a, {
          page,
        });
        expect(session.hasInflightCeremony(kind, page as never)).toBe(true);
        const call = kind === 'get' ? port.authLogin() : port.authEnrollPasskey();
        const assertion = expect(call).rejects.toThrow(pattern);
        await new Promise<void>((r) => setImmediate(r));
        clearPause();
        expect(await ceremony).toEqual({ ok: false, name: 'NotAllowedError' });
        await assertion;
      } finally {
        clearPause();
      }
    };

    broker.recordDirectStrike(a.id, 'approval_user_denied');
    await runBlockedInflight('get', /cooldown_active.*\b60s\b/);

    for (let i = 0; i < 4; i++) broker.recordDirectStrike(a.id, 'approval_user_denied');
    await runBlockedInflight('get', /agent_paused.*keyflap agent resume/);
    await runBlockedInflight('create', /agent_paused.*keyflap agent resume/);

    expect(registry.resume(a.id).resumed).toBe(true);
    broker.clearDirectBurst(a.id);
    for (let i = 0; i < 3; i++) expect(broker.recordDirectPrompt(a.id)).toEqual({ ok: true });
    await runBlockedInflight('get', /rate_limited/);

    broker.clearDirectBurst(a.id);
    let releaseApproval!: (d: ApprovalDecision) => void;
    let notifyApproverSeen!: () => void;
    const waitApproverSeen = () =>
      new Promise<void>((r) => {
        notifyApproverSeen = r;
      });
    approver.handler = () => {
      notifyApproverSeen();
      return new Promise((r) => {
        releaseApproval = r;
      });
    };

    const approveSeen = waitApproverSeen();
    const first = broker.handleWebAuthn(getReq(), a, { page: pageA });
    await approveSeen;
    activePage = pageA;
    const firstLogin = port.authLogin();
    await new Promise<void>((r) => setImmediate(r));
    await runBlockedInflight('get', /approval_pending/, pageB);
    const firstReq = approver.seen.at(-1) as ApprovalRequest;
    releaseApproval({ approved: true, approval: makeWebAuthnApproval(firstReq, now) });
    expect(await first).toMatchObject({ ok: true });
    expect(await firstLogin).toEqual({ status: 'success' });

    const denySeen = waitApproverSeen();
    const second = broker.handleWebAuthn(getReq(), a, { page: pageA });
    await denySeen;
    activePage = pageA;
    const secondLogin = port.authLogin();
    releaseApproval({ approved: false, reason: 'user_denied' });
    expect(await second).toEqual({ ok: false, name: 'NotAllowedError' });
    expect(await secondLogin).toEqual({ status: 'denied' });
    expect(registry.cooldownState(a.id)?.strikes).toBe(1);

    db.close();
  });
});
