import {
  type ApprovalDecision,
  type ApprovalRequest,
  type Approver,
  ApproverKey,
  ScriptedApprover,
} from '@aab/approver';
import { describe, expect, it } from 'vitest';
import { Broker, type FillTarget, type SignerPort } from '../src/broker.ts';
import { openDb } from '../src/db.ts';
import { GrantBook } from '../src/grants.ts';
import { HandoffManager } from '../src/handoff.ts';
import { AGENT, registerAgents } from './harness.ts';

const ORIGIN = 'https://login.example.com';
const frame = { url: `${ORIGIN}/signin`, isMainFrame: true, securityOrigin: ORIGIN };
const bytes = (n: number, fill = 7) => ({ $b: Buffer.alloc(n, fill).toString('base64url') });

function makeSigner(
  pauseStatus: () => Promise<{ paused: boolean; pausedAt: number | null }>,
): SignerPort {
  return {
    pauseStatus,
    async createCredential() {
      throw new Error('signer must not be called while paused');
    },
    async sign() {
      throw new Error('signer must not be called while paused');
    },
    async releaseSecret() {
      throw new Error('signer must not be called while paused');
    },
  };
}

describe('core broker pause enforcement (KEYF-126)', () => {
  it('denies WebAuthn and password fill fail-closed without prompting when paused', async () => {
    const db = openDb(':memory:');
    registerAgents(db, AGENT);
    const approver = new ScriptedApprover(ApproverKey.generate());
    const broker = new Broker({
      db,
      signer: makeSigner(async () => ({ paused: true, pausedAt: 1_700_000_000_000 })),
      approver,
    });
    broker.intents.record(AGENT.id, 'sign in to example.com');
    broker.credentials.insertPassword({
      itemId: 'pw_1',
      domain: 'example.com',
      username: 'alice',
      hasTotp: false,
      now: Date.now(),
    });

    const webauthn = await broker.handleWebAuthn(
      {
        kind: 'get',
        frame,
        mediation: null,
        options: { challenge: bytes(32), rpId: 'example.com' },
      },
      AGENT,
    );
    expect(webauthn).toEqual({ ok: false, name: 'NotAllowedError' });

    let performed = false;
    const target: FillTarget = {
      origin: { origin: ORIGIN, host: 'login.example.com' },
      first: 'password',
      async perform() {
        performed = true;
        return { outcome: 'success' };
      },
    };
    const fill = await broker.fill(AGENT, target);
    expect(fill).toBe('denied');
    expect(performed).toBe(false);
    expect(approver.seen).toHaveLength(0);

    const reasons = broker.audit
      .all()
      .filter((r) => r.event_type === 'denied')
      .map((r) => (JSON.parse(r.payload_json) as { reason: string }).reason);
    expect(reasons).toEqual(['broker_paused', 'broker_paused']);
  });

  it('fails closed when signer pauseStatus is unreachable', async () => {
    const db = openDb(':memory:');
    registerAgents(db, AGENT);
    const approver = new ScriptedApprover(ApproverKey.generate());
    const broker = new Broker({
      db,
      signer: makeSigner(async () => {
        throw new Error('socket closed');
      }),
      approver,
    });
    broker.intents.record(AGENT.id, 'sign in');

    const res = await broker.handleWebAuthn(
      {
        kind: 'get',
        frame,
        mediation: null,
        options: { challenge: bytes(32), rpId: 'example.com' },
      },
      AGENT,
    );
    expect(res).toEqual({ ok: false, name: 'NotAllowedError' });
    expect(approver.seen).toHaveLength(0);
    const reasons = broker.audit
      .all()
      .filter((r) => r.event_type === 'denied')
      .map((r) => (JSON.parse(r.payload_json) as { reason: string }).reason);
    expect(reasons).toEqual(['signer_unreachable']);
  });

  it('cancelPendingApprovals aborts an in-flight approval prompt immediately', async () => {
    const db = openDb(':memory:');
    registerAgents(db, AGENT);
    let signalAborted = false;
    let promptStarted!: () => void;
    const started = new Promise<void>((r) => {
      promptStarted = r;
    });
    const hangingApprover: Approver = {
      request(_req: ApprovalRequest, opts?: { signal?: AbortSignal }): Promise<ApprovalDecision> {
        promptStarted();
        return new Promise((resolve) => {
          opts?.signal?.addEventListener('abort', () => {
            signalAborted = true;
            resolve({ approved: false, reason: 'aborted' });
          });
        });
      },
    };
    const broker = new Broker({
      db,
      signer: makeSigner(async () => ({ paused: false, pausedAt: null })),
      approver: hangingApprover,
    });
    broker.intents.record(AGENT.id, 'sign in to example.com');
    broker.credentials.insertPassword({
      itemId: 'pw_1',
      domain: 'example.com',
      username: 'alice',
      hasTotp: false,
      now: Date.now(),
    });

    const fillPromise = broker.fill(AGENT, {
      origin: { origin: ORIGIN, host: 'login.example.com' },
      first: 'password',
      async perform() {
        return { outcome: 'success' };
      },
    });
    await started;
    expect(broker.approvalPending(AGENT.id)).toBe(true);

    const cancelled = broker.cancelPendingApprovals('broker_paused');
    expect(cancelled).toBe(1);
    expect(await fillPromise).toBe('denied');
    expect(signalAborted).toBe(true);
    expect(broker.approvalPending(AGENT.id)).toBe(false);

    const reasons = broker.audit
      .all()
      .filter((r) => r.event_type === 'denied')
      .map((r) => (JSON.parse(r.payload_json) as { reason: string }).reason);
    expect(reasons).toEqual(['broker_paused']);
  });

  it('HandoffManager denies handoff requests fail-closed when paused or pause check throws', async () => {
    const events: { event: string; fields: Record<string, unknown> }[] = [];
    let paused: boolean | 'throw' = true;
    const mgr = new HandoffManager({
      surface: {
        attachHandoffs() {},
        async notifyHandoff() {},
        handoffAvailable: () => true,
      },
      intents: { latestLive: () => undefined },
      policy: { resolve: () => ({ mode: 'ask' }) },
      approvalPending: () => false,
      isPaused: async () => {
        if (paused === 'throw') throw new Error('signer down');
        return paused;
      },
      audit: (event, fields) => events.push({ event, fields }),
    });
    const session = {
      agent: AGENT,
      currentPage: () => null,
      humanCheck: async () => null,
      rememberSecret() {},
      markDirty() {},
    };
    expect(await mgr.request(session, 100)).toEqual({ status: 'denied' });
    paused = 'throw';
    expect(await mgr.request(session, 100)).toEqual({ status: 'denied' });
    expect(events.map((e) => [e.event, e.fields.reason])).toEqual([
      ['handoff.denied', 'broker_paused'],
      ['handoff.denied', 'broker_paused'],
    ]);
  });

  it('GrantBook.clear removes all active grants and reports the count', () => {
    const book = new GrantBook();
    book.add({
      grantId: 'g1',
      agentId: AGENT.id,
      kind: 'fill',
      verifiedOrigin: ORIGIN,
      rpId: 'example.com',
      credentialId: 'pw_1',
      scope: ['password'],
      createdAt: 1000,
      until: 60_000,
      use: 'window',
    });
    expect(book.size()).toBe(1);
    expect(book.clear()).toBe(1);
    expect(book.size()).toBe(0);
    expect(book.clear()).toBe(0);
  });
});
