import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fillScope, sha256B64url } from '../src/approval.ts';
import { KeyStore } from '../src/keystore.ts';
import { SignerHandler } from '../src/server.ts';
import { authData, clientData, statement, testApprover, testPhone, tmpDir } from './helpers.ts';

describe('signer pause latch (KEYF-126)', () => {
  it('persists paused state in the encrypted keystore across reopens while keeping keys and approvers', () => {
    const dir = tmpDir();
    const storePath = join(dir, 'keys.enc.json');
    const store = KeyStore.open(storePath, 'test-pass');
    const { credentialId } = store.createP256('example.com', 'dXNlcg');
    const itemId = store.addItem({ domain: 'example.com', password: 'correct-horse-battery' });
    const phone = testPhone();
    store.addApprover({ ...phone.key, signCount: 0, createdAt: 1000 });

    expect(store.paused).toBeUndefined();
    store.setPaused(1_700_000_000_000);
    expect(store.paused).toEqual({ at: 1_700_000_000_000 });

    const reopened = KeyStore.open(storePath, 'test-pass');
    expect(reopened.paused).toEqual({ at: 1_700_000_000_000 });
    expect(reopened.get(credentialId)).toBeDefined();
    expect(reopened.item(itemId)).toBeDefined();
    expect(reopened.approver(phone.key.credentialId)).toBeDefined();

    expect(reopened.clearPaused()).toBe(true);
    expect(reopened.clearPaused()).toBe(false);
    expect(KeyStore.open(storePath, 'test-pass').paused).toBeUndefined();
  });

  it('refuses signing, password release, and approver addition fail-closed while paused, clears grants, and persists across restart', () => {
    const dir = tmpDir();
    const storePath = join(dir, 'keys.enc.json');
    const approver = testApprover();
    let now = 1_700_000_000_000;

    const makeHandler = (pauseAdmin = false) =>
      new SignerHandler({
        store: KeyStore.open(storePath, 'test-pass'),
        trustedApproverKeys: approver.trusted,
        pauseAdmin,
        now: () => now,
      });

    const h1 = makeHandler(true);
    const createCd = clientData('webauthn.create', 'https://example.com');
    const created = h1.handle({
      op: 'create_credential',
      rpId: 'example.com',
      userHandle: 'dXNlcg',
      clientDataJSON: createCd,
      approval: approver.sign(
        statement({
          kind: 'webauthn.create',
          clientDataJSON: createCd,
          issuedAt: now,
          expiresAt: now + 60_000,
        }),
      ),
    });
    expect(created.ok).toBe(true);
    const { credentialId } = (created as { ok: true; result: { credentialId: string } }).result;

    const stored = h1.handle({
      op: 'store_item',
      domain: 'example.com',
      password: 'correct-horse-battery',
    });
    expect(stored.ok).toBe(true);
    const { itemId } = (stored as { ok: true; result: { itemId: string } }).result;

    const getCd = clientData('webauthn.get', 'https://example.com');
    const grantReqId = randomUUID();
    const grantSign = h1.handle({
      op: 'sign',
      credentialId,
      authenticatorData: authData('example.com'),
      clientDataJSON: getCd,
      approval: approver.sign(
        statement({
          requestId: grantReqId,
          kind: 'webauthn.get',
          credentialId,
          clientDataJSON: getCd,
          issuedAt: now,
          expiresAt: now + 60_000,
          grant: { agentId: 'agent-1', until: now + 300_000 },
        }),
      ),
    });
    expect(grantSign.ok).toBe(true);

    const paused = h1.admin('broker.pause', {});
    expect(paused).toMatchObject({
      paused: true,
      pausedAt: now,
      alreadyPaused: false,
      grantsCleared: 1,
    });
    expect(h1.handle({ op: 'pause_status' })).toEqual({
      ok: true,
      result: { paused: true, pausedAt: now },
    });

    now += 1000;
    const deniedSign = h1.handle({
      op: 'sign',
      credentialId,
      authenticatorData: authData('example.com'),
      clientDataJSON: getCd,
      approval: approver.sign(
        statement({
          kind: 'webauthn.get',
          credentialId,
          clientDataJSON: getCd,
          issuedAt: now,
          expiresAt: now + 60_000,
        }),
      ),
    });
    expect(deniedSign).toEqual({ ok: false, error: 'broker_paused' });

    const deniedFill = h1.handle({
      op: 'release_secret',
      itemId,
      field: 'password',
      approval: approver.sign(
        statement({
          kind: 'fill',
          credentialId: itemId,
          clientDataJSON: getCd,
          clientDataHash: sha256B64url(fillScope(['password'])),
          issuedAt: now,
          expiresAt: now + 60_000,
        }),
      ),
    });
    expect(deniedFill).toEqual({ ok: false, error: 'broker_paused' });

    const phone = testPhone();
    const deniedAddApprover = h1.handle({ op: 'add_approver', key: phone.key });
    expect(deniedAddApprover).toEqual({ ok: false, error: 'broker_paused' });

    now += 5000;
    const h2 = makeHandler(false);
    expect(h2.admin('status', {})).toMatchObject({ paused: true });
    expect(
      h2.handle({
        op: 'sign',
        credentialId,
        authenticatorData: authData('example.com'),
        clientDataJSON: getCd,
        approval: approver.sign(
          statement({
            kind: 'webauthn.get',
            credentialId,
            clientDataJSON: getCd,
            issuedAt: now,
            expiresAt: now + 60_000,
          }),
        ),
      }),
    ).toEqual({ ok: false, error: 'broker_paused' });

    expect(h2.handle({ op: 'pause' })).toEqual({ ok: false, error: 'admin_required' });
    expect(h2.handle({ op: 'resume' })).toEqual({ ok: false, error: 'admin_required' });

    expect(h2.admin('broker.resume', {})).toEqual({ paused: false, wasPaused: true });
    expect(h2.handle({ op: 'pause_status' })).toEqual({
      ok: true,
      result: { paused: false, pausedAt: null },
    });

    const staleGrantUse = h2.handle({
      op: 'sign',
      credentialId,
      authenticatorData: authData('example.com'),
      clientDataJSON: getCd,
      approval: {
        grantId: grantReqId,
        agentId: 'agent-1',
        statement: statement({
          kind: 'webauthn.get',
          credentialId,
          clientDataJSON: getCd,
          issuedAt: now,
          expiresAt: now + 60_000,
        }),
      },
    });
    expect(staleGrantUse).toEqual({ ok: false, error: 'unknown_grant' });

    const freshSign = h2.handle({
      op: 'sign',
      credentialId,
      authenticatorData: authData('example.com'),
      clientDataJSON: getCd,
      approval: approver.sign(
        statement({
          kind: 'webauthn.get',
          credentialId,
          clientDataJSON: getCd,
          issuedAt: now,
          expiresAt: now + 60_000,
        }),
      ),
    });
    expect(freshSign.ok).toBe(true);
  });
});
