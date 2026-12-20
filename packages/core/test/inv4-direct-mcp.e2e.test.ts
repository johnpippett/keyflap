import { rmSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';
import { join } from 'node:path';
import {
  type ApprovalDecision,
  type ApprovalRequest,
  buildStatement,
  PhoneApprover,
} from '@aab/approver';
import { startMcpHttpServer } from '@aab/mcp';
import { approvalChallenge } from '@aab/signer/approval';
import { startTestRp, type TestRp } from '@aab/test-rp';
import {
  type Browser,
  type BrowserContext,
  type CDPSession,
  chromium,
  type Page,
} from 'playwright';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { type ApproverDeps, type Daemon, startDaemon } from '../src/daemon.ts';
import { AgentSession } from '../src/sessions.ts';
import { tmpDir } from './harness.ts';
import { connectAgent, type McpAgent, PASSPHRASE } from './mcp-harness.ts';

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createNetServer().listen(0, '127.0.0.1', () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => resolve(p));
    });
  });
}

interface DirectPhoneSetup {
  rp: TestRp;
  daemon: Daemon;
  dataDir: string;
  approver: PhoneApprover;
  mcp: McpAgent;
  phoneBrowser: Browser;
  phone: BrowserContext;
  phonePage: Page;
  cdp: CDPSession;
  authenticatorId: string;
  close(): Promise<void>;
}

async function startDirectMcpPhoneSetup(
  opts: {
    uv?: boolean;
    pair?: boolean;
    approverTimeoutMs?: number;
    observeSigner?: (signer: ApproverDeps['signer']) => void;
    interceptRequest?: (req: ApprovalRequest, real: PhoneApprover) => Promise<ApprovalDecision>;
  } = {},
): Promise<DirectPhoneSetup> {
  const rp = await startTestRp({ host: 'rp.localhost', userVerification: 'required' });
  const dataDir = tmpDir();
  const port = await freePort();
  const origin = `http://approver.localhost:${port}`;
  let approver: PhoneApprover | null = null;
  const timeoutMs = opts.approverTimeoutMs ?? 25_000;

  const daemon = await startDaemon({
    dataDir,
    passphrase: PASSPHRASE,
    trustedApproverKeys: {},
    approvalTimeoutMs: timeoutMs + 5_000,
    actionTimeoutMs: 3_000,
    egress: { allowLocalhost: true },
    startMcp: (deps) => startMcpHttpServer(deps),
    makeApprover: async ({ signer, audit, auditBefore }) => {
      opts.observeSigner?.(signer);
      approver = await PhoneApprover.start({
        dir: join(dataDir, 'approver'),
        origin,
        listen: { host: '127.0.0.1', port },
        signer,
        onEvent: audit,
        auditBefore,
        allowInsecurePushEndpoints: true,
        timeoutMs,
      });
      const a = approver;
      const wrapped = opts.interceptRequest
        ? {
            request: (req: ApprovalRequest) =>
              (
                opts.interceptRequest as (
                  r: ApprovalRequest,
                  real: PhoneApprover,
                ) => Promise<ApprovalDecision>
              )(req, a),
          }
        : a;
      return { approver: wrapped, close: () => a.close() };
    },
  });

  if (!daemon.mcpUrl) throw new Error('daemon started without MCP');
  const agent = daemon.registry.add('hermes-mcp', { intentMode: 'direct' });
  const mcp = await connectAgent(daemon.mcpUrl, agent);

  const phoneBrowser = await chromium.launch({ headless: true });
  const phone = await phoneBrowser.newContext();
  const phonePage = await phone.newPage();
  const cdp = await phone.newCDPSession(phonePage);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: opts.uv ?? true,
      automaticPresenceSimulation: true,
    },
  });

  const phoneApprover = approver as unknown as PhoneApprover;
  if (opts.pair !== false) {
    await phonePage.goto(phoneApprover.startPairing());
    await phonePage.click('#pair-button');
    await phonePage.waitForFunction(
      () => document.querySelector('#status')?.textContent === 'No pending requests.',
    );
  }

  return {
    rp,
    daemon,
    dataDir,
    approver: phoneApprover,
    mcp,
    phoneBrowser,
    phone,
    phonePage,
    cdp,
    authenticatorId,
    async close() {
      await mcp.close();
      await phoneBrowser.close();
      await daemon.stop();
      await rp.close();
      rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

async function actOnPhone(s: DirectPhoneSetup, action: 'approve' | 'deny'): Promise<string> {
  const card = s.phonePage.locator('#requests .card').first();
  await card.waitFor({ timeout: 15_000 });
  const text = (await card.textContent()) ?? '';
  await card.locator(action === 'approve' ? '.approve' : '.deny').click();
  await card.waitFor({ state: 'detached', timeout: 15_000 });
  return text;
}

describe('invariant 4 (direct MCP e2e): pure MCP sign-in on test-rp with PhoneApprover UV and cooldowns', () => {
  let s: DirectPhoneSetup | null = null;
  afterEach(async () => {
    await s?.close();
    s = null;
  });

  it('pure MCP agent signs in with passkey (UV required, no allow-for, zero hooks), escalates on denial, resumes via CLI API, and resets on approval', async () => {
    let enteredPauseRead!: () => void;
    let releasePauseRead!: () => void;
    const pauseReadEntered = new Promise<void>((resolve) => {
      enteredPauseRead = resolve;
    });
    const pauseReadReleased = new Promise<void>((resolve) => {
      releasePauseRead = resolve;
    });
    let holdPauseRead = false;
    s = await startDirectMcpPhoneSetup({
      uv: true,
      observeSigner(signer) {
        const read = signer.pauseStatus.bind(signer);
        vi.spyOn(signer, 'pauseStatus').mockImplementation(async () => {
          const status = await read();
          if (holdPauseRead) {
            enteredPauseRead();
            await pauseReadReleased;
          }
          return status;
        });
      },
    });
    const setup = s;

    setup.daemon.broker.policy.set(setup.rp.origin, setup.mcp.agent.id, {
      mode: 'allow-for',
      allowForMs: 600_000,
    });

    const intentRows = () =>
      (setup.daemon.db.prepare('SELECT COUNT(*) AS n FROM intents').get() as { n: number }).n;

    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}signup` });
    await setup.mcp.ok('browser_type', {
      target: { label: 'Username' },
      text: 'direct-alice',
      submit: true,
    });
    await setup.mcp.ok('browser_click', { target: { role: 'button', name: 'Add a passkey' } });
    const enrollPromise = setup.mcp.ok('auth_enroll_passkey');
    const enrollCard = await actOnPhone(setup, 'approve');
    expect(await enrollPromise).toEqual({ status: 'success' });
    await expect
      .poll(async () => (await setup.mcp.ok<{ snapshot: string }>('browser_snapshot')).snapshot)
      .toContain('passkey added');
    expect(enrollCard).toContain('Direct MCP request (no prompt hook)');
    expect(enrollCard).toContain(setup.rp.origin);
    expect(enrollCard).toContain('hermes-mcp');
    expect(enrollCard).not.toContain('allow-for');
    expect(intentRows()).toBe(0);

    await setup.mcp.ok('browser_click', { target: { role: 'button', name: 'Log out' } });
    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}login` });
    await setup.mcp.ok('browser_click', {
      target: { role: 'button', name: 'Sign in with a passkey' },
    });
    const loginPromise = setup.mcp.ok('auth_login');
    const loginCard = await actOnPhone(setup, 'approve');
    expect(await loginPromise).toEqual({ status: 'success' });
    expect(loginCard).toContain('Direct MCP request (no prompt hook)');
    await expect
      .poll(async () => (await setup.mcp.ok<{ snapshot: string }>('browser_snapshot')).snapshot)
      .toContain('Signed in as direct-alice');
    expect(setup.daemon.broker.audit.all().filter((r) => r.event_type === 'grant.created')).toEqual(
      [],
    );

    await setup.mcp.ok('browser_click', { target: { role: 'button', name: 'Log out' } });
    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}login` });
    await setup.mcp.ok('browser_click', {
      target: { role: 'button', name: 'Sign in with a passkey' },
    });
    const denyPromise = setup.mcp.ok('auth_login');
    await actOnPhone(setup, 'deny');
    expect(await denyPromise).toEqual({ status: 'denied' });
    expect(setup.daemon.registry.cooldownState(setup.mcp.agent.id)?.strikes).toBe(1);

    const waitForCeremony = AgentSession.prototype.waitForCeremony;
    const waiter = vi.spyOn(AgentSession.prototype, 'waitForCeremony').mockImplementation(function (
      this: AgentSession,
      ...args
    ) {
      const result = waitForCeremony.apply(this, args);
      releasePauseRead();
      return result;
    });
    try {
      holdPauseRead = true;
      await setup.mcp.ok('browser_click', {
        target: { role: 'button', name: 'Sign in with a passkey' },
      });
      await pauseReadEntered;
      const inFlightCooldownError = await setup.mcp.err('auth_login');
      expect(inFlightCooldownError).toMatch(/cooldown_active.*\b\d+s\b/);
    } finally {
      holdPauseRead = false;
      releasePauseRead();
      waiter.mockRestore();
    }
    await expect
      .poll(async () => (await setup.mcp.ok<{ snapshot: string }>('browser_snapshot')).snapshot)
      .toContain('error: NotAllowedError');
    expect(await setup.phonePage.locator('#requests .card').count()).toBe(0);

    setup.daemon.db
      .prepare('UPDATE agents SET cooldown_until = ? WHERE id = ?')
      .run(Date.now() - 1_000, setup.mcp.agent.id);
    setup.daemon.broker.clearDirectBurst(setup.mcp.agent.id);
    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}login` });
    await setup.mcp.ok('browser_click', {
      target: { role: 'button', name: 'Sign in with a passkey' },
    });
    const resetLoginPromise = setup.mcp.ok('auth_login');
    await actOnPhone(setup, 'approve');
    expect(await resetLoginPromise).toEqual({ status: 'success' });
    await expect
      .poll(async () => (await setup.mcp.ok<{ snapshot: string }>('browser_snapshot')).snapshot)
      .toContain('Signed in as direct-alice');
    expect(setup.daemon.registry.cooldownState(setup.mcp.agent.id)?.strikes).toBe(0);

    for (let i = 0; i < 5; i++) {
      setup.daemon.broker.recordDirectStrike(setup.mcp.agent.id, 'approval_user_denied');
    }
    const pausedErr = await setup.mcp.err('auth_login');
    expect(pausedErr).toContain('agent_paused');
    expect(pausedErr).toContain(`keyflap agent resume ${setup.mcp.agent.id}`);

    expect(setup.daemon.registry.resume(setup.mcp.agent.id).resumed).toBe(true);
    setup.daemon.broker.clearDirectBurst(setup.mcp.agent.id);
    await setup.mcp.ok('browser_click', { target: { role: 'button', name: 'Log out' } });
    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}login` });
    await setup.mcp.ok('browser_click', {
      target: { role: 'button', name: 'Sign in with a passkey' },
    });
    const resumedPromise = setup.mcp.ok('auth_login');
    await actOnPhone(setup, 'approve');
    expect(await resumedPromise).toEqual({ status: 'success' });
    await expect
      .poll(async () => (await setup.mcp.ok<{ snapshot: string }>('browser_snapshot')).snapshot)
      .toContain('Signed in as direct-alice');
    expect(setup.daemon.registry.cooldownState(setup.mcp.agent.id)?.strikes).toBe(0);

    const events = setup.daemon.broker.audit.all().map((r) => r.event_type);
    expect(events).toContain('agent.cooldown');
    expect(events).toContain('agent.auto_paused');
    expect(events).toContain('agent.cooldown_reset');
    expect(setup.daemon.broker.audit.verify()).toBeNull();
    expect(intentRows()).toBe(0);

    const allAudit = JSON.stringify(setup.daemon.broker.audit.all());
    expect(allAudit).not.toContain(setup.mcp.agent.token);
    expect(allAudit).not.toContain('direct-alice');
  });

  it('rejects non-UV approval from a paired phone at both approver and signer for direct agent', async () => {
    let interceptToSigner: ((req: ApprovalRequest) => Promise<ApprovalDecision>) | null = null;
    s = await startDirectMcpPhoneSetup({
      uv: true,
      pair: true,
      interceptRequest: (req, real) =>
        interceptToSigner ? interceptToSigner(req) : real.request(req),
    });
    const setup = s;
    const approvers = (await setup.daemon.signer.client.listApprovers()).approvers;
    expect(approvers).toHaveLength(1);
    const pairedCredId = approvers[0]?.credentialId as string;

    await setup.cdp.send('WebAuthn.setUserVerified', {
      authenticatorId: setup.authenticatorId,
      isUserVerified: false,
    });

    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}signup` });
    await setup.mcp.ok('browser_type', {
      target: { label: 'Username' },
      text: 'no-uv-bob',
      submit: true,
    });
    await setup.mcp.ok('browser_click', { target: { role: 'button', name: 'Add a passkey' } });
    const firstEnroll = setup.mcp.ok('auth_enroll_passkey');
    await setup.phonePage.locator('#requests .card').first().waitFor({ timeout: 10_000 });
    const decideRes = await setup.phonePage.evaluate(async () => {
      const st = await (await fetch('/api/state')).json();
      const id = st.pending[0].id;
      const ch = await (
        await fetch('/api/challenge', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id }),
        })
      ).json();
      const dec = (str: string) =>
        Uint8Array.from(atob(str.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
      const enc = (b: ArrayBuffer) =>
        btoa(String.fromCharCode(...new Uint8Array(b)))
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=+$/, '');
      const cred = (await navigator.credentials.get({
        publicKey: {
          challenge: dec(ch.challenge),
          rpId: ch.rpId,
          userVerification: 'discouraged',
        },
      })) as PublicKeyCredential;
      const r = cred.response as AuthenticatorAssertionResponse;
      const res = await fetch('/api/decide', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          id,
          decision: 'approve',
          credential: {
            id: cred.id,
            response: {
              authenticatorData: enc(r.authenticatorData),
              clientDataJSON: enc(r.clientDataJSON),
              signature: enc(r.signature),
            },
          },
        }),
      });
      return { status: res.status, body: await res.json() };
    });
    expect(decideRes).toEqual({ status: 400, body: { error: 'user_not_verified' } });
    await setup.phonePage.locator('#requests .card .deny').first().click();
    expect(await firstEnroll).toEqual({ status: 'denied' });
    expect(setup.daemon.registry.cooldownState(setup.mcp.agent.id)?.strikes).toBe(1);

    setup.daemon.db
      .prepare('UPDATE agents SET cooldown_until = ? WHERE id = ?')
      .run(Date.now() - 1_000, setup.mcp.agent.id);
    setup.daemon.broker.clearDirectBurst(setup.mcp.agent.id);

    interceptToSigner = async (req) => {
      const statement = buildStatement(req, { userVerified: true, now: Date.now() });
      statement.strong = true;
      const challengeB64 = approvalChallenge(statement);
      const rpHost = new URL(setup.phonePage.url()).hostname;
      const webauthn = await setup.phonePage.evaluate(
        async ({ challenge, rpId, credId }) => {
          const dec = (str: string) =>
            Uint8Array.from(atob(str.replace(/-/g, '+').replace(/_/g, '/')), (c) =>
              c.charCodeAt(0),
            );
          const enc = (b: ArrayBuffer) =>
            btoa(String.fromCharCode(...new Uint8Array(b)))
              .replace(/\+/g, '-')
              .replace(/\//g, '_')
              .replace(/=+$/, '');
          const cred = (await navigator.credentials.get({
            publicKey: {
              challenge: dec(challenge),
              rpId,
              allowCredentials: [{ type: 'public-key', id: dec(credId) }],
              userVerification: 'discouraged',
            },
          })) as PublicKeyCredential;
          const r = cred.response as AuthenticatorAssertionResponse;
          return {
            authenticatorData: enc(r.authenticatorData),
            clientDataJSON: enc(r.clientDataJSON),
            signature: enc(r.signature),
          };
        },
        { challenge: challengeB64, rpId: rpHost, credId: pairedCredId },
      );
      return {
        approved: true,
        approval: { statement, approverKeyId: pairedCredId, webauthn },
      };
    };

    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}account` });
    await setup.mcp.ok('browser_click', { target: { role: 'button', name: 'Add a passkey' } });
    expect(await setup.mcp.ok('auth_enroll_passkey')).toEqual({ status: 'denied' });
    const lastDenied = setup.daemon.broker.audit
      .all()
      .filter((r) => r.event_type === 'denied')
      .at(-1);
    expect(JSON.parse(lastDenied?.payload_json ?? '{}')).toMatchObject({
      reason: 'signer:user_not_verified',
    });
    expect(setup.daemon.registry.cooldownState(setup.mcp.agent.id)?.strikes).toBe(1);
    expect(setup.rp.users.get('no-uv-bob')?.passkeys).toHaveLength(0);
  });
});
