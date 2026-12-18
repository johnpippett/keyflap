import { rmSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';
import { join } from 'node:path';
import { PhoneApprover } from '@aab/approver';
import { startMcpHttpServer } from '@aab/mcp';
import { startTestRp, type TestRp } from '@aab/test-rp';
import { type Browser, type BrowserContext, chromium, type Page } from 'playwright';
import { afterEach, describe, expect, it } from 'vitest';
import { DIRECT_INTENT_TEXT } from '../src/broker.ts';
import { type Daemon, startDaemon } from '../src/daemon.ts';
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
  close(): Promise<void>;
}

async function startDirectMcpPhoneSetup(
  opts: { uv?: boolean; pair?: boolean } = {},
): Promise<DirectPhoneSetup> {
  const rp = await startTestRp({ host: 'rp.localhost', userVerification: 'required' });
  const dataDir = tmpDir();
  const port = await freePort();
  const origin = `http://approver.localhost:${port}`;
  let approver: PhoneApprover | null = null;

  const daemon = await startDaemon({
    dataDir,
    passphrase: PASSPHRASE,
    trustedApproverKeys: {},
    approvalTimeoutMs: 30_000,
    actionTimeoutMs: 3_000,
    egress: { allowLocalhost: true },
    startMcp: (deps) => startMcpHttpServer(deps),
    makeApprover: async ({ signer, audit, auditBefore }) => {
      approver = await PhoneApprover.start({
        dir: join(dataDir, 'approver'),
        origin,
        listen: { host: '127.0.0.1', port },
        signer,
        onEvent: audit,
        auditBefore,
        allowInsecurePushEndpoints: true,
        timeoutMs: 25_000,
      });
      const a = approver;
      return { approver: a, close: () => a.close() };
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
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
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
    s = await startDirectMcpPhoneSetup({ uv: true });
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
    expect(enrollCard).toContain(DIRECT_INTENT_TEXT);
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
    expect(loginCard).toContain(DIRECT_INTENT_TEXT);
    const snap = await setup.mcp.ok<{ snapshot: string }>('browser_snapshot');
    expect(snap.snapshot).toContain('Signed in as direct-alice');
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

    await setup.mcp.ok('browser_click', {
      target: { role: 'button', name: 'Sign in with a passkey' },
    });
    const coolErr = await setup.mcp.err('auth_login');
    expect(coolErr).toMatch(/cooldown_active.*\b\d+s\b/);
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

  it('rejects non-UV phone pairing/approval fail-closed for direct agent', async () => {
    s = await startDirectMcpPhoneSetup({ uv: false, pair: false });
    const setup = s;
    await setup.phonePage.goto(setup.approver.startPairing());
    await setup.phonePage.click('#pair-button');
    await setup.phonePage.waitForFunction(() =>
      document.querySelector('#status')?.textContent?.startsWith('Pairing failed'),
    );
    expect((await setup.daemon.signer.client.listApprovers()).approvers).toHaveLength(0);

    await setup.mcp.ok('browser_open', { url: `${setup.rp.url}signup` });
    await setup.mcp.ok('browser_type', {
      target: { label: 'Username' },
      text: 'no-uv-bob',
      submit: true,
    });
    await setup.mcp.ok('browser_click', { target: { role: 'button', name: 'Add a passkey' } });
    expect(await setup.mcp.ok('auth_enroll_passkey')).toEqual({ status: 'denied' });
    expect(setup.rp.users.get('no-uv-bob')?.passkeys).toHaveLength(0);
  });
});
