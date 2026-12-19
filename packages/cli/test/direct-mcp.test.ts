import { rmSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import {
  AgentRegistry,
  AuditLog,
  loadOrCreateHostToken,
  openDb,
  registerCoreAdminOps,
} from '@aab/core';
import { AdminOps, startAdminServer } from '@aab/signer/admin-wire';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseCli, UsageError } from '../src/args.ts';
import { type DevDoctorContext, runChecks, type ServiceDoctorContext } from '../src/doctor.ts';
import { hostChecks } from '../src/doctor-hosts.ts';
import { runServiceCommand } from '../src/service/cli.ts';
import { SYSTEMD_MANAGER } from '../src/service/manager.ts';
import { servicePaths } from '../src/service/paths.ts';
import { emptyState } from '../src/setup/state.ts';
import { runCli, tmpDir } from './helpers.ts';
import { AGENT_ID, FakeSystem } from './setup-fakes.ts';

const TOKEN_RE = /aab_agent_[A-Za-z0-9_-]{43}/g;

describe('CLI direct MCP mode: --host mcp, agent mode, agent resume, doctor-hosts', () => {
  let dir: string;
  let db: DatabaseSync;
  let registry: AgentRegistry;
  let hostToken: string;

  beforeAll(() => {
    dir = tmpDir();
    db = openDb(join(dir, 'broker.sqlite'));
    registry = new AgentRegistry(db);
    hostToken = loadOrCreateHostToken(join(dir, 'host-token'));
  });

  afterAll(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it('parses --host mcp, --intent-mode, agent mode, and agent resume', () => {
    expect(parseCli(['agent', 'add', 'hermes', '--host', 'mcp'])).toMatchObject({
      kind: 'agent-add',
      name: 'hermes',
      host: 'mcp',
    });
    expect(parseCli(['agent', 'add', 'x', '--intent-mode', 'direct'])).toMatchObject({
      kind: 'agent-add',
      intentMode: 'direct',
    });
    expect(() => parseCli(['agent', 'add', 'x', '--intent-mode', 'bogus'])).toThrow(UsageError);
    expect(parseCli(['agent', 'mode', AGENT_ID])).toMatchObject({
      kind: 'agent-mode',
      id: AGENT_ID,
      mode: null,
    });
    expect(parseCli(['agent', 'mode', AGENT_ID, 'direct'])).toMatchObject({
      kind: 'agent-mode',
      id: AGENT_ID,
      mode: 'direct',
    });
    expect(() => parseCli(['agent', 'mode', AGENT_ID, 'bogus'])).toThrow(UsageError);
    expect(parseCli(['agent', 'resume', AGENT_ID, '--json'])).toMatchObject({
      kind: 'agent-resume',
      id: AGENT_ID,
      json: true,
    });
  });

  it('agent add --host mcp defaults to direct mode and prints only MCP URL and bearer token', async () => {
    const r = await runCli(['agent', 'add', 'hermes-direct', '--host', 'mcp', '--data-dir', dir]);
    expect(r.code).toBe(0);
    const lines = r.stdout.trim().split('\n');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe('http://127.0.0.1:8765/mcp');
    expect(lines[1]).toMatch(TOKEN_RE);
    expect(r.stdout).not.toContain(hostToken);
    expect(r.stdout).not.toContain('hook');
    expect(r.stdout).not.toContain('docker');

    const agent = registry.byToken(lines[1]);
    expect(agent?.name).toBe('hermes-direct');
    expect(registry.intentMode(agent?.id ?? '')).toBe('direct');
  });

  it('keyflap agent mode and keyflap agent resume update SQLite state and audit log', async () => {
    const a = registry.add('switchable', { intentMode: 'hook' });
    const get1 = await runCli(['agent', 'mode', a.id, '--data-dir', dir, '--json']);
    expect(get1.code).toBe(0);
    expect(JSON.parse(get1.stdout)).toEqual({ id: a.id, intentMode: 'hook' });

    const setDirect = await runCli(['agent', 'mode', a.id, 'direct', '--data-dir', dir]);
    expect(setDirect.code).toBe(0);
    expect(registry.intentMode(a.id)).toBe('direct');

    for (let i = 0; i < 5; i++) registry.recordStrike(a.id, 1000 + i);
    expect(registry.cooldownState(a.id)?.pausedUntil).not.toBeNull();

    const resumed = await runCli(['agent', 'resume', a.id, '--data-dir', dir, '--json']);
    expect(resumed.code).toBe(0);
    expect(JSON.parse(resumed.stdout)).toEqual({
      id: a.id,
      resumed: true,
      wasPaused: true,
      hadCooldown: true,
    });
    expect(registry.cooldownState(a.id)).toEqual({
      strikes: 0,
      cooldownUntil: null,
      pausedUntil: null,
    });

    const missing = await runCli(['agent', 'resume', 'nonexistent', '--data-dir', dir]);
    expect(missing.code).toBe(1);

    const audit = new AuditLog(db);
    expect(audit.verify()).toBeNull();
    const events = audit.all().map((e) => e.event_type);
    expect(events).toContain('agent.mode_changed');
    expect(events).toContain('agent.resumed');
  });

  it('service-mode CLI supports agent add --host mcp, agent mode, and agent resume', async () => {
    const svcDir = tmpDir();
    try {
      const sock = join(svcDir, 'admin.sock');
      const sdb = openDb(join(svcDir, 'broker.sqlite'));
      const sreg = new AgentRegistry(sdb);
      const audit = new AuditLog(sdb);
      const ops = new AdminOps();
      registerCoreAdminOps(
        ops,
        {
          db: sdb,
          registry: sreg,
          broker: { audit, clearDirectBurst: () => {} },
          mcpUrl: 'http://127.0.0.1:8765/mcp',
          signer: {
            client: {
              ping: async () => {},
              pauseStatus: async () => ({ paused: false, pausedAt: null }),
            },
          },
        } as never,
        { intentSocketPath: join(svcDir, 'intent.sock'), passwordSource: null },
      );
      const server = await startAdminServer({ listen: { path: sock }, ops });
      try {
        const paths = { ...servicePaths('linux'), adminSocket: sock };
        let out = '';
        await runServiceCommand(
          { kind: 'agent-add', dataDir: '/unused', name: 'svc-mcp', mcpPort: 8765, host: 'mcp' },
          (t) => {
            out += t;
          },
          paths,
          SYSTEMD_MANAGER,
        );
        const lines = out.trim().split('\n');
        expect(lines).toHaveLength(2);
        expect(lines[0]).toBe('http://127.0.0.1:8765/mcp');
        const created = sreg.byToken(lines[1]);
        expect(created).not.toBeNull();
        expect(sreg.intentMode(created?.id ?? '')).toBe('direct');

        for (let i = 0; i < 5; i++) sreg.recordStrike(created?.id ?? '', 1000 + i);
        let resumeOut = '';
        await runServiceCommand(
          { kind: 'agent-resume', dataDir: '/unused', id: created?.id ?? '', json: true },
          (t) => {
            resumeOut += t;
          },
          paths,
          SYSTEMD_MANAGER,
        );
        expect(JSON.parse(resumeOut)).toMatchObject({
          id: created?.id,
          resumed: true,
          wasPaused: true,
        });
      } finally {
        await new Promise<void>((r) => server.close(() => r()));
        sdb.close();
      }
    } finally {
      rmSync(svcDir, { recursive: true, force: true });
    }
  });

  it('doctor skips host-hook and container checks for direct agents while keeping them for hook agents', async () => {
    const sys = new FakeSystem();
    sys.dir('/home/u/.hermes/plugins/keyflap-intent', 0o700);
    sys.file('/home/u/.hermes/plugins/keyflap-intent/__init__.py', '');
    sys.file(
      '/home/u/.hermes/plugins/keyflap-intent/config.json',
      JSON.stringify({ agent: AGENT_ID, owners: ['telegram:1'] }),
    );
    sys.file('/home/u/.hermes/config.yaml', 'terminal:\n  backend: local\n');
    sys.file(
      '/home/u/.codex/hooks.json',
      JSON.stringify({
        hooks: {
          UserPromptSubmit: [
            { hooks: [{ type: 'command', command: `n /m.ts hook codex --agent ${AGENT_ID}` }] },
          ],
        },
      }),
    );
    sys.file('/home/u/.codex/config.toml', '');

    expect(
      hostChecks({
        sys,
        read: (p) => sys.readUserFile(p, { uid: 1000, gid: 1000 }),
        home: '/home/u',
        denyDir: '/home/u/.keyflap',
        agents: [{ id: AGENT_ID, name: 'h', revoked: false, intentMode: 'direct' }],
      }),
    ).toEqual([]);

    const hookResult = hostChecks({
      sys,
      read: (p) => sys.readUserFile(p, { uid: 1000, gid: 1000 }),
      home: '/home/u',
      denyDir: '/home/u/.keyflap',
      agents: [{ id: AGENT_ID, name: 'h', revoked: false, intentMode: 'hook' }],
    });
    expect(hookResult.some((c) => c.id === 'hermes-backend' && c.status === 'fail')).toBe(true);
    expect(hookResult.some((c) => c.id === 'codex-deny' && c.status === 'fail')).toBe(true);

    const dSys = new FakeSystem();
    const dDir = '/home/u/.keyflap';
    dSys.dir(dDir, 0o700).dir(`${dDir}/run`).dir(`${dDir}/approver`);
    dSys.socket(`${dDir}/run/intent.sock`).socket(`${dDir}/run/signer.sock`);
    dSys.file(`${dDir}/host-token`, 'HOST', 0o600);
    dSys.file(
      `${dDir}/approver/devices.json`,
      JSON.stringify({ devices: [{ id: 'dev_1' }] }),
      0o600,
    );
    dSys.http_ = (url) => (url.endsWith('/mcp') ? { status: 401 } : { status: 200 });
    const devCtx: DevDoctorContext = {
      mode: 'dev',
      sys: dSys,
      project: '/home/u/proj',
      home: '/home/u',
      owner: { uid: 1000, gid: 1000 },
      dataDir: dDir,
      state: {
        ...emptyState(8765),
        headed: true,
        approver: {
          kind: 'phone',
          origin: 'https://b.tail1.ts.net:8766',
          listen: { host: '127.0.0.1', port: 8766 },
          tlsCert: null,
          tlsKey: null,
          via: 'tailscale',
        },
      },
      daemonCommand: 'keyflap daemon --unprotected',
      chromium: async () => ({ ok: true }),
      nodeVersion: '26.14.0',
      local: {
        agents: () => [{ id: AGENT_ID, name: 'hermes', revoked: false, intentMode: 'direct' }],
        audit: () => ({ intact: true, entries: 1, brokenAt: null }),
        passwords: () => 1,
      },
    };
    dSys.file(
      '/home/u/proj/.mcp.json',
      JSON.stringify({
        mcpServers: {
          keyflap: {
            type: 'http',
            url: 'http://127.0.0.1:8765/mcp',
            headers: { Authorization: `Bearer ${'${KEYFLAP_AGENT_TOKEN}'}` },
          },
        },
      }),
    );
    const devReport = await runChecks(devCtx);
    expect(devReport.ok).toBe(true);
    expect(devReport.checks.find((c) => c.id === 'claude-mcp')?.status).toBe('ok');
    expect(
      devReport.checks.some(
        (c) =>
          c.id === 'claude-hook' ||
          c.id === 'claude-deny' ||
          c.id.startsWith('hermes-') ||
          c.id.startsWith('codex-'),
      ),
    ).toBe(false);

    const hookInstalledSys = new FakeSystem();
    hookInstalledSys.dir(dDir, 0o700).dir(`${dDir}/run`).dir(`${dDir}/approver`);
    hookInstalledSys.socket(`${dDir}/run/intent.sock`).socket(`${dDir}/run/signer.sock`);
    hookInstalledSys.file(`${dDir}/host-token`, 'HOST', 0o600);
    hookInstalledSys.file(
      `${dDir}/approver/devices.json`,
      JSON.stringify({ devices: [{ id: 'dev_1' }] }),
      0o600,
    );
    hookInstalledSys.http_ = dSys.http_;
    hookInstalledSys.file('/home/u/proj/.mcp.json', dSys.readFile('/home/u/proj/.mcp.json') ?? '');
    hookInstalledSys.file(
      '/home/u/proj/.claude/settings.json',
      JSON.stringify({
        hooks: {
          UserPromptSubmit: [
            {
              hooks: [
                { type: 'command', command: `/n /m.ts hook claude-code --agent ${AGENT_ID}` },
              ],
            },
          ],
        },
      }),
    );
    const withHookReport = await runChecks({ ...devCtx, sys: hookInstalledSys });
    expect(withHookReport.checks.some((c) => c.id === 'claude-deny' && c.status === 'fail')).toBe(
      true,
    );

    const sSys = new FakeSystem();
    sSys.uid = 0;
    const P = servicePaths('linux');
    sSys.dir(P.hookDir, 0o700, 1000);
    sSys
      .socket(P.intentSocket, { uid: 1000 })
      .socket(P.adminSocket, { uid: 0 })
      .socket(P.signerAdminSocket, { uid: 0 });
    sSys.file(
      P.approverConfig,
      JSON.stringify({ origin: 'https://b.tail1.ts.net:8766' }),
      0o644,
      0,
    );
    sSys.file(
      P.signerConfig,
      JSON.stringify({
        approverAddress: { origin: 'https://b.tail1.ts.net:8766', target: 'http://127.0.0.1:8766' },
      }),
      0o644,
      0,
    );
    sSys.file(
      P.coreConfig,
      JSON.stringify({ browser: { mode: 'xvfb' }, passwordSource: null }),
      0o644,
      0,
    );
    sSys.file('/etc/passwd', 'u:x:1000:1000::/home/u:/bin/bash\n');
    sSys.dir('/home/u/.hermes/plugins/keyflap-intent', 0o700, 1000);
    sSys.file('/home/u/.hermes/plugins/keyflap-intent/__init__.py', '', 0o600, 1000);
    sSys.file(
      '/home/u/.hermes/plugins/keyflap-intent/config.json',
      JSON.stringify({ agent: AGENT_ID, owners: ['telegram:1'] }),
      0o600,
      1000,
    );
    sSys.file('/home/u/.hermes/config.yaml', 'terminal:\n  backend: local\n', 0o600, 1000);
    sSys.file(
      '/home/u/.codex/hooks.json',
      JSON.stringify({
        hooks: {
          UserPromptSubmit: [
            { hooks: [{ type: 'command', command: `n /m.ts hook codex --agent ${AGENT_ID}` }] },
          ],
        },
      }),
      0o600,
      1000,
    );
    sSys.file('/home/u/.codex/config.toml', '', 0o600, 1000);
    sSys.file('/home/u/proj/.mcp.json', dSys.readFile('/home/u/proj/.mcp.json') ?? '', 0o644, 1000);
    sSys.exec_ = () => ({ code: 0, stdout: 'active\n', stderr: '' });
    sSys.http_ = (url) => (url.endsWith('/mcp') ? { status: 401 } : { status: 200 });
    let svcMode: 'direct' | 'hook' = 'direct';
    const svcCtx: ServiceDoctorContext = {
      mode: 'service',
      sys: sSys,
      project: '/home/u/proj',
      home: '/home/u',
      owner: { uid: 1000, gid: 1000 },
      paths: P,
      chromium: async () => ({ ok: true }),
      nodeVersion: '26.14.0',
      admin: async <T>(socket: string, op: string) => {
        const r: Record<string, unknown> = {
          status:
            socket === P.signerAdminSocket
              ? { approvers: 1, address: { kind: 'ok', checkedAt: 1 } }
              : { mcpUrl: 'http://127.0.0.1:8765/mcp', signer: 'ok' },
          'agent.list': { agents: [{ id: AGENT_ID, name: 'hermes', revokedAt: null }] },
          'agent.modes': { agents: [{ id: AGENT_ID, intentMode: svcMode }] },
          'audit.verify': { text: 'Audit hash chain intact (5 entries).\n', intact: true },
          'password.list': { passwords: [{}] },
        };
        return r[op] as T;
      },
    };
    const svcReport = await runChecks(svcCtx);
    expect(svcReport.ok).toBe(true);
    expect(svcReport.checks.filter((c) => c.status !== 'ok')).toEqual([]);
    expect(svcReport.checks.find((c) => c.id === 'claude-mcp')?.status).toBe('ok');
    expect(
      svcReport.checks.some(
        (c) =>
          c.id === 'claude-hook' ||
          c.id === 'claude-deny' ||
          c.id.startsWith('hermes-') ||
          c.id.startsWith('codex-'),
      ),
    ).toBe(false);

    svcMode = 'hook';
    const svcHookReport = await runChecks(svcCtx);
    expect(svcHookReport.ok).toBe(false);
    expect(svcHookReport.checks.some((c) => c.id === 'hermes-backend' && c.status === 'fail')).toBe(
      true,
    );
    expect(svcHookReport.checks.some((c) => c.id === 'codex-deny' && c.status === 'fail')).toBe(
      true,
    );
    expect(svcHookReport.checks.some((c) => c.id === 'claude-hook' && c.status === 'fail')).toBe(
      true,
    );
    expect(svcHookReport.checks.some((c) => c.id === 'claude-deny' && c.status === 'fail')).toBe(
      true,
    );
  });
});
