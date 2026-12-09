import { describe, expect, it } from 'vitest';
import { host, skipReason, where } from './helpers.ts';
import { auditEvents, L, waitReady } from './platform.ts';

describe.skipIf(skipReason !== null)(`intent guard isolation (${where})`, () => {
  it('ships the model with the release: verified out of the box, off by default, and refuses non-root guard enable/install', () => {
    const h = host();
    const st = h.as(L.agentUser, ['/usr/local/bin/keyflap', 'guard', 'status', '--json']);
    expect(st.status, st.stderr).toBe(0);
    const parsed = JSON.parse(st.stdout) as { scope: string; mode: string; verified: boolean };
    expect(parsed.scope).toBe('service');
    expect(parsed.mode).toBe('off');
    expect(
      parsed.verified,
      'the release installer put a verified model in /opt/keyflap/guard',
    ).toBe(true);

    const beforeCfg = h.exec(['cat', L.coreConfig], { check: true }).stdout;

    const enableAttempt = h.as(L.agentUser, ['/usr/local/bin/keyflap', 'guard', 'enable']);
    expect(enableAttempt.status).toBe(1);
    expect(enableAttempt.stderr).toMatch(/sudo/);

    const installAttempt = h.as(L.agentUser, ['/usr/local/bin/keyflap', 'guard', 'install']);
    expect(installAttempt.status).toBe(1);
    expect(installAttempt.stderr).toMatch(/sudo/);

    const afterCfg = h.exec(['cat', L.coreConfig], { check: true }).stdout;
    expect(afterCfg).toBe(beforeCfg);
    expect(auditEvents(h, ['guard.enabled'])).toEqual([]);
  });

  it('root enables and disables the shipped model with no network, and install is a no-op', () => {
    const h = host();
    const keyflap = '/usr/local/bin/keyflap';
    const install = h.exec([keyflap, 'guard', 'install'], { check: true, timeoutMs: 60_000 });
    expect(install.stdout).toContain('already installed');

    h.exec([keyflap, 'guard', 'enable'], { check: true, timeoutMs: 120_000 });
    try {
      waitReady(h);
      const st = JSON.parse(
        h.exec([keyflap, 'guard', 'status', '--json'], { check: true }).stdout,
      ) as { mode: string; verified: boolean; modelDir: string };
      expect(st).toMatchObject({ mode: 'audit', verified: true, modelDir: '/opt/keyflap/guard' });
      expect(auditEvents(h, ['guard.enabled']).length).toBeGreaterThan(0);
    } finally {
      h.exec([keyflap, 'guard', 'disable'], { check: true, timeoutMs: 120_000 });
      waitReady(h);
    }
    const off = JSON.parse(h.exec([keyflap, 'guard', 'status', '--json'], { check: true }).stdout);
    expect(off.mode).toBe('off');
  });
});
