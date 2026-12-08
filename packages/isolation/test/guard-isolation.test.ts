import { describe, expect, it } from 'vitest';
import { host, skipReason, where } from './helpers.ts';
import { auditEvents, L } from './platform.ts';

describe.skipIf(skipReason !== null)(`intent guard isolation (${where})`, () => {
  it('defaults to off in service mode and refuses non-root guard enable/install', () => {
    const h = host();
    const st = h.as(L.agentUser, ['/usr/local/bin/keyflap', 'guard', 'status', '--json']);
    expect(st.status, st.stderr).toBe(0);
    const parsed = JSON.parse(st.stdout) as { scope: string; mode: string; verified: boolean };
    expect(parsed.scope).toBe('service');
    expect(parsed.mode).toBe('off');
    expect(parsed.verified).toBe(false);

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
});
