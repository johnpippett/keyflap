import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseCli } from '../src/args.ts';
import {
  guardDisable,
  guardEnable,
  guardInstall,
  guardStatus,
  readDevGuardConfig,
  serviceGuardDisable,
  serviceGuardEnable,
  serviceGuardInstall,
  serviceGuardStatus,
} from '../src/guard.ts';
import { buildServiceConfigs, ConfigError, parseCoreConfig } from '../src/service/config.ts';
import { installConfig } from '../src/service/install-config.ts';
import type { ServiceManager } from '../src/service/manager.ts';
import { LINUX_SERVICE_PATHS, type ServicePaths } from '../src/service/paths.ts';
import { realSystem, type System } from '../src/setup/system.ts';
import { tmpDir } from './helpers.ts';

const dirs: string[] = [];
function mkTemp(): string {
  const d = tmpDir();
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length > 0) {
    const d = dirs.pop();
    if (d) rmSync(d, { recursive: true, force: true });
  }
});

describe('guard CLI arg parsing', () => {
  it('parses guard install, enable, disable, and status with audit-first default', () => {
    expect(parseCli(['guard', 'install', '--data-dir', 'd'])).toEqual({
      kind: 'guard-install',
      dataDir: resolve('d'),
    });
    expect(parseCli(['guard', 'install', '--model-dir', 'm', '--data-dir', 'd'])).toEqual({
      kind: 'guard-install',
      dataDir: resolve('d'),
      modelDir: resolve('m'),
    });
    expect(
      parseCli(['guard', 'install', '--url', 'https://example.com/guard', '--data-dir', 'd']),
    ).toEqual({
      kind: 'guard-install',
      dataDir: resolve('d'),
      url: 'https://example.com/guard',
    });
    expect(() =>
      parseCli(['guard', 'install', '--model-dir', 'm', '--url', 'https://example.com']),
    ).toThrow(/not both/);

    expect(parseCli(['guard', 'enable', '--data-dir', 'd'])).toEqual({
      kind: 'guard-enable',
      dataDir: resolve('d'),
      mode: 'audit',
    });
    expect(parseCli(['guard', 'enable', '--enforce', '--data-dir', 'd'])).toEqual({
      kind: 'guard-enable',
      dataDir: resolve('d'),
      mode: 'enforce',
    });
    expect(() => parseCli(['guard', 'enable', '--audit', '--enforce'])).toThrow(/not both/);

    expect(parseCli(['guard', 'disable', '--data-dir', 'd'])).toEqual({
      kind: 'guard-disable',
      dataDir: resolve('d'),
    });
    expect(parseCli(['guard', 'status', '--json', '--data-dir', 'd'])).toEqual({
      kind: 'guard-status',
      dataDir: resolve('d'),
      json: true,
    });
    expect(() => parseCli(['guard', 'unknown'])).toThrow(/unknown guard subcommand/);
  });

  it('parses optional daemon --intent-guard and --guard-model-dir flags', () => {
    expect(
      parseCli(['daemon', '--unprotected', '--intent-guard', 'enforce', '--guard-model-dir', 'm']),
    ).toMatchObject({
      kind: 'daemon',
      intentGuard: { mode: 'enforce', modelDir: resolve('m') },
    });
    expect(() => parseCli(['daemon', '--unprotected', '--intent-guard', 'bogus'])).toThrow(
      /off, audit, or enforce/,
    );
    expect(() => parseCli(['daemon', '--unprotected', '--guard-model-dir', 'm'])).toThrow(
      /needs --intent-guard/,
    );
  });
});

describe('CoreServiceConfig intentGuard validation', () => {
  const baseCore = buildServiceConfigs(
    { approverOrigin: 'https://box.tail1.ts.net', tls: false, highRisk: [] },
    LINUX_SERVICE_PATHS,
    'linux',
  ).core;

  it('accepts valid off, audit, and enforce intentGuard configs and rejects invalid ones', () => {
    const audit = parseCoreConfig(
      JSON.stringify({
        ...baseCore,
        intentGuard: { mode: 'audit', modelDir: '/opt/keyflap/guard' },
      }),
      'linux',
    );
    expect(audit.intentGuard).toEqual({ mode: 'audit', modelDir: '/opt/keyflap/guard' });

    const enforce = parseCoreConfig(
      JSON.stringify({ ...baseCore, intentGuard: { mode: 'enforce' } }),
      'linux',
    );
    expect(enforce.intentGuard).toEqual({ mode: 'enforce' });

    expect(() =>
      parseCoreConfig(JSON.stringify({ ...baseCore, intentGuard: { mode: 'wrong' } }), 'linux'),
    ).toThrow(ConfigError);
    expect(() =>
      parseCoreConfig(
        JSON.stringify({ ...baseCore, intentGuard: { mode: 'audit', modelDir: 'relative/path' } }),
        'linux',
      ),
    ).toThrow(ConfigError);
    expect(() =>
      parseCoreConfig(
        JSON.stringify({ ...baseCore, intentGuard: { mode: 'audit', extra: 1 } }),
        'linux',
      ),
    ).toThrow(ConfigError);
  });

  it('installConfig omits intentGuard on fresh install and preserves valid intentGuard on upgrade', () => {
    const dir = mkTemp();
    const args = ['--out-dir', dir, '--approver-origin', 'https://box.tail1.ts.net'];
    installConfig(args, () => {}, 'linux');
    const fresh = parseCoreConfig(readFileSync(join(dir, 'core.json'), 'utf8'), 'linux');
    expect(fresh.intentGuard).toBeUndefined();

    writeFileSync(
      join(dir, 'core.json'),
      JSON.stringify({
        ...fresh,
        intentGuard: { mode: 'enforce', modelDir: '/opt/keyflap/guard' },
      }),
    );
    installConfig(args, () => {}, 'linux');
    const upgraded = parseCoreConfig(readFileSync(join(dir, 'core.json'), 'utf8'), 'linux');
    expect(upgraded.intentGuard).toEqual({
      mode: 'enforce',
      modelDir: '/opt/keyflap/guard',
    });
  });
});

describe('guard CLI commands (dev and service mode)', () => {
  it('dev mode defaults to off, refuses enable before install, and reports status', () => {
    const dir = mkTemp();
    expect(readDevGuardConfig(dir)).toEqual({ mode: 'off' });
    expect(() => guardEnable({ dataDir: dir, mode: 'audit' }, () => {})).toThrow(
      /keyflap guard install/,
    );
    let out = '';
    const rep = guardStatus({ dataDir: dir, json: true }, (t) => {
      out += t;
    });
    expect(rep.mode).toBe('off');
    expect(rep.verified).toBe(false);
    expect(JSON.parse(out).mode).toBe('off');

    guardDisable({ dataDir: dir }, () => {});
    expect(readDevGuardConfig(dir)).toEqual({ mode: 'off' });
  });

  it('service mode requires root for install/enable/disable', async () => {
    const dir = mkTemp();
    const coreCfgPath = join(dir, 'core.json');
    const baseCore = buildServiceConfigs(
      { approverOrigin: 'https://box.tail1.ts.net', tls: false, highRisk: [] },
      LINUX_SERVICE_PATHS,
      'linux',
    ).core;
    writeFileSync(coreCfgPath, JSON.stringify(baseCore));
    const paths: ServicePaths = {
      ...LINUX_SERVICE_PATHS,
      prefix: dir,
      coreConfig: coreCfgPath,
    };
    const nonRootSys: System = { ...realSystem(), uid: 1000, gid: 1000 };
    const fakeManager: ServiceManager = {
      kind: 'systemd',
      installer: 'install.sh',
      unit: (n) => `keyflap-${n}`,
      user: (n) => `keyflap-${n}`,
      active: async () => ({ active: false, state: 'inactive' }),
      installed: async () => true,
      statusCommand: () => '',
      logsCommand: () => '',
      restartCommands: () => [],
      reloadCommands: [],
      signerDropIns: null,
      socketsFix: '',
      daemonHint: '',
    };

    await expect(serviceGuardInstall({ paths, sys: nonRootSys }, () => {})).rejects.toThrow(/sudo/);
    await expect(
      serviceGuardEnable({ mode: 'audit', paths, m: fakeManager, sys: nonRootSys }, () => {}),
    ).rejects.toThrow(/sudo/);
    await expect(
      serviceGuardDisable({ paths, m: fakeManager, sys: nonRootSys }, () => {}),
    ).rejects.toThrow(/sudo/);

    const status = serviceGuardStatus({ json: true, paths, sys: nonRootSys }, () => {});
    expect(status.scope).toBe('service');
    expect(status.mode).toBe('off');
  });

  const realModelDir = process.env.KEYFLAP_GUARD_MODEL_DIR ?? '';
  const hasRealBundle =
    realModelDir.length > 0 && existsSync(join(realModelDir, 'guard-int8.onnx'));

  it.runIf(hasRealBundle)(
    'dev and service guard install/enable/disable/status work with real KEYF-33 bundle',
    async () => {
      const devDir = mkTemp();
      let devOut = '';
      await guardInstall({ dataDir: devDir, modelDir: realModelDir }, (t) => {
        devOut += t;
      });
      expect(devOut).toContain('SHA-256 verified');

      guardEnable({ dataDir: devDir, mode: 'audit' }, () => {});
      expect(readDevGuardConfig(devDir)).toEqual({ mode: 'audit' });
      const st = guardStatus({ dataDir: devDir, json: true }, () => {});
      expect(st.mode).toBe('audit');
      expect(st.verified).toBe(true);

      guardEnable({ dataDir: devDir, mode: 'enforce' }, () => {});
      expect(readDevGuardConfig(devDir)).toEqual({ mode: 'enforce' });

      guardDisable({ dataDir: devDir }, () => {});
      expect(readDevGuardConfig(devDir)).toEqual({ mode: 'off' });

      const svcDir = mkTemp();
      mkdirSync(join(svcDir, 'etc'), { recursive: true });
      const coreCfgPath = join(svcDir, 'etc', 'core.json');
      const baseCore = buildServiceConfigs(
        { approverOrigin: 'https://box.tail1.ts.net', tls: false, highRisk: [] },
        LINUX_SERVICE_PATHS,
        'linux',
      ).core;
      writeFileSync(coreCfgPath, JSON.stringify(baseCore));
      const paths: ServicePaths = {
        ...LINUX_SERVICE_PATHS,
        prefix: svcDir,
        coreConfig: coreCfgPath,
      };
      const restarts: string[][] = [];
      const rootSys: System = {
        ...realSystem(),
        uid: 0,
        gid: 0,
        writeRootFile(p, data, o) {
          writeFileSync(p, data, { mode: o.mode });
        },
        async exec(cmd, args) {
          restarts.push([cmd, ...args]);
          return { code: 0, stdout: '', stderr: '' };
        },
      };
      const fakeManager: ServiceManager = {
        kind: 'systemd',
        installer: 'install.sh',
        unit: (n) => `keyflap-${n}`,
        user: (n) => `keyflap-${n}`,
        active: async () => ({ active: true, state: 'active' }),
        installed: async () => true,
        statusCommand: () => '',
        logsCommand: () => '',
        restartCommands: (names) => [['systemctl', 'restart', ...names.map((n) => `keyflap-${n}`)]],
        reloadCommands: [],
        signerDropIns: null,
        socketsFix: '',
        daemonHint: '',
      };

      await serviceGuardInstall({ modelDir: realModelDir, paths, sys: rootSys }, () => {});
      await serviceGuardEnable({ mode: 'enforce', paths, m: fakeManager, sys: rootSys }, () => {});
      expect(restarts).toEqual([['systemctl', 'restart', 'keyflap-core']]);
      const parsedAfterEnable = parseCoreConfig(readFileSync(coreCfgPath, 'utf8'), 'linux');
      expect(parsedAfterEnable.intentGuard).toEqual({
        mode: 'enforce',
        modelDir: join(svcDir, 'guard'),
      });
      await serviceGuardDisable({ paths, m: fakeManager, sys: rootSys }, () => {});
      const parsedAfterDisable = parseCoreConfig(readFileSync(coreCfgPath, 'utf8'), 'linux');
      expect(parsedAfterDisable.intentGuard?.mode).toBe('off');
    },
  );
});
