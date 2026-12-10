import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseCli } from '../src/args.ts';
import {
  bundledGuardModelDir,
  devIntentGuard,
  guardDisable,
  guardEnable,
  guardInstall,
  guardStatus,
  readDevGuardConfig,
  resolveDevGuardModelDir,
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

  it('serviceGuardEnable enforces rootOnlyProblem on --model-dir before verifying or writing config', async () => {
    const dir = mkTemp();
    const untrustedModelDir = mkTemp();
    const symlinkModelDir = join(dir, 'guard-link');
    symlinkSync(untrustedModelDir, symlinkModelDir);
    const coreCfgPath = join(dir, 'core.json');
    const baseCore = buildServiceConfigs(
      { approverOrigin: 'https://box.tail1.ts.net', tls: false, highRisk: [] },
      LINUX_SERVICE_PATHS,
      'linux',
    ).core;
    const original = JSON.stringify(baseCore);
    writeFileSync(coreCfgPath, original);
    const paths: ServicePaths = {
      ...LINUX_SERVICE_PATHS,
      prefix: dir,
      coreConfig: coreCfgPath,
    };
    const rootSys: System = { ...realSystem(), uid: 0, gid: 0 };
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

    if (process.getuid?.() !== 0) {
      await expect(
        serviceGuardEnable(
          { mode: 'audit', modelDir: untrustedModelDir, paths, m: fakeManager, sys: rootSys },
          () => {},
        ),
      ).rejects.toThrow(/must be owned by root/);
    }
    await expect(
      serviceGuardEnable(
        { mode: 'audit', modelDir: symlinkModelDir, paths, m: fakeManager, sys: rootSys },
        () => {},
      ),
    ).rejects.toThrow(/must be owned by root/);
    expect(readFileSync(coreCfgPath, 'utf8')).toBe(original);

    const trustedStubSys: System = { ...rootSys, rootOnlyProblem: () => null };
    await expect(
      serviceGuardEnable(
        { mode: 'audit', modelDir: untrustedModelDir, paths, m: fakeManager, sys: trustedStubSys },
        () => {},
      ),
    ).rejects.toThrow(/not ready/);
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
        rootOnlyProblem: (p, want) =>
          p === join(svcDir, 'guard') ? null : realSystem().rootOnlyProblem(p, want),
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

describe('the guard model that a release ships beside app/', () => {
  it('is looked for only beside a built bundle, never beside a git checkout', () => {
    const root = mkTemp();
    const checkout = join(root, 'repo');
    const bundle = join(root, 'opt', 'app');
    mkdirSync(checkout, { recursive: true });
    mkdirSync(bundle, { recursive: true });
    writeFileSync(join(bundle, 'REVISION'), 'abc\n');

    expect(bundledGuardModelDir(checkout)).toBeNull();
    expect(bundledGuardModelDir(bundle)).toBe(join(root, 'opt', 'guard'));
  });

  it('names the data dir copy when no verified model exists, so status says where install puts it', () => {
    const dataDir = mkTemp();
    const bundled = join(mkTemp(), 'guard');
    mkdirSync(bundled);
    writeFileSync(join(bundled, 'guard-int8.onnx'), 'not the pinned model');

    expect(resolveDevGuardModelDir(dataDir, bundled)).toBe(join(dataDir, 'guard'));
    expect(resolveDevGuardModelDir(dataDir, null)).toBe(join(dataDir, 'guard'));
  });
});

const shippedModelDir = process.env.KEYFLAP_GUARD_MODEL_DIR ?? '';
const hasShippedModel =
  shippedModelDir.length > 0 && existsSync(join(shippedModelDir, 'guard-int8.onnx'));

function copyModel(from: string, to: string): void {
  mkdirSync(to, { recursive: true });
  for (const f of readdirSync(from)) copyFileSync(join(from, f), join(to, f));
}

const noNetwork: typeof fetch = async () => {
  throw new Error('the release already carries the model: nothing may be downloaded');
};

describe.runIf(hasShippedModel)(
  'guard CLI with the model a release ships (real KEYF-33 bundle)',
  () => {
    it('dev: status, enable, install and the daemon use the shipped model in place; install is a verified no-op that copies nothing', async () => {
      const dataDir = mkTemp();
      const bundled = join(mkTemp(), 'guard');
      copyModel(shippedModelDir, bundled);

      const status = guardStatus({ dataDir, json: true, bundledDir: bundled }, () => {});
      expect(status.verified).toBe(true);
      expect(status.modelDir).toBe(bundled);
      const withoutBundle = guardStatus({ dataDir, json: true, bundledDir: null }, () => {});
      expect(withoutBundle.verified).toBe(false);
      expect(withoutBundle.modelDir).toBe(join(dataDir, 'guard'));

      guardEnable({ dataDir, mode: 'audit', bundledDir: bundled }, () => {});
      expect(readDevGuardConfig(dataDir)).toEqual({ mode: 'audit', modelDir: bundled });

      let out = '';
      await guardInstall({ dataDir, bundledDir: bundled, fetchImpl: noNetwork }, (t) => {
        out += t;
      });
      expect(out).toContain(`already installed and SHA-256 verified in ${bundled}`);
      expect(existsSync(join(dataDir, 'guard'))).toBe(false);

      expect(devIntentGuard(dataDir, { mode: 'enforce' }, bundled)).toEqual({
        mode: 'enforce',
        modelDir: bundled,
      });
      expect(devIntentGuard(dataDir, { mode: 'off' }, bundled)).toBeUndefined();
      expect(devIntentGuard(dataDir, { mode: 'audit', modelDir: '/x' }, bundled)).toEqual({
        mode: 'audit',
        modelDir: '/x',
      });
    });

    it('dev: a damaged shipped model is not used and install fails closed without a source', async () => {
      const dataDir = mkTemp();
      const bundled = join(mkTemp(), 'guard');
      copyModel(shippedModelDir, bundled);
      writeFileSync(join(bundled, 'tokenizer.json'), 'tampered');
      const refuse: typeof fetch = async () => new Response('no', { status: 404 });

      expect(guardStatus({ dataDir, json: true, bundledDir: bundled }, () => {}).verified).toBe(
        false,
      );
      expect(() => guardEnable({ dataDir, mode: 'audit', bundledDir: bundled }, () => {})).toThrow(
        /not ready/,
      );
      await expect(
        guardInstall({ dataDir, bundledDir: bundled, fetchImpl: refuse }, () => {}),
      ).rejects.toThrow();
      expect(existsSync(join(dataDir, 'guard', 'guard-int8.onnx'))).toBe(false);
    });

    it('dev: an explicit --model-dir is never skipped as already installed', async () => {
      const dataDir = mkTemp();
      await guardInstall({ dataDir, modelDir: shippedModelDir, bundledDir: null }, () => {});
      const bad = mkTemp();
      copyModel(shippedModelDir, bad);
      writeFileSync(join(bad, 'guard-config.json'), 'tampered');

      await expect(
        guardInstall({ dataDir, modelDir: bad, bundledDir: null }, () => {}),
      ).rejects.toThrow(/size mismatch|SHA-256/);
      expect(guardStatus({ dataDir, json: true, bundledDir: null }, () => {}).verified).toBe(true);
    });

    it('service: install is a verified no-op when the installer already placed the model', async () => {
      const dir = mkTemp();
      copyModel(shippedModelDir, join(dir, 'guard'));
      const paths: ServicePaths = { ...LINUX_SERVICE_PATHS, prefix: dir };
      const rootSys: System = { ...realSystem(), uid: 0, gid: 0 };
      let out = '';
      await serviceGuardInstall({ paths, sys: rootSys, fetchImpl: noNetwork }, (t) => {
        out += t;
      });
      expect(out).toContain('already installed');

      writeFileSync(join(dir, 'guard', 'tokenizer.json'), 'tampered');
      const refuse: typeof fetch = async () => new Response('no', { status: 404 });
      await expect(
        serviceGuardInstall({ paths, sys: rootSys, fetchImpl: refuse }, () => {}),
      ).rejects.toThrow();
    });
  },
);
