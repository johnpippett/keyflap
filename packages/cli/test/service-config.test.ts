import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildServiceConfigs,
  ConfigError,
  type InstallOptions,
  onePasswordServiceEnv,
  parseApproverFrontConfig,
  parseCoreConfig,
  protonPassServiceEnv,
} from '../src/service/config.ts';
import { installConfig } from '../src/service/install-config.ts';
import {
  DARWIN_SERVICE_PATHS,
  isServiceMode,
  LINUX_SERVICE_PATHS,
  SERVICE_PATHS,
  servicePaths,
} from '../src/service/paths.ts';
import { xauthorityEntry } from '../src/service/xvfb.ts';
import { MACOS_APP_CLI } from '../src/setup/tailscale.ts';
import { tmpDir } from './helpers.ts';

const base = { approverOrigin: 'https://box.tail1.ts.net', tls: false, highRisk: [] };
const buildLinux = (o: InstallOptions) => buildServiceConfigs(o, LINUX_SERVICE_PATHS, 'linux');
const parseLinux = (text: string) => parseCoreConfig(text, 'linux');

const SYSTEM_TOOL_CANDIDATES = [
  '/usr/bin/env',
  '/usr/bin/bash',
  '/usr/bin/tar',
  '/usr/bin/git',
  '/usr/bin/ssh',
  '/usr/bin/perl',
];

function systemTool(): string {
  const rootOnly = (path: string) => {
    try {
      const st = lstatSync(path);
      return st.uid === 0 && (st.mode & 0o022) === 0 && (st.isFile() || st.isDirectory());
    } catch {
      return false;
    }
  };
  const found = SYSTEM_TOOL_CANDIDATES.find(
    (path) =>
      lstatSync(path, { throwIfNoEntry: false })?.isFile() === true &&
      rootOnly(path) &&
      rootOnly(dirname(path)) &&
      rootOnly(dirname(dirname(path))),
  );
  if (!found) {
    throw new Error(
      `no root-owned regular file among ${SYSTEM_TOOL_CANDIDATES.join(', ')} to stand in for a system tool`,
    );
  }
  return found;
}

describe('service config', () => {
  it('builds the core, signer and approver front configs from installer options', () => {
    const { core, signer, approver } = buildLinux({
      ...base,
      highRisk: ['Bank.Example'],
    });
    expect(core).toEqual({
      dataDir: '/var/lib/keyflap/core',
      signerSocket: '/run/keyflap-signer/signer.sock',
      intentSocket: '/run/keyflap/intent.sock',
      adminSocket: '/run/keyflap/admin.sock',
      mcp: { host: '127.0.0.1', port: 8765 },
      approver: {
        origin: 'https://box.tail1.ts.net',
        listen: { host: '127.0.0.1', port: 8766 },
        tls: false,
        front: { socket: '/run/keyflap-approver/api.sock' },
      },
      highRisk: ['bank.example'],
      passwordSource: null,
      browser: { mode: 'headless', persist: true },
    });
    expect(signer).toEqual({
      approverAddress: { origin: 'https://box.tail1.ts.net', target: 'http://127.0.0.1:8766' },
      storePath: '/var/lib/keyflap/signer/keys.enc.json',
      highRiskDomains: ['bank.example'],
    });
    expect(parseLinux(JSON.stringify(core))).toEqual(core);
    expect(approver).toEqual({
      origin: 'https://box.tail1.ts.net',
      listen: { host: '127.0.0.1', port: 8766 },
      tls: false,
      upstream: '/run/keyflap-approver/api.sock',
    });
    expect(parseApproverFrontConfig(JSON.stringify(approver))).toEqual(approver);
  });

  it('TLS belongs to the approver front: the core never gets it next to the front', () => {
    const { core, approver } = buildLinux({ ...base, tls: true });
    expect(approver.tls).toBe(true);
    expect(core.approver.tls).toBe(false);
    const both = { ...core, approver: { ...core.approver, tls: true } };
    expect(() => parseLinux(JSON.stringify(both))).toThrow(/front/);
    expect(() =>
      parseApproverFrontConfig(JSON.stringify({ ...approver, upstream: 'relative.sock' })),
    ).toThrow(ConfigError);
    expect(() => parseApproverFrontConfig(JSON.stringify({ ...approver, extra: 1 }))).toThrow(
      ConfigError,
    );
  });

  it('Proton Pass runs inside the signer with its own session and the file key provider', () => {
    const { core, signer } = buildLinux({
      ...base,
      protonPassBin: '/opt/keyflap/bin/pass-cli',
      protonPassVault: 'Agent',
    });
    expect(core.passwordSource).toEqual({ kind: 'proton-pass' });
    expect(signer.sources).toEqual({
      protonPass: {
        bin: '/opt/keyflap/bin/pass-cli',
        vault: 'Agent',
        env: {
          HOME: '/var/lib/keyflap/signer',
          PROTON_PASS_SESSION_DIR: '/var/lib/keyflap/signer/proton-pass',
          PROTON_PASS_KEY_PROVIDER: 'fs',
        },
      },
    });
    expect(protonPassServiceEnv()).not.toHaveProperty('PROTON_PASS_PERSONAL_ACCESS_TOKEN');
    expect(() => buildLinux({ ...base, protonPassVault: 'Agent' })).toThrow(ConfigError);
  });

  it('1Password runs inside the signer; the token is never in a config file', () => {
    const { core, signer } = buildLinux({
      ...base,
      onePasswordBin: '/opt/keyflap/bin/op',
      onePasswordVault: 'Agent',
    });
    expect(core.passwordSource).toEqual({ kind: '1password' });
    expect(parseLinux(JSON.stringify(core)).passwordSource).toEqual({ kind: '1password' });
    expect(signer.sources).toEqual({
      onePassword: {
        bin: '/opt/keyflap/bin/op',
        vault: 'Agent',
        env: { HOME: '/var/lib/keyflap/signer' },
      },
    });
    expect(JSON.stringify(signer)).not.toContain('OP_SERVICE_ACCOUNT_TOKEN');
    expect(onePasswordServiceEnv(LINUX_SERVICE_PATHS)).toEqual({ HOME: '/var/lib/keyflap/signer' });
    expect(() => buildLinux({ ...base, onePasswordVault: 'Agent' })).toThrow(ConfigError);
    expect(() => buildLinux({ ...base, onePasswordBin: 'op' })).toThrow(ConfigError);
    expect(() =>
      buildLinux({
        ...base,
        onePasswordBin: '/opt/keyflap/bin/op',
        protonPassBin: '/opt/keyflap/bin/pass-cli',
      }),
    ).toThrow(/one password source/);
  });

  it('headed on a private Xvfb display when asked', () => {
    const { core } = buildLinux({ ...base, xvfbBin: '/usr/bin/Xvfb' });
    expect(core.browser).toEqual({
      mode: 'xvfb',
      xvfbBin: '/usr/bin/Xvfb',
      display: 99,
      persist: true,
    });
    expect(parseLinux(JSON.stringify(core)).browser).toEqual(core.browser);
    expect(() => buildLinux({ ...base, xvfbBin: 'Xvfb' })).toThrow(/absolute/);
  });

  it('on macOS the service browser is the full Chromium in new headless mode; Xvfb is refused', () => {
    const { core } = buildServiceConfigs(base, DARWIN_SERVICE_PATHS, 'darwin');
    expect(core.browser).toEqual({ mode: 'headless', channel: 'chromium', persist: true });
    expect(core.dataDir).toBe('/Library/Keyflap/data/core');
    expect(core.signerSocket).toBe('/Library/Keyflap/run/signer/signer.sock');
    expect(parseCoreConfig(JSON.stringify(core), 'darwin')).toEqual(core);
    expect(parseCoreConfig(JSON.stringify(core), 'linux').browser).toEqual(core.browser);
    expect(() =>
      buildServiceConfigs(
        { ...base, xvfbBin: '/opt/X11/bin/Xvfb' },
        DARWIN_SERVICE_PATHS,
        'darwin',
      ),
    ).toThrow(/--xvfb is Linux-only/);
    const linuxXvfb = buildLinux({ ...base, xvfbBin: '/usr/bin/Xvfb' }).core;
    expect(() => parseCoreConfig(JSON.stringify(linuxXvfb), 'darwin')).toThrow(
      /browser\.mode xvfb is Linux-only/,
    );
    expect(parseCoreConfig(JSON.stringify(linuxXvfb), 'linux').browser).toEqual(linuxXvfb.browser);
    expect(() =>
      parseCoreConfig(
        JSON.stringify({ ...core, browser: { mode: 'headless', channel: 'chrome' } }),
        'darwin',
      ),
    ).toThrow(/browser\.channel must be chromium/);
    expect(buildLinux(base).core.browser).toEqual({ mode: 'headless', persist: true });
  });

  it('browser.persist: on by default, off with --ephemeral-browser, and checked', () => {
    const { core } = buildLinux({ ...base, ephemeralBrowser: true });
    expect(core.browser).toEqual({ mode: 'headless', persist: false });
    expect(parseLinux(JSON.stringify(core)).browser.persist).toBe(false);
    const legacy = { ...core, browser: { mode: 'headless' } };
    expect(parseLinux(JSON.stringify(legacy)).browser.persist).toBe(true);
    const { browser: _omit, ...noBrowser } = core;
    expect(parseLinux(JSON.stringify(noBrowser)).browser).toEqual({
      mode: 'headless',
      persist: true,
    });
    const withEgress = {
      ...core,
      browser: {
        mode: 'headless',
        persist: true,
        allowLocalhost: ['rp.localhost'],
        blockPrivateNetworks: true,
      },
    };
    expect(parseLinux(JSON.stringify(withEgress)).browser).toEqual(withEgress.browser);
    expect(() =>
      parseLinux(
        JSON.stringify({
          ...core,
          browser: { mode: 'headless', allowLocalhost: ['not-local.example'] },
        }),
      ),
    ).toThrow(/browser\.allowLocalhost/);
    expect(() =>
      parseLinux(
        JSON.stringify({
          ...core,
          browser: { mode: 'headless', allowLocalhost: ['BAD HOST'] },
        }),
      ),
    ).toThrow(/browser\.allowLocalhost/);
    expect(() =>
      parseLinux(JSON.stringify({ ...core, browser: { mode: 'headless', persist: 'no' } })),
    ).toThrow(/persist must be true or false/);
  });

  it('defaultPolicy: omitted by default, deny with --default-deny, and validated', () => {
    expect(buildLinux(base).core.defaultPolicy).toBeUndefined();
    const { core } = buildLinux({ ...base, defaultDeny: true });
    expect(core.defaultPolicy).toBe('deny');
    expect(parseLinux(JSON.stringify(core)).defaultPolicy).toBe('deny');
    expect(parseLinux(JSON.stringify({ ...core, defaultPolicy: 'ask' })).defaultPolicy).toBe('ask');
    for (const bad of ['allow', true, 1, '']) {
      expect(() => parseLinux(JSON.stringify({ ...core, defaultPolicy: bad }))).toThrow(
        /defaultPolicy must be ask or deny/,
      );
    }
    const dir = tmpDir();
    installConfig([
      '--out-dir',
      dir,
      '--approver-origin',
      'https://box.tail1.ts.net',
      '--default-deny',
    ]);
    expect(JSON.parse(readFileSync(join(dir, 'core.json'), 'utf8')).defaultPolicy).toBe('deny');
  });

  it('APNs for the iOS app: ids in the config, the key only as a credential', () => {
    const apns = {
      keyId: 'ABCDE12345',
      teamId: 'TEAM123456',
      bundleId: 'me.example.Keyflap',
      sandbox: true,
      generic: false,
    };
    const { core } = buildLinux({ ...base, apns });
    expect(core.approver.apns).toEqual(apns);
    expect(parseLinux(JSON.stringify(core)).approver.apns).toEqual(apns);
    expect(JSON.stringify(core)).not.toMatch(/PRIVATE KEY|\.p8/);
    for (const bad of [
      { ...apns, keyId: 'short' },
      { ...apns, teamId: 'lowercase1' },
      { ...apns, bundleId: 'nodots' },
      { ...apns, sandbox: 'yes' },
      { ...apns, keyFile: '/etc/keyflap/AuthKey.p8' },
    ]) {
      expect(() =>
        parseLinux(JSON.stringify({ ...core, approver: { ...core.approver, apns: bad } })),
      ).toThrow(ConfigError);
    }
  });

  it('refuses a core config without a phone approver (D5), unknown keys, or MCP off loopback', () => {
    const { core } = buildLinux(base);
    const without = { ...core } as Record<string, unknown>;
    delete without.approver;
    expect(() => parseLinux(JSON.stringify(without))).toThrow(/phone approver/);
    expect(() => parseLinux(JSON.stringify({ ...core, trustedApproverKeys: {} }))).toThrow(
      /unknown key "trustedApproverKeys"/,
    );
    expect(() =>
      parseLinux(JSON.stringify({ ...core, mcp: { host: '0.0.0.0', port: 8765 } })),
    ).toThrow(/127\.0\.0\.1/);
    expect(() =>
      parseLinux(
        JSON.stringify({ ...core, approver: { ...core.approver, origin: 'http://example.com' } }),
      ),
    ).toThrow(ConfigError);
    expect(() =>
      parseLinux(JSON.stringify({ ...core, browser: { mode: 'xvfb', xvfbBin: '/x' } })),
    ).toThrow(/display/);
    expect(() => parseLinux('not json')).toThrow(ConfigError);
  });

  it('install-config writes the three files, world-readable and owner-writable only', () => {
    const dir = tmpDir();
    installConfig(
      [
        '--out-dir',
        dir,
        '--approver-origin',
        'https://box.tail1.ts.net',
        '--high-risk',
        'bank.example',
        '--mcp-port',
        '9876',
      ],
      undefined,
      'linux',
    );
    for (const f of ['core.json', 'signer.json', 'approver.json']) {
      expect(statSync(join(dir, f)).mode & 0o777).toBe(0o644);
    }
    const front = parseApproverFrontConfig(readFileSync(join(dir, 'approver.json'), 'utf8'));
    expect(front.upstream).toBe('/run/keyflap-approver/api.sock');
    const core = parseLinux(readFileSync(join(dir, 'core.json'), 'utf8'));
    expect(core.mcp.port).toBe(9876);
    expect(() => installConfig(['--out-dir', dir])).toThrow(/approver-origin is required/);
  });

  it('install-config refuses a pass-cli the signer would refuse, and pins the one it accepts', () => {
    const dir = tmpDir();
    const userCopy = join(dir, 'pass-cli');
    writeFileSync(userCopy, '#!/bin/sh\n', { mode: 0o755 });
    const args = ['--out-dir', dir, '--approver-origin', 'https://box.tail1.ts.net'];
    expect(() => installConfig([...args, '--proton-pass-bin', userCopy])).toThrow(
      /not in a system bin directory or \/opt\/keyflap\/tools\/pass-cli\/[\s\S]*fix: install pass-cli as root/,
    );
    expect(existsSync(join(dir, 'signer.json'))).toBe(false);
    const sys = systemTool();
    installConfig([...args, '--proton-pass-bin', sys]);
    const signer = JSON.parse(readFileSync(join(dir, 'signer.json'), 'utf8'));
    expect(signer.sources.protonPass.bin).toBe(sys);
    expect(signer.sources.protonPass.sha256).toBe(
      createHash('sha256').update(readFileSync(sys)).digest('hex'),
    );
  });

  it('the signer watches the approver address for a Tailscale name, or when a tailscale is given', () => {
    const tailnet = buildLinux({ ...base, approverListen: '127.0.0.1:8766' }).signer;
    expect(tailnet.approverAddress).toEqual({
      origin: 'https://box.tail1.ts.net',
      target: 'http://127.0.0.1:8766',
    });
    const local = { ...base, approverOrigin: 'https://approver.localhost:8766' };
    expect(buildLinux(local).signer.approverAddress).toBeUndefined();
    expect(
      buildLinux({ ...local, tailscaleBin: '/usr/bin/tailscale' }).signer.approverAddress,
    ).toEqual({
      origin: 'https://approver.localhost:8766',
      target: 'http://127.0.0.1:8766',
      tailscale: { via: 'cli', bin: '/usr/bin/tailscale' },
    });
    expect(() => buildLinux({ ...local, tailscaleBin: 'tailscale' })).toThrow(
      /--tailscale-bin must be an absolute path/,
    );
  });

  it('install-config refuses a tailscale the signer would, the Tailscale app CLI included, and pins none', () => {
    const dir = tmpDir();
    const userCopy = join(dir, 'tailscale');
    writeFileSync(userCopy, '#!/bin/sh\n', { mode: 0o755 });
    const args = ['--out-dir', dir, '--approver-origin', 'https://approver.localhost:8766'];
    expect(() => installConfig([...args, '--tailscale-bin', userCopy])).toThrow(
      /not in a system bin directory or \/opt\/keyflap\/tools\/tailscale\/[\s\S]*fix: install tailscale as root/,
    );
    expect(() => installConfig([...args, '--tailscale-bin', MACOS_APP_CLI])).toThrow(
      /not in a system bin directory or \/opt\/keyflap\/tools\/tailscale\//,
    );
    expect(existsSync(join(dir, 'signer.json'))).toBe(false);
    installConfig(args);
    expect(
      JSON.parse(readFileSync(join(dir, 'signer.json'), 'utf8')).approverAddress,
    ).toBeUndefined();
    const sys = systemTool();
    const dir2 = tmpDir();
    installConfig([
      '--out-dir',
      dir2,
      '--approver-origin',
      'https://box.tail1.ts.net',
      '--tailscale-bin',
      sys,
    ]);
    expect(JSON.parse(readFileSync(join(dir2, 'signer.json'), 'utf8')).approverAddress).toEqual({
      origin: 'https://box.tail1.ts.net',
      target: 'http://127.0.0.1:8766',
      tailscale: { via: 'cli', bin: sys },
    });
  });

  it('install-config reads the setting through the LocalAPI only from a root-only directory, never with a CLI too', () => {
    const dir = tmpDir();
    const args = ['--out-dir', dir, '--approver-origin', 'https://box.tail1.ts.net'];
    expect(() => installConfig([...args, '--tailscale-localapi', dir])).toThrow(
      /(not root|writable by)[\s\S]*fix: the signer reads Tailscale's setting only from a directory nobody but root can change/,
    );
    expect(() => installConfig([...args, '--tailscale-localapi', 'Library/Tailscale'])).toThrow(
      /Library\/Tailscale: not an absolute path/,
    );
    expect(existsSync(join(dir, 'signer.json'))).toBe(false);
    expect(() =>
      buildLinux({
        ...base,
        tailscaleBin: '/usr/bin/tailscale',
        tailscaleLocalApi: '/Library/Tailscale',
      }),
    ).toThrow(/--tailscale-bin and --tailscale-localapi: one or the other/);
    expect(
      buildLinux({ ...base, tailscaleLocalApi: '/Library/Tailscale' }).signer.approverAddress,
    ).toEqual({
      origin: 'https://box.tail1.ts.net',
      target: 'http://127.0.0.1:8766',
      tailscale: { via: 'localapi', dir: '/Library/Tailscale' },
    });
    const rootOnly = '/usr/share';
    const st = statSync(rootOnly);
    if (st.uid !== 0 || (st.mode & 0o022) !== 0) return;
    installConfig([...args, '--tailscale-localapi', rootOnly]);
    expect(JSON.parse(readFileSync(join(dir, 'signer.json'), 'utf8')).approverAddress).toEqual({
      origin: 'https://box.tail1.ts.net',
      target: 'http://127.0.0.1:8766',
      tailscale: { via: 'localapi', dir: rootOnly },
    });
  });

  it('install-config accepts a root-only LocalAPI Unix socket and refuses untrusted or duplicate readers', () => {
    const dir = tmpDir();
    const args = ['--out-dir', dir, '--approver-origin', 'https://box.tail1.ts.net'];
    expect(() =>
      installConfig([...args, '--tailscale-socket', join(dir, 'tailscaled.sock')]),
    ).toThrow(
      /(not root|writable by)[\s\S]*fix: the signer reads Tailscale's setting only from a root-owned socket/,
    );
    expect(() =>
      installConfig([...args, '--tailscale-socket', 'run/tailscale/tailscaled.sock']),
    ).toThrow(/run\/tailscale\/tailscaled\.sock: not an absolute path/);
    expect(existsSync(join(dir, 'signer.json'))).toBe(false);
    expect(() =>
      buildLinux({
        ...base,
        tailscaleBin: '/usr/bin/tailscale',
        tailscaleSocket: '/run/tailscale/tailscaled.sock',
      }),
    ).toThrow(/--tailscale-bin, --tailscale-localapi and --tailscale-socket: only one/);
    expect(
      buildLinux({ ...base, tailscaleSocket: '/run/tailscale/tailscaled.sock' }).signer
        .approverAddress,
    ).toEqual({
      origin: 'https://box.tail1.ts.net',
      target: 'http://127.0.0.1:8766',
      tailscale: { via: 'localapi', socket: '/run/tailscale/tailscaled.sock' },
    });
  });

  it('service mode is the installed wrapper, never a checkout run', () => {
    expect(isServiceMode({})).toBe(false);
    expect(isServiceMode({ KEYFLAP_MODE: 'service' })).toBe(true);
    expect(servicePaths('linux').adminSocket).toBe('/run/keyflap/admin.sock');
    expect(servicePaths('darwin').adminSocket).toBe('/Library/Keyflap/run/core/admin.sock');
    expect(SERVICE_PATHS).toBe(servicePaths(process.platform));
  });

  it('Xauthority entry: FamilyWild, display number, MIT-MAGIC-COOKIE-1', () => {
    const cookie = Buffer.alloc(16, 0xab);
    const e = xauthorityEntry(99, cookie);
    expect(e.readUInt16BE(0)).toBe(0xffff);
    expect(e.readUInt16BE(2)).toBe(0);
    expect(e.readUInt16BE(4)).toBe(2);
    expect(e.subarray(6, 8).toString()).toBe('99');
    expect(e.readUInt16BE(8)).toBe(18);
    expect(e.subarray(10, 28).toString()).toBe('MIT-MAGIC-COOKIE-1');
    expect(e.readUInt16BE(28)).toBe(16);
    expect(e.subarray(30)).toEqual(cookie);
  });
});
