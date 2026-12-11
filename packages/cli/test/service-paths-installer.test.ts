import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { LINUX_SERVICE_PATHS as SERVICE_PATHS } from '../src/service/paths.ts';

const LINUX = join(import.meta.dirname, '..', '..', 'install', 'linux');
const read = (...parts: string[]) => readFileSync(join(LINUX, ...parts), 'utf8');

const installSh = read('install.sh');
const assignedPaths = [...installSh.matchAll(/^([a-z_]+)=(\/[^\s"']+)$/gm)];
const installShExpanded = assignedPaths
  .reduce((text, [, name, value]) => text.replaceAll(`$${name}`, value as string), installSh)
  .replaceAll('"', '');
const wrapper = read('keyflap-wrapper.sh');
const tmpfiles = read('tmpfiles.conf');
const unitFiles = readdirSync(join(LINUX, 'units'));

function setting(unit: string, key: string): string[] {
  return read('units', unit)
    .split('\n')
    .filter((l) => l.startsWith(`${key}=`))
    .map((l) => l.slice(key.length + 1));
}

const listened = unitFiles
  .filter((u) => u.endsWith('.socket'))
  .flatMap((u) => setting(u, 'ListenStream'))
  .filter((p) => p.startsWith('/'));

const tmpfilesDirs = tmpfiles
  .split('\n')
  .filter((l) => l.startsWith('d '))
  .map((l) => l.split(/\s+/)[1]);

const SOCKETS = [
  'intentSocket',
  'adminSocket',
  'signerSocket',
  'signerAdminSocket',
  'approverApiSocket',
] as const;

describe('SERVICE_PATHS names exactly what packages/install/linux creates', () => {
  it('every service socket path is a ListenStream= of a socket unit, and no unit listens elsewhere', () => {
    const wanted = SOCKETS.map((k) => SERVICE_PATHS[k]);
    expect(listened.toSorted()).toEqual(wanted.toSorted());
  });

  it('the directory of every service socket is created by tmpfiles.d', () => {
    for (const k of SOCKETS) expect(tmpfilesDirs, k).toContain(dirname(SERVICE_PATHS[k]));
  });

  it('the installer creates the code prefix and the data directories', () => {
    const created = installShExpanded
      .split('\n')
      .filter((l) => l.startsWith('install -d '))
      .flatMap((l) => l.split(/\s+/));
    for (const k of ['prefix', 'coreData', 'signerData', 'hookDir'] as const) {
      expect(created, k).toContain(SERVICE_PATHS[k]);
    }
  });

  it('the installer writes the host token where the hook reads it', () => {
    expect(SERVICE_PATHS.hostToken).toBe(join(SERVICE_PATHS.hookDir, 'host-token'));
    expect(installShExpanded).toContain(`>${SERVICE_PATHS.hostToken}`);
  });

  it('each service reads the config file the installer writes for it', () => {
    const chmodLine = installSh.split('\n').find((l) => l.startsWith('chmod 0644 /etc/keyflap/'));
    for (const [unit, key] of [
      ['keyflap-core.service', 'coreConfig'],
      ['keyflap-signer.service', 'signerConfig'],
      ['keyflap-approver.service', 'approverConfig'],
    ] as const) {
      expect(setting(unit, 'ExecStart').join('\n'), unit).toMatch(
        new RegExp(` --config ${SERVICE_PATHS[key].replaceAll('/', '\\/')}$`),
      );
      expect(chmodLine, key).toContain(SERVICE_PATHS[key]);
    }
  });

  it('the wrapper is installed where the CLI says, and runs code under the prefix with a clean environment', () => {
    expect(installSh).toContain(`"$here/keyflap-wrapper.sh" ${SERVICE_PATHS.wrapper}`);
    execFileSync('sh', ['-n', join(LINUX, 'keyflap-wrapper.sh')], { stdio: 'pipe' });
    expect(wrapper).toMatch(/^exec \/usr\/bin\/env -i \\$/m);
    expect(wrapper).toContain('KEYFLAP_MODE=service');
    expect(wrapper).toMatch(
      new RegExp(
        `^  ${SERVICE_PATHS.prefix}/node/bin/node .* ${SERVICE_PATHS.prefix}/app/packages/cli/src/main\\.ts "\\$@"$`,
        'm',
      ),
    );
    expect(wrapper.replace(/^#.*$/gm, '')).not.toMatch(/\bHOME\b/);

    const dir = mkdtempSync(join(tmpdir(), 'kf-linux-wrap-'));
    try {
      const stubScript = join(dir, 'main.mjs');
      writeFileSync(stubScript, 'process.stdout.write(JSON.stringify(process.env));\n');
      const testWrapper = join(dir, 'wrapper.sh');
      writeFileSync(
        testWrapper,
        wrapper
          .replace(`${SERVICE_PATHS.prefix}/node/bin/node`, process.execPath)
          .replace(`${SERVICE_PATHS.prefix}/app/packages/cli/src/main.ts`, stubScript),
        { mode: 0o755 },
      );
      const r = spawnSync('/bin/sh', [testWrapper, 'status'], {
        env: {
          PATH: '/tmp/attacker-bin:/usr/bin',
          HOME: '/tmp/attacker-home',
          NODE_OPTIONS: '--require=/tmp/evil.js',
          KEYFLAP_GUARD_MODEL_URL: 'https://evil.example/guard',
          SUDO_USER: 'alice',
          SUDO_UID: '1000',
          TERM: 'xterm-256color',
        },
        encoding: 'utf8',
      });
      expect(r.status, r.stderr).toBe(0);
      const got = JSON.parse(r.stdout) as Record<string, string>;
      if (process.platform === 'darwin') delete got.__CF_USER_TEXT_ENCODING;
      expect(got).toEqual({
        KEYFLAP_MODE: 'service',
        PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
        SUDO_UID: '1000',
        SUDO_USER: 'alice',
        TERM: 'xterm-256color',
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
