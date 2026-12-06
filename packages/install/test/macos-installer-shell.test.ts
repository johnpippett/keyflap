import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const MACOS = join(import.meta.dirname, '..', 'macos');
const LINUX = join(import.meta.dirname, '..', 'linux');
const SCRIPTS = ['install.sh', 'uninstall.sh', 'install-simple.sh', 'uninstall-simple.sh'].map(
  (f) => join(MACOS, f),
);
const SOURCED = [
  join(LINUX, 'runtime-pins.sh'),
  join(LINUX, 'progress.sh'),
  join(LINUX, 'browser.sh'),
];

const code = (text: string) =>
  text
    .split('\n')
    .filter((l) => !/^\s*#/.test(l))
    .join('\n');

const BASH4_ONLY: [string, RegExp][] = [
  ['declare -A (associative arrays)', /declare -A/],
  ['associative-array key expansion', /\$\{![a-z_]+\[@\]\}/],
  ['mapfile/readarray', /\b(mapfile|readarray)\b/],
  ['[[ -v', /\[\[ -v /],
  ['|& pipe', /\|&/],
  [';;& / ;& case fallthrough', /;;&|;&(?!&)/],
  ['&>> redirect', /&>>/],
  ['local -n (namerefs)', /local -n /],
  ['case-changing expansions', /\$\{[a-z_]+(,,|\^\^)\}/],
  ['arr+=(…) (empty arrays break set -u in bash 3.2; index assignment is used instead)', /\+=\(/],
];

const GNU_ONLY: [string, RegExp][] = [
  ['stat -c (BSD stat is -f)', /\bstat -c\b/],
  ['sha256sum (shasum -a 256 on macOS)', /\bsha256sum\b/],
  ['runuser (sudo -u on macOS)', /\brunuser\b/],
  ['cp --no-preserve', /--no-preserve/],
  ['install -D', /\binstall -D\b/],
  ['find -perm /mode', /-perm \//],
  ['chown root:root (gid 0 is wheel on macOS)', /root:root/],
  ['systemd', /systemd|systemctl/],
];

describe('the macOS installer scripts stay inside bash 3.2 and BSD userland', () => {
  for (const script of [...SCRIPTS, ...SOURCED]) {
    const name = script.split('/').slice(-2).join('/');
    const text = code(readFileSync(script, 'utf8'));

    it(`${name} parses`, () => {
      execFileSync('bash', ['-n', script], { stdio: 'pipe' });
    });

    it(`${name} uses no bash 4 construct`, () => {
      for (const [what, re] of BASH4_ONLY) expect(text, what).not.toMatch(re);
    });

    it(`${name} uses no GNU-only command`, () => {
      for (const [what, re] of GNU_ONLY) expect(text, what).not.toMatch(re);
    });
  }

  it('sources the three shared installer helpers from canonical paths in a source tree', () => {
    const install = readFileSync(join(MACOS, 'install.sh'), 'utf8');
    const load = install.slice(install.indexOf('linux_dir='), install.indexOf('cft_hash_check()'));
    const hash = execFileSync(
      'bash',
      [
        '-euc',
        `here=$1
       not_root_only() { if [[ $(readlink -f "$1") != "$1" ]]; then echo noncanonical; fi; }
       die() { echo "$1" >&2; exit 1; }
       ${load}
       declare -F progress_init >/dev/null
       declare -F browser_is_current >/dev/null
       node_sha256 darwin arm64`,
        'helpers',
        realpathSync(MACOS),
      ],
      { encoding: 'utf8' },
    ).trim();
    const expected = execFileSync(
      'bash',
      ['-ec', 'source "$1"; node_sha256 darwin arm64', 'pins', join(LINUX, 'runtime-pins.sh')],
      { encoding: 'utf8' },
    ).trim();
    expect(hash).toEqual(expected);
  });

  it('never reads the header of a missing or refused launcher', () => {
    const installer = join(MACOS, 'install.sh');
    const install = readFileSync(installer, 'utf8');
    const check = install.slice(
      install.indexOf('if [[ -z $launcher &&'),
      install.indexOf('# Node: --node-dir'),
    );
    const inspect = (path: string) =>
      spawnSync(
        'bash',
        [
          '-ec',
          `launcher=$1; here=$2
       problem() { printf '%s\\n' "$1"; }
       not_root_only() { printf '%s\\n' 'refused by trust check'; }
       head() { echo 'unexpected header read' >&2; }
       ${check}`,
          'launcher',
          path,
          MACOS,
        ],
        { encoding: 'utf8' },
      );
    const missing = inspect('');
    expect(missing.status).toBe(0);
    expect(missing.stderr).toBe('');
    expect(missing.stdout.trim()).toMatch(/^no keyflap-launch:[^\n]+$/);
    const refused = inspect(installer);
    expect(refused.status).toBe(0);
    expect(refused.stderr).toBe('');
    expect(refused.stdout.trim()).toMatch(/^--launcher [^\n]+refused by trust check[^\n]*$/);
  });

  it('the wrapper is POSIX sh and passes only what the CLI needs', () => {
    const wrapper = join(MACOS, 'keyflap-wrapper.sh');
    execFileSync('sh', ['-n', wrapper], { stdio: 'pipe' });
    const text = readFileSync(wrapper, 'utf8');
    expect(text).toMatch(/^#!\/bin\/sh$/m);
    const passed = [...text.matchAll(/\b([A-Z_]+)=/g)].map((m) => m[1]);
    expect(new Set(passed)).toEqual(
      new Set(['KEYFLAP_MODE', 'PATH', 'SUDO_UID', 'SUDO_GID', 'SUDO_USER', 'TERM', 'LANG']),
    );
  });

  it('the plists are the templates install.sh fills in, and each placeholder has a sed line', () => {
    const install = readFileSync(SCRIPTS[0] as string, 'utf8');
    for (const f of ['com.keyflap.signer', 'com.keyflap.core', 'com.keyflap.approver']) {
      const xml = readFileSync(join(MACOS, 'launchd', `${f}.plist`), 'utf8');
      for (const m of xml.matchAll(/@([A-Z_]+)@/g)) {
        expect(install, `${f}: ${m[0]}`).toContain(`s|${m[0]}|`);
      }
    }
  });
});
