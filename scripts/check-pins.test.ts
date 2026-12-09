import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { checkPins } from './check-pins.ts';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

const tempDirs: string[] = [];
afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

interface FixturePins {
  shimPlaywright?: string;
  runtimeChromium?: string;
  corePlaywright?: string;
  testRpPlaywrightCore?: string;
  containerfileTag?: string;
  isolationContainerRevision?: string;
  isolationLinuxRevision?: string;
  isolationDarwinRevision?: string;
  isolationSiblingRevision?: string;
  guardPinsSha?: string;
  guardPinsBytes?: string;
  guardPinsUrl?: string;
}

const GUARD_FIXTURE = {
  url: 'https://example.invalid/releases/download/guard-model-v1',
  files: [
    { filename: 'guard-int8.onnx', sha256: 'a'.repeat(64), bytes: '17265947' },
    { filename: 'tokenizer.json', sha256: 'b'.repeat(64), bytes: '3583326' },
    { filename: 'guard-config.json', sha256: 'c'.repeat(64), bytes: '1759' },
  ],
};

function writeFixtureFile(root: string, relPath: string, content: string): void {
  const fullPath = join(root, relPath);
  mkdirSync(dirname(fullPath), { recursive: true });
  writeFileSync(fullPath, content);
}

function makePinFixture(overrides: FixturePins = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'check-pins-'));
  tempDirs.push(root);

  const shimPlaywright = overrides.shimPlaywright ?? '1.99.0';
  const runtimeChromium = overrides.runtimeChromium ?? '9999';
  const corePlaywright = overrides.corePlaywright ?? shimPlaywright;
  const testRpPlaywrightCore = overrides.testRpPlaywrightCore ?? shimPlaywright;
  const containerfileTag = overrides.containerfileTag ?? `v${shimPlaywright}-noble`;
  const isolationContainerRevision = overrides.isolationContainerRevision ?? runtimeChromium;
  const isolationLinuxRevision = overrides.isolationLinuxRevision ?? runtimeChromium;
  const isolationDarwinRevision = overrides.isolationDarwinRevision ?? runtimeChromium;
  const isolationSiblingRevision = overrides.isolationSiblingRevision ?? runtimeChromium;

  const guardPins = GUARD_FIXTURE.files.map((f, i) => {
    const key = f.filename.replace(/[.-]/g, '_');
    const sha = i === 0 ? (overrides.guardPinsSha ?? f.sha256) : f.sha256;
    const bytes = i === 0 ? (overrides.guardPinsBytes ?? f.bytes) : f.bytes;
    return `GUARD_SHA256_${key}=${sha}\nGUARD_BYTES_${key}=${bytes}`;
  });
  writeFixtureFile(
    root,
    'packages/install/linux/runtime-pins.sh',
    [
      '# CHROMIUM_REVISION comment should be ignored',
      'NODE_VERSION=22.23.5',
      `CHROMIUM_REVISION=${runtimeChromium}`,
      `GUARD_MODEL_BASE_URL=${overrides.guardPinsUrl ?? GUARD_FIXTURE.url}`,
      `GUARD_MODEL_FILES='${GUARD_FIXTURE.files.map((f) => f.filename).join(' ')}'`,
      ...guardPins,
      '',
    ].join('\n'),
  );
  writeFixtureFile(
    root,
    'packages/core/src/guard-contract.ts',
    [
      `export const GUARD_MODEL_BASE_URL =\n  '${GUARD_FIXTURE.url}';`,
      'export const GUARD_MODEL_FILES = [',
      ...GUARD_FIXTURE.files.map(
        (f) =>
          `  {\n    filename: '${f.filename}',\n    sha256: '${f.sha256}',\n    bytes: ${Number(f.bytes).toLocaleString('en-US').replaceAll(',', '_')},\n  },`,
      ),
      '] as const;',
      '',
    ].join('\n'),
  );
  writeFixtureFile(
    root,
    'packages/shim/package.json',
    JSON.stringify({
      name: '@aab/shim',
      dependencies: { playwright: shimPlaywright },
    }),
  );
  writeFixtureFile(
    root,
    'packages/core/package.json',
    JSON.stringify({
      name: '@aab/core',
      dependencies: { playwright: corePlaywright },
    }),
  );
  writeFixtureFile(
    root,
    'packages/test-rp/package.json',
    JSON.stringify({
      name: '@aab/test-rp',
      devDependencies: { 'playwright-core': testRpPlaywrightCore },
    }),
  );
  writeFixtureFile(
    root,
    'demo/Containerfile',
    `FROM mcr.microsoft.com/playwright:${containerfileTag}@sha256:0123456789abcdef\nENV NODE_ENV=production\n`,
  );
  writeFixtureFile(
    root,
    'packages/isolation/test/container.ts',
    [
      `export const CHROMIUM_REVISION = '${isolationContainerRevision}';`,
      'export const BROWSER_DIR = `chromium-$' + '{CHROMIUM_REVISION}`;',
    ].join('\n'),
  );
  writeFixtureFile(
    root,
    'packages/isolation/test/platform.ts',
    [
      `const LINUX_CHROME = '/opt/keyflap/browsers/chromium-${isolationLinuxRevision}/chrome-linux64/chrome';`,
      `const DARWIN_CHROME = '/opt/keyflap/browsers/chromium-${isolationDarwinRevision}/chrome-mac-arm64/Google Chrome for Testing.app';`,
    ].join('\n'),
  );
  writeFixtureFile(
    root,
    'packages/isolation/test/setup-darwin.ts',
    `const CACHE = 'Library/Caches/ms-playwright/chromium-${isolationSiblingRevision}';\n`,
  );

  return root;
}

describe('check-pins', () => {
  it('passes on the real repository', () => {
    const result = checkPins(REPO_ROOT);
    expect(result.ok).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.playwrightVersion).toMatch(/^\d+\.\d+\.\d+$/);
    expect(result.chromiumRevision).toMatch(/^\d+$/);
  });

  it('passes on a fixture where all pins match', () => {
    const root = makePinFixture();
    expect(checkPins(root)).toEqual({
      ok: true,
      errors: [],
      playwrightVersion: '1.99.0',
      chromiumRevision: '9999',
    });
  });

  it('reports mismatches across package manifests, Containerfile, and isolation files', () => {
    const root = makePinFixture({
      corePlaywright: '1.98.0',
      testRpPlaywrightCore: '^1.99.0',
      containerfileTag: 'v1.98.0-noble',
      isolationContainerRevision: '8888',
      isolationDarwinRevision: '8888',
      isolationSiblingRevision: '7777',
    });

    const result = checkPins(root);
    expect(result.ok).toBe(false);
    expect(result.playwrightVersion).toBe('1.99.0');
    expect(result.chromiumRevision).toBe('9999');
    expect(result.errors).toEqual([
      'packages/core/package.json: dependencies.playwright is "1.98.0", expected "1.99.0"',
      'packages/test-rp/package.json: devDependencies.playwright-core is "^1.99.0", expected "1.99.0"',
      'demo/Containerfile: playwright image tag is v1.98.0-noble, expected v1.99.0-noble',
      'packages/isolation/test/container.ts: CHROMIUM_REVISION is 8888, expected 9999',
      'packages/isolation/test/platform.ts: found chromium-8888, expected chromium-9999',
      'packages/isolation/test/setup-darwin.ts: found chromium-7777, expected chromium-9999',
    ]);
  });

  it('reports guard model pins in runtime-pins.sh that differ from guard-contract.ts', () => {
    const root = makePinFixture({
      guardPinsSha: 'd'.repeat(64),
      guardPinsBytes: '17265948',
      guardPinsUrl: 'https://example.invalid/releases/download/guard-model-v2',
    });

    expect(checkPins(root).errors).toEqual([
      `packages/install/linux/runtime-pins.sh: GUARD_MODEL_BASE_URL is https://example.invalid/releases/download/guard-model-v2, expected ${GUARD_FIXTURE.url}`,
      `packages/install/linux/runtime-pins.sh: GUARD_SHA256_guard_int8_onnx is ${'d'.repeat(64)}, expected ${'a'.repeat(64)}`,
      'packages/install/linux/runtime-pins.sh: GUARD_BYTES_guard_int8_onnx is 17265948, expected 17265947',
    ]);
  });

  it('reports missing source or target pin files', () => {
    const emptyRoot = mkdtempSync(join(tmpdir(), 'check-pins-empty-'));
    tempDirs.push(emptyRoot);

    const result = checkPins(emptyRoot);
    expect(result.ok).toBe(false);
    expect(result.playwrightVersion).toBe('');
    expect(result.chromiumRevision).toBe('');
    expect(result.errors).toEqual([
      'missing packages/install/linux/runtime-pins.sh',
      'missing packages/shim/package.json',
    ]);
  });

  it('exits 0 on stdout for matching pins and exits 1 on stderr for mismatched pins', () => {
    const okRoot = makePinFixture();
    const okOut = execFileSync('node', ['scripts/check-pins.ts', okRoot], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(okOut).toContain('pins ok: playwright 1.99.0, chromium 9999');

    const badRoot = makePinFixture({ isolationContainerRevision: '7777' });
    const badRun = spawnSync('node', ['scripts/check-pins.ts', badRoot], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(badRun.status).toBe(1);
    expect(badRun.stdout).toBe('');
    expect(badRun.stderr).toContain('pin mismatch:');
    expect(badRun.stderr).toContain(
      'packages/isolation/test/container.ts: CHROMIUM_REVISION is 7777, expected 9999',
    );
  });
});
