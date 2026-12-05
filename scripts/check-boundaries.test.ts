import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { checkBoundaries } from './check-boundaries.ts';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

const tempDirs: string[] = [];
afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

interface FixtureOptions {
  signerManifest?: Record<string, unknown>;
  sourcesManifest?: Record<string, unknown>;
  webauthnOverride?: string;
}

function writeFixtureFile(root: string, relPath: string, content: string): void {
  const fullPath = join(root, relPath);
  mkdirSync(dirname(fullPath), { recursive: true });
  writeFileSync(fullPath, content);
}

function makeBoundaryFixture(options: FixtureOptions = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'check-boundaries-'));
  tempDirs.push(root);

  const signerManifest = options.signerManifest ?? {
    name: '@aab/signer',
    dependencies: {
      '@aab/sources': 'workspace:*',
    },
  };
  const sourcesManifest = options.sourcesManifest ?? {
    name: '@aab/sources',
    dependencies: {},
  };
  const webauthnOverride =
    options.webauthnOverride ??
    [
      '(() => {',
      '  const note = \'import foo from "bar"; require("fs")\';',
      '  const re = `${/import/}`;',
      '  void [note, re];',
      '})();',
    ].join('\n');

  writeFixtureFile(root, 'packages/signer/package.json', JSON.stringify(signerManifest, null, 2));
  writeFixtureFile(root, 'packages/sources/package.json', JSON.stringify(sourcesManifest, null, 2));
  writeFixtureFile(root, 'packages/shim/src/page/webauthn-override.js', webauthnOverride);

  return root;
}

describe('check-boundaries', () => {
  it('passes on the real repository', () => {
    expect(checkBoundaries(REPO_ROOT)).toEqual({
      ok: true,
      errors: [],
    });
  });

  it('passes on a fixture with workspace-only signer deps and plain browser JS override', () => {
    const root = makeBoundaryFixture();
    expect(checkBoundaries(root)).toEqual({
      ok: true,
      errors: [],
    });
  });

  it('fails when packages/signer/package.json declares non-sources or non-workspace dependencies', () => {
    const root = makeBoundaryFixture({
      signerManifest: {
        name: '@aab/signer',
        dependencies: {
          '@aab/core': 'workspace:*',
          '@aab/sources': '^1.0.0',
          zod: '^3.23.0',
        },
        devDependencies: {
          vitest: '^5.1.2',
        },
        peerDependencies: {
          '@aab/shim': 'workspace:*',
        },
        optionalDependencies: {
          fsevents: '^2.3.3',
        },
      },
    });

    const result = checkBoundaries(root);
    expect(result.ok).toBe(false);
    expect(result.errors).toEqual([
      'packages/signer/package.json: dependencies.@aab/core is not allowed (only @aab/sources is permitted)',
      'packages/signer/package.json: dependencies.@aab/sources must use a workspace: specifier, got "^1.0.0"',
      'packages/signer/package.json: dependencies.zod is not allowed (only @aab/sources is permitted)',
      'packages/signer/package.json: devDependencies.vitest is not allowed (only @aab/sources is permitted)',
      'packages/signer/package.json: peerDependencies.@aab/shim is not allowed (only @aab/sources is permitted)',
      'packages/signer/package.json: optionalDependencies.fsevents is not allowed (only @aab/sources is permitted)',
    ]);
  });

  it('fails when packages/sources/package.json declares any dependency', () => {
    const root = makeBoundaryFixture({
      sourcesManifest: {
        name: '@aab/sources',
        dependencies: {
          zod: '^3.23.0',
        },
        devDependencies: {
          '@aab/core': 'workspace:*',
        },
        peerDependencies: {
          playwright: '1.65.1',
        },
        optionalDependencies: {
          fsevents: '^2.3.3',
        },
      },
    });

    const result = checkBoundaries(root);
    expect(result.ok).toBe(false);
    expect(result.errors).toEqual([
      'packages/sources/package.json: dependencies.zod is not allowed (@aab/sources must have zero dependencies)',
      'packages/sources/package.json: devDependencies.@aab/core is not allowed (@aab/sources must have zero dependencies)',
      'packages/sources/package.json: peerDependencies.playwright is not allowed (@aab/sources must have zero dependencies)',
      'packages/sources/package.json: optionalDependencies.fsevents is not allowed (@aab/sources must have zero dependencies)',
    ]);
  });

  it('fails when webauthn-override.js contains ES module import/export or require() calls', () => {
    const root = makeBoundaryFixture({
      webauthnOverride: [
        "import { helper } from './helper.js';",
        "const crypto = require('node:crypto');",
        'export const injected = () => [helper, crypto];',
      ].join('\n'),
    });

    const result = checkBoundaries(root);
    expect(result.ok).toBe(false);
    expect(result.errors).toEqual([
      'packages/shim/src/page/webauthn-override.js:1: contains ES module import',
      'packages/shim/src/page/webauthn-override.js:2: contains require() call',
      'packages/shim/src/page/webauthn-override.js:3: contains ES module export',
    ]);
  });

  it('fails on dynamic import() in webauthn-override.js', () => {
    const root = makeBoundaryFixture({
      webauthnOverride: "const mod = await import('./other.js');\nvoid mod;\n",
    });

    const result = checkBoundaries(root);
    expect(result.ok).toBe(false);
    expect(result.errors).toEqual([
      'packages/shim/src/page/webauthn-override.js:1: contains ES module import',
    ]);
  });

  it('reports missing target files', () => {
    const emptyRoot = mkdtempSync(join(tmpdir(), 'check-boundaries-empty-'));
    tempDirs.push(emptyRoot);

    const result = checkBoundaries(emptyRoot);
    expect(result.ok).toBe(false);
    expect(result.errors).toEqual([
      'missing packages/signer/package.json',
      'missing packages/sources/package.json',
      'missing packages/shim/src/page/webauthn-override.js',
    ]);
  });

  it('exits 0 on stdout when valid and exits 1 on stderr on boundary violations', () => {
    const okRoot = makeBoundaryFixture();
    const okOut = execFileSync('node', ['scripts/check-boundaries.ts', okRoot], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(okOut).toBe('boundaries ok\n');

    const badRoot = makeBoundaryFixture({
      signerManifest: {
        name: '@aab/signer',
        dependencies: { lodash: '^4.17.21' },
      },
      webauthnOverride: "const fs = require('node:fs');\nvoid fs;\n",
    });
    const badRun = spawnSync('node', ['scripts/check-boundaries.ts', badRoot], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(badRun.status).toBe(1);
    expect(badRun.stdout).toBe('');
    expect(badRun.stderr).toContain('boundary violation:');
    expect(badRun.stderr).toContain(
      'packages/signer/package.json: dependencies.lodash is not allowed (only @aab/sources is permitted)',
    );
    expect(badRun.stderr).toContain(
      'packages/shim/src/page/webauthn-override.js:1: contains require() call',
    );
  });
});
