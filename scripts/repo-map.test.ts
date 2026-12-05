import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { buildRepoMap, formatRepoMap } from './repo-map.ts';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

const tempDirs: string[] = [];
afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function makeTempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'repo-map-'));
  tempDirs.push(root);
  return root;
}

describe('repo-map', () => {
  it('discovers workspace packages and layouts in the real repository', () => {
    const map = buildRepoMap(REPO_ROOT);
    const dirs = map.packages.map((pkg) => pkg.dir);
    expect(dirs.length).toBeGreaterThan(0);
    expect(dirs).toEqual([...dirs].sort());
    expect(dirs).toEqual(expect.arrayContaining(['cli', 'core', 'install', 'signer', 'sources']));

    const core = map.packages.find((pkg) => pkg.dir === 'core');
    expect(core).toBeDefined();
    expect(core?.name).toBe('@aab/core');
    expect(core?.description).toContain('Broker daemon');
    expect(core?.exports).toMatchObject({ '.': './src/index.ts' });
    expect(core?.srcEntries).toContain('broker.ts');
    expect(core?.srcEntries).toContain('origin.ts');
    expect(core?.topLevelEntries).toContain('src/');
    expect(core?.topLevelEntries).toContain('test/');

    const cli = map.packages.find((pkg) => pkg.dir === 'cli');
    expect(cli?.bin).toMatchObject({ keyflap: './src/main.ts' });
    expect(cli?.srcEntries).toContain('console/');
    expect(cli?.srcEntries).toContain('main.ts');

    const install = map.packages.find((pkg) => pkg.dir === 'install');
    expect(install?.srcEntries).toEqual([]);
    expect(install?.topLevelEntries).toEqual(expect.arrayContaining(['linux/', 'macos/', 'test/']));
  });

  it('builds a deterministic map from a temp fixture and ignores hidden or non-package entries', () => {
    const root = makeTempRoot();
    mkdirSync(join(root, 'packages', 'zeta', 'src', 'nested'), { recursive: true });
    mkdirSync(join(root, 'packages', 'zeta', 'node_modules', 'dep'), { recursive: true });
    mkdirSync(join(root, 'packages', 'zeta', '.cache'), { recursive: true });
    writeFileSync(
      join(root, 'packages', 'zeta', 'package.json'),
      JSON.stringify({
        name: '@test/zeta',
        description: 'Zeta package',
        exports: './src/index.ts',
      }),
    );
    writeFileSync(join(root, 'packages', 'zeta', 'src', 'index.ts'), 'export const z = 1;\n');
    writeFileSync(join(root, 'packages', 'zeta', 'src', '.hidden.ts'), '');
    writeFileSync(join(root, 'packages', 'zeta', 'README.md'), '# zeta\n');

    mkdirSync(join(root, 'packages', 'alpha', 'scripts'), { recursive: true });
    writeFileSync(
      join(root, 'packages', 'alpha', 'package.json'),
      JSON.stringify({
        name: '@test/alpha',
        description: 'Alpha package',
        exports: { '.': './index.ts', './extra': './extra.ts' },
      }),
    );
    writeFileSync(join(root, 'packages', 'alpha', 'vitest.config.ts'), 'export default {};\n');

    mkdirSync(join(root, 'packages', 'not-a-package'), { recursive: true });
    mkdirSync(join(root, 'packages', '.ignored-dir'), { recursive: true });
    writeFileSync(join(root, 'packages', 'stray-file.txt'), 'ignored\n');

    const map = buildRepoMap(root);
    expect(map.rootDir).toBe(root);
    expect(map.packages).toEqual([
      {
        dir: 'alpha',
        name: '@test/alpha',
        description: 'Alpha package',
        exports: { '.': './index.ts', './extra': './extra.ts' },
        srcEntries: [],
        topLevelEntries: ['scripts/', 'vitest.config.ts'],
      },
      {
        dir: 'zeta',
        name: '@test/zeta',
        description: 'Zeta package',
        exports: './src/index.ts',
        srcEntries: ['index.ts', 'nested/'],
        topLevelEntries: ['README.md', 'src/'],
      },
    ]);

    const rendered = formatRepoMap(map);
    expect(rendered).toContain('packages/alpha (@test/alpha)');
    expect(rendered).toContain('exports: . -> ./index.ts, ./extra -> ./extra.ts');
    expect(rendered).toContain('layout: scripts/, vitest.config.ts');
    expect(rendered).toContain('packages/zeta (@test/zeta)');
    expect(rendered).toContain('src/: index.ts, nested/');
    expect(rendered).toContain('layout: README.md');
  });

  it('throws when packages directory is missing or package.json is invalid JSON', () => {
    const emptyRoot = makeTempRoot();
    expect(() => buildRepoMap(emptyRoot)).toThrow(/missing packages directory/);

    const badJsonRoot = makeTempRoot();
    mkdirSync(join(badJsonRoot, 'packages', 'broken'), { recursive: true });
    writeFileSync(join(badJsonRoot, 'packages', 'broken', 'package.json'), '{not-json');
    expect(() => buildRepoMap(badJsonRoot)).toThrow();
  });

  it('prints text or json when invoked via CLI and rejects unknown flags', () => {
    const root = makeTempRoot();
    mkdirSync(join(root, 'packages', 'one', 'src'), { recursive: true });
    writeFileSync(
      join(root, 'packages', 'one', 'package.json'),
      JSON.stringify({
        name: '@cli/one',
        description: 'CLI fixture',
        exports: { '.': './src/main.ts' },
      }),
    );
    writeFileSync(join(root, 'packages', 'one', 'src', 'main.ts'), '');

    const textOut = execFileSync('node', ['scripts/repo-map.ts', root], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(textOut).toContain('packages/one (@cli/one)');
    expect(textOut).toContain('src/: main.ts');

    const jsonOut = execFileSync('node', ['scripts/repo-map.ts', '--json', root], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });
    expect(JSON.parse(jsonOut)).toEqual(buildRepoMap(root));

    expect(() =>
      execFileSync('node', ['scripts/repo-map.ts', '--bogus'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        stdio: 'pipe',
      }),
    ).toThrow();
  });
});
