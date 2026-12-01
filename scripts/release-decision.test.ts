import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { decide, isShippedPath } from './release-decision.ts';

const repos: string[] = [];
afterAll(() => {
  for (const repo of repos) rmSync(repo, { recursive: true, force: true });
});

function makeRepo(): Fixture {
  const repo = mkdtempSync(join(tmpdir(), 'release-decision-'));
  repos.push(repo);
  const git = (args: string[]) => execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' });
  git(['init', '--quiet']);
  git(['config', 'user.email', 'test@example.invalid']);
  git(['config', 'user.name', 'release decision test']);
  const commit = (files: Record<string, string>, message: string) => {
    for (const [path, body] of Object.entries(files)) {
      const full = join(repo, path);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, body);
    }
    git(['add', '--all']);
    git(['commit', '--quiet', '--allow-empty', '-m', message]);
  };
  commit({ 'packages/core/src/index.ts': 'base\n' }, 'chore: base');
  git(['tag', 'v0.2.0']);
  return { repo, commit };
}

interface Fixture {
  repo: string;
  commit: (files: Record<string, string>, message: string) => void;
}

function fixture(): Fixture {
  return makeRepo();
}

describe('invariant: a merged change that touches shipped code gets a next version', () => {
  it('picks the next patch version when main is ahead of the release tag', () => {
    const f = fixture();
    f.commit({ 'packages/core/src/policy.ts': 'changed\n' }, 'runtime: update the browser pins');
    expect(decide(f.repo)).toEqual({
      release: true,
      tag: 'v0.2.1',
      reason: 'shipped changes since v0.2.0',
    });
  });

  it('prints the tag on the command line and exits 0', () => {
    const f = fixture();
    f.commit({ 'pnpm-lock.yaml': 'lockfile\n' }, 'deps: update');
    const out = execFileSync('node', ['scripts/release-decision.ts', f.repo], {
      encoding: 'utf8',
      cwd: fileURLToPath(new URL('..', import.meta.url)),
    });
    expect(out).toBe('release v0.2.1\n');
  });
});

describe('non-shipped merges cut no release', () => {
  it('skips docs, workflow and script changes', () => {
    const f = fixture();
    f.commit({ 'docs/PLAN.md': 'words\n' }, 'docs: plan');
    f.commit({ '.github/workflows/ci.yml': 'name: CI\n' }, 'ci: actions');
    f.commit({ 'scripts/helper.ts': 'helper\n' }, 'Scripts: helper');
    expect(decide(f.repo).release).toBe(false);
  });

  it('skips test-only changes inside packages', () => {
    const f = fixture();
    f.commit({ 'packages/core/test/policy.test.ts': 'test\n' }, 'test: policy');
    f.commit({ 'packages/sources/test/fake-op.ts': 'fake\n' }, 'test: fake op');
    expect(decide(f.repo).release).toBe(false);
  });

  it('keeps runtime pins, page scripts and the lockfile shipped', () => {
    expect(isShippedPath('packages/install/linux/runtime-pins.sh')).toBe(true);
    expect(isShippedPath('packages/approver/src/page/approval-check.js')).toBe(true);
    expect(isShippedPath('packages/core/src/index.ts')).toBe(true);
    expect(isShippedPath('docs/ARCHITECTURE.md')).toBe(false);
    expect(isShippedPath('.github/workflows/release.yml')).toBe(false);
  });
});

describe('version bumps follow the commit subjects', () => {
  it('bumps minor for a feat subject', () => {
    const f = fixture();
    f.commit({ 'packages/core/src/feature.ts': 'feat\n' }, 'feat: a new intent');
    expect(decide(f.repo).tag).toBe('v0.3.0');
  });

  it('bumps major for a breaking subject', () => {
    const f = fixture();
    f.commit({ 'packages/core/src/api.ts': 'api\n' }, 'feat!: a breaking change');
    expect(decide(f.repo).tag).toBe('v1.0.0');
  });

  it('bumps major for a BREAKING CHANGE footer', () => {
    const f = fixture();
    f.commit(
      { 'packages/core/src/api.ts': 'api\n' },
      'fix: smaller change\n\nBREAKING CHANGE: the socket protocol changed',
    );
    expect(decide(f.repo).tag).toBe('v1.0.0');
  });

  it('reads every commit since the tag, not only the newest', () => {
    const f = fixture();
    f.commit({ 'packages/core/src/api.ts': 'api\n' }, 'feat!: breaking first');
    f.commit({ 'packages/core/src/fix.ts': 'fix\n' }, 'fix: later one');
    f.commit({ 'packages/core/src/fix2.ts': 'fix2\n' }, 'fix: later two');
    f.commit({ 'packages/core/src/fix3.ts': 'fix3\n' }, 'fix: later three');
    expect(decide(f.repo).tag).toBe('v1.0.0');
  });

  it('bumps minor for a feat under newer fix commits', () => {
    const f = fixture();
    f.commit({ 'packages/core/src/feature.ts': 'feat\n' }, 'feat: a new intent');
    f.commit({ 'docs/PLAN.md': 'words\n' }, 'docs: plan');
    expect(decide(f.repo).tag).toBe('v0.3.0');
  });

  it('ignores prerelease tags when picking the base', () => {
    const f = fixture();
    execFileSync('git', ['-C', f.repo, 'tag', 'v0.3.0-rc1']);
    f.commit({ 'packages/core/src/policy.ts': 'changed\n' }, 'fix: policy');
    expect(decide(f.repo).tag).toBe('v0.2.1');
  });

  it('fails closed when no stable tag exists', () => {
    const f = fixture();
    execFileSync('git', ['-C', f.repo, 'tag', '-d', 'v0.2.0']);
    expect(() => decide(f.repo)).toThrow(/no stable v\* tag/);
  });

  it('fails closed when the next tag already exists', () => {
    const f = fixture();
    execFileSync('git', ['-C', f.repo, 'checkout', '--quiet', '--detach']);
    f.commit({ 'packages/core/src/other.ts': 'elsewhere\n' }, 'fix: elsewhere');
    execFileSync('git', ['-C', f.repo, 'tag', 'v0.2.1']);
    execFileSync('git', ['-C', f.repo, 'checkout', '--quiet', '-']);
    f.commit({ 'packages/core/src/policy.ts': 'changed\n' }, 'fix: policy');
    expect(() => decide(f.repo)).toThrow(/v0.2.1 already exists/);
  });
});

describe('the release workflow tags and publishes on merge', () => {
  const yml = readFileSync(
    fileURLToPath(new URL('../.github/workflows/release.yml', import.meta.url)),
    'utf8',
  );

  it('still starts on a pushed tag', () => {
    expect(yml).toContain("tags: ['v*']");
  });

  it('also starts on a push to main and on a manual run', () => {
    expect(yml).toContain('branches: [main]');
    expect(yml).toContain('workflow_dispatch:');
  });

  it('publishes the release instead of opening a draft', () => {
    expect(yml).not.toContain('--draft');
    expect(yml).toContain('gh release create "$TAG"');
  });

  it('routes the decided tag through env and tags with an identity', () => {
    expect(yml).toContain('DECISION: ${{ steps.decide.outputs.decision }}');
    expect(yml).toContain('tag=${DECISION#release }');
    expect(yml).toContain('-c user.name=keyflap-release');
  });

  it('marks prerelease tags as prereleases, not Latest', () => {
    expect(yml).toContain('if [[ $TAG == *-* ]]; then flags+=(--prerelease); fi');
  });
});
