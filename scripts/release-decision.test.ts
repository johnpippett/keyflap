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
  it('cuts a release when shipped source moves into a test directory', () => {
    const f = fixture();
    mkdirSync(join(f.repo, 'packages/core/test'), { recursive: true });
    execFileSync('git', [
      '-C',
      f.repo,
      'mv',
      'packages/core/src/index.ts',
      'packages/core/test/moved.ts',
    ]);
    execFileSync('git', [
      '-C',
      f.repo,
      'commit',
      '--quiet',
      '-m',
      'refactor: move helper into tests',
    ]);
    expect(decide(f.repo)).toEqual({
      release: true,
      tag: 'v0.2.1',
      reason: 'shipped changes since v0.2.0',
    });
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
    f.commit({ 'packages/install/test/bootstrap.test.ts': 'test\n' }, 'test: bootstrap');
    expect(decide(f.repo).release).toBe(false);
  });

  it('skips isolation-harness and package-script changes that the bundle does not ship', () => {
    const f = fixture();
    f.commit(
      {
        'packages/isolation/container/Containerfile': 'FROM fedora:42\n',
        'docs/IMPLEMENTATION_NOTES.md': 'note\n',
      },
      'chore: add isolation prerequisite',
    );
    f.commit({ 'packages/isolation/darwin/run-on-mac.sh': '#!/bin/sh\n' }, 'chore: mac harness');
    f.commit({ 'packages/isolation/ci-job.yml': 'jobs:\n' }, 'chore: isolation ci');
    f.commit({ 'packages/isolation/package.json': '{}\n' }, 'chore: isolation pkg');
    f.commit({ 'packages/signer/scripts/update-psl.sh': '#!/bin/sh\n' }, 'chore: psl script');
    expect(decide(f.repo).release).toBe(false);
  });

  it('keeps runtime pins, installer assets, package sources and the lockfile shipped', () => {
    expect(isShippedPath('packages/install/linux/runtime-pins.sh')).toBe(true);
    expect(isShippedPath('packages/install/macos/install.sh')).toBe(true);
    expect(isShippedPath('packages/install/bootstrap/install-keyflap.sh.in')).toBe(true);
    expect(isShippedPath('packages/approver/src/page/approval-check.js')).toBe(true);
    expect(isShippedPath('packages/core/src/index.ts')).toBe(true);
    expect(isShippedPath('packages/core/package.json')).toBe(true);
    expect(isShippedPath('pnpm-lock.yaml')).toBe(true);
    expect(isShippedPath('packages/isolation/container/Containerfile')).toBe(false);
    expect(isShippedPath('packages/isolation/darwin/run-on-mac.sh')).toBe(false);
    expect(isShippedPath('packages/isolation/ci-job.yml')).toBe(false);
    expect(isShippedPath('packages/isolation/package.json')).toBe(false);
    expect(isShippedPath('packages/install/test/bootstrap.test.ts')).toBe(false);
    expect(isShippedPath('packages/signer/scripts/update-psl.sh')).toBe(false);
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

  it('allocates the next unused version when an off-main tag claims the next patch', () => {
    const f = fixture();
    execFileSync('git', ['-C', f.repo, 'checkout', '--quiet', '--detach']);
    f.commit({ 'packages/core/src/other.ts': 'elsewhere\n' }, 'fix: elsewhere');
    execFileSync('git', ['-C', f.repo, 'tag', 'v0.2.1']);
    execFileSync('git', ['-C', f.repo, 'checkout', '--quiet', '-']);
    f.commit({ 'packages/core/src/policy.ts': 'changed\n' }, 'fix: policy');
    expect(decide(f.repo)).toEqual({
      release: true,
      tag: 'v0.2.2',
      reason: 'shipped changes since v0.2.0',
    });
    f.commit({ 'packages/core/src/policy.ts': 'changed again\n' }, 'fix: follow-up');
    expect(decide(f.repo)).toEqual({
      release: true,
      tag: 'v0.2.2',
      reason: 'shipped changes since v0.2.0',
    });
    execFileSync('git', ['-C', f.repo, 'tag', 'v0.2.2']);
    f.commit({ 'packages/core/src/policy.ts': 'third\n' }, 'fix: third');
    expect(decide(f.repo)).toEqual({
      release: true,
      tag: 'v0.2.3',
      reason: 'shipped changes since v0.2.2',
    });
  });

  it('preserves minor and major bumps above an off-main tag', () => {
    const f = fixture();
    execFileSync('git', ['-C', f.repo, 'checkout', '--quiet', '--detach']);
    f.commit({ 'packages/core/src/other.ts': 'elsewhere\n' }, 'feat: off-main');
    execFileSync('git', ['-C', f.repo, 'tag', 'v0.3.0']);
    execFileSync('git', ['-C', f.repo, 'checkout', '--quiet', '-']);
    f.commit({ 'packages/core/src/policy.ts': 'fix\n' }, 'fix: policy');
    expect(decide(f.repo).tag).toBe('v0.3.1');
    f.commit({ 'packages/core/src/feature.ts': 'feat\n' }, 'feat: new feature');
    expect(decide(f.repo).tag).toBe('v0.4.0');
    f.commit({ 'packages/core/src/api.ts': 'api\n' }, 'feat!: breaking');
    expect(decide(f.repo).tag).toBe('v1.0.0');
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
    expect(yml).toContain('git push origin "refs/tags/$tag"');
    expect(yml).not.toContain('git push --force');
    expect(yml).not.toContain('git push -f');
  });

  it('marks prerelease tags as prereleases, not Latest', () => {
    expect(yml).toContain('if [[ $TAG == *-* ]]; then flags+=(--prerelease); fi');
  });
});
