import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const STABLE_TAG = /^v(\d+)\.(\d+)\.(\d+)$/;
const TEST_PATH = /(^|\/)test\/|\.test\./;
const SHIPPED_INSTALL_PATH = /^packages\/install\/(?:linux|macos|bootstrap)\//;
const SHIPPED_PACKAGE_PATH = /^packages\/(?!isolation\/)[^/]+\/(?:src\/|package\.json$)/;
const SUBJECT = /^(\w+)(?:\([^)]*\))?(!)?:/;
const BREAKING_FOOTER = /^BREAKING[ -]CHANGE: /m;

const git = (repo: string, args: string[]): string =>
  execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' });

export function tagParts(tag: string): [number, number, number] {
  const m = STABLE_TAG.exec(tag);
  const parts = m?.slice(1).map(Number);
  if (parts?.length !== 3) {
    throw new Error(`tag ${tag} is not vX.Y.Z`);
  }
  return parts as [number, number, number];
}

export interface Decision {
  release: boolean;
  tag?: string;
  reason: string;
}

function sortStableTags(raw: string): string[] {
  return raw
    .split('\n')
    .filter((tag) => STABLE_TAG.test(tag))
    .sort((a, b) => {
      const pa = tagParts(a);
      const pb = tagParts(b);
      return pa[0] - pb[0] || pa[1] - pb[1] || pa[2] - pb[2];
    });
}

export function stableTags(repo: string): string[] {
  return sortStableTags(git(repo, ['tag', '--list', 'v[0-9]*', '--merged', 'HEAD']));
}

export function allStableTags(repo: string): string[] {
  return sortStableTags(git(repo, ['tag', '--list', 'v[0-9]*']));
}

export function isShippedPath(file: string): boolean {
  if (file === 'pnpm-lock.yaml') return true;
  if (TEST_PATH.test(file)) return false;
  return SHIPPED_INSTALL_PATH.test(file) || SHIPPED_PACKAGE_PATH.test(file);
}

export function decide(repo: string): Decision {
  const tags = stableTags(repo);
  const latest = tags.at(-1);
  if (latest === undefined) {
    throw new Error('no stable v* tag reachable from HEAD: cannot pick a base version');
  }
  const files = git(repo, ['diff', '--no-renames', '--name-only', '-z', latest, 'HEAD'])
    .split('\0')
    .filter(Boolean);
  if (!files.some(isShippedPath)) {
    return { release: false, reason: `no shipped-code change since ${latest}` };
  }
  const versionBase = allStableTags(repo).at(-1) ?? latest;
  const [major, minor, patch] = tagParts(versionBase);
  const messages = git(repo, ['log', '--format=%B%x00', `${latest}..HEAD`])
    .split('\0')
    .map((m) => m.trim());
  const hasBreaking = messages.some(
    (m) => BREAKING_FOOTER.test(m) || (SUBJECT.test(m) && SUBJECT.exec(m)?.[2] === '!'),
  );
  const hasFeat = messages.some((m) => SUBJECT.exec(m)?.[1] === 'feat');
  const next = hasBreaking
    ? `v${major + 1}.0.0`
    : hasFeat
      ? `v${major}.${minor + 1}.0`
      : `v${major}.${minor}.${patch + 1}`;
  if (git(repo, ['tag', '--list', next]).trim().length > 0) {
    throw new Error(`tag ${next} already exists; main has moved past a tag of the same version`);
  }
  return { release: true, tag: next, reason: `shipped changes since ${latest}` };
}

export function printDecision(d: Decision): number {
  process.stdout.write(d.release ? `release ${d.tag}\n` : `no-release: ${d.reason}\n`);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const repo = process.argv[2] ?? '.';
    printDecision(decide(repo));
  } catch (error) {
    process.stderr.write(`release-decision: ${error instanceof Error ? error.message : error}\n`);
    process.exit(1);
  }
}
