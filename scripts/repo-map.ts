import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export type PackageExports = string | Record<string, unknown>;
export type PackageBin = string | Record<string, string>;

export interface PackageEntry {
  dir: string;
  name: string;
  description: string;
  exports?: PackageExports;
  bin?: PackageBin;
  srcEntries: string[];
  topLevelEntries: string[];
}

export interface RepoMap {
  rootDir: string;
  packages: PackageEntry[];
}

interface ParsedManifest {
  name: string;
  description: string;
  exports?: PackageExports;
  bin?: PackageBin;
}

const TOP_LEVEL_IGNORED = new Set(['node_modules', 'package.json']);

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function listDirectoryEntries(dirPath: string, excludeNames?: ReadonlySet<string>): string[] {
  return readdirSync(dirPath, { withFileTypes: true })
    .filter((entry) => !entry.name.startsWith('.') && !(excludeNames?.has(entry.name) ?? false))
    .map((entry) => (entry.isDirectory() ? `${entry.name}/` : entry.name))
    .sort(compareAscii);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readPackageManifest(manifestPath: string, fallbackName: string): ParsedManifest {
  const raw = readFileSync(manifestPath, 'utf8');
  const parsed: unknown = JSON.parse(raw);
  if (!isRecord(parsed)) {
    throw new Error(`expected object in ${manifestPath}`);
  }
  const name =
    typeof parsed.name === 'string' && parsed.name.length > 0 ? parsed.name : fallbackName;
  const description = typeof parsed.description === 'string' ? parsed.description : '';
  let exportsField: PackageExports | undefined;
  if (typeof parsed.exports === 'string' || isRecord(parsed.exports)) {
    exportsField = parsed.exports;
  }
  let binField: PackageBin | undefined;
  if (typeof parsed.bin === 'string') {
    binField = parsed.bin;
  } else if (isRecord(parsed.bin)) {
    const binRecord: Record<string, string> = {};
    for (const [key, value] of Object.entries(parsed.bin)) {
      if (typeof value === 'string') {
        binRecord[key] = value;
      }
    }
    if (Object.keys(binRecord).length > 0) {
      binField = binRecord;
    }
  }
  return {
    name,
    description,
    ...(exportsField !== undefined ? { exports: exportsField } : {}),
    ...(binField !== undefined ? { bin: binField } : {}),
  };
}

export function buildRepoMap(rootDir: string): RepoMap {
  const resolvedRoot = resolve(rootDir);
  const packagesDir = join(resolvedRoot, 'packages');
  if (!existsSync(packagesDir) || !statSync(packagesDir).isDirectory()) {
    throw new Error(`missing packages directory: ${packagesDir}`);
  }

  const packageDirs = readdirSync(packagesDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'))
    .map((entry) => entry.name)
    .sort(compareAscii);

  const packages: PackageEntry[] = [];
  for (const dir of packageDirs) {
    const pkgDir = join(packagesDir, dir);
    const manifestPath = join(pkgDir, 'package.json');
    if (!existsSync(manifestPath) || !statSync(manifestPath).isFile()) {
      continue;
    }
    const manifest = readPackageManifest(manifestPath, dir);
    const srcDir = join(pkgDir, 'src');
    const srcEntries =
      existsSync(srcDir) && statSync(srcDir).isDirectory() ? listDirectoryEntries(srcDir) : [];
    const topLevelEntries = listDirectoryEntries(pkgDir, TOP_LEVEL_IGNORED);
    packages.push({
      dir,
      name: manifest.name,
      description: manifest.description,
      ...(manifest.exports !== undefined ? { exports: manifest.exports } : {}),
      ...(manifest.bin !== undefined ? { bin: manifest.bin } : {}),
      srcEntries,
      topLevelEntries,
    });
  }

  return { rootDir: resolvedRoot, packages };
}

function formatMapping(mapping: string | Record<string, unknown>): string {
  if (typeof mapping === 'string') {
    return mapping;
  }
  return Object.entries(mapping)
    .map(([key, value]) => `${key} -> ${typeof value === 'string' ? value : JSON.stringify(value)}`)
    .join(', ');
}

export function formatRepoMap(map: RepoMap): string {
  const lines: string[] = [];
  for (const pkg of map.packages) {
    lines.push(`packages/${pkg.dir} (${pkg.name})`);
    if (pkg.description.length > 0) {
      lines.push(`  description: ${pkg.description}`);
    }
    if (pkg.exports !== undefined) {
      lines.push(`  exports: ${formatMapping(pkg.exports)}`);
    }
    if (pkg.bin !== undefined) {
      lines.push(`  bin: ${formatMapping(pkg.bin)}`);
    }
    if (pkg.srcEntries.length > 0) {
      lines.push(`  src/: ${pkg.srcEntries.join(', ')}`);
    }
    const otherTopLevel =
      pkg.srcEntries.length > 0
        ? pkg.topLevelEntries.filter((entry) => entry !== 'src/')
        : pkg.topLevelEntries;
    if (otherTopLevel.length > 0) {
      lines.push(`  layout: ${otherTopLevel.join(', ')}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function parseCliArgs(argv: string[]): { json: boolean; rootDir: string } {
  let json = false;
  let positional: string | undefined;
  for (const arg of argv) {
    if (arg === '--json') {
      json = true;
    } else if (arg.startsWith('-')) {
      throw new Error(`unknown option: ${arg}`);
    } else if (positional === undefined) {
      positional = arg;
    } else {
      throw new Error(`unexpected argument: ${arg}`);
    }
  }
  const defaultRoot = fileURLToPath(new URL('..', import.meta.url));
  return { json, rootDir: resolve(positional ?? defaultRoot) };
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const { json, rootDir } = parseCliArgs(process.argv.slice(2));
    const map = buildRepoMap(rootDir);
    process.stdout.write(json ? `${JSON.stringify(map, null, 2)}\n` : formatRepoMap(map));
  } catch (error) {
    process.stderr.write(`repo-map: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
