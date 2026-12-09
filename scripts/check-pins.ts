import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export interface PinCheckResult {
  ok: boolean;
  errors: string[];
  playwrightVersion: string;
  chromiumRevision: string;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readOptionalFile(filePath: string, label: string, errors: string[]): string | undefined {
  if (!existsSync(filePath) || !statSync(filePath).isFile()) {
    errors.push(`missing ${label}`);
    return undefined;
  }
  return readFileSync(filePath, 'utf8');
}

function readJsonRecord(
  filePath: string,
  label: string,
  errors: string[],
): Record<string, unknown> | undefined {
  const raw = readOptionalFile(filePath, label, errors);
  if (raw === undefined) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isRecord(parsed)) {
      errors.push(`${label}: expected JSON object`);
      return undefined;
    }
    return parsed;
  } catch (error) {
    errors.push(
      `${label}: invalid JSON (${error instanceof Error ? error.message : String(error)})`,
    );
    return undefined;
  }
}

function extractChromiumRevision(runtimePinsSource: string): string | undefined {
  const match = /^CHROMIUM_REVISION=['"]?([^\s'"#]+)['"]?\s*(?:#.*)?$/m.exec(runtimePinsSource);
  return match?.[1];
}

function extractShimPlaywrightVersion(manifest: Record<string, unknown>): string | undefined {
  if (!isRecord(manifest.dependencies)) {
    return undefined;
  }
  const version = manifest.dependencies.playwright;
  return typeof version === 'string' && version.length > 0 ? version : undefined;
}

function checkPackageManifests(
  resolvedRoot: string,
  playwrightVersion: string,
  errors: string[],
): void {
  const packagesDir = join(resolvedRoot, 'packages');
  if (!existsSync(packagesDir) || !statSync(packagesDir).isDirectory()) {
    errors.push('missing packages directory');
    return;
  }

  const dirs = readdirSync(packagesDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'))
    .map((entry) => entry.name)
    .sort(compareAscii);

  for (const dir of dirs) {
    const manifestPath = join(packagesDir, dir, 'package.json');
    if (!existsSync(manifestPath) || !statSync(manifestPath).isFile()) {
      continue;
    }
    const label = `packages/${dir}/package.json`;
    const manifest = readJsonRecord(manifestPath, label, errors);
    if (manifest === undefined) {
      continue;
    }

    for (const section of ['dependencies', 'devDependencies'] as const) {
      const deps = manifest[section];
      if (!isRecord(deps)) {
        continue;
      }
      for (const depName of ['playwright', 'playwright-core'] as const) {
        const value = deps[depName];
        if (value === undefined) {
          continue;
        }
        if (value !== playwrightVersion) {
          errors.push(
            `${label}: ${section}.${depName} is ${JSON.stringify(value)}, expected ${JSON.stringify(playwrightVersion)}`,
          );
        }
      }
    }
  }
}

function checkDemoContainerfile(
  resolvedRoot: string,
  playwrightVersion: string,
  errors: string[],
): void {
  const label = 'demo/Containerfile';
  const source = readOptionalFile(join(resolvedRoot, label), label, errors);
  if (source === undefined) {
    return;
  }

  const matches = [
    ...source.matchAll(/^FROM\s+mcr\.microsoft\.com\/playwright:([^\s@]+)(?:@\S+)?/gm),
  ];
  if (matches.length === 0) {
    errors.push(`${label}: missing FROM mcr.microsoft.com/playwright:v${playwrightVersion}-noble`);
    return;
  }

  const expectedTag = `v${playwrightVersion}-noble`;
  for (const match of matches) {
    const actualTag = match[1] ?? '';
    if (actualTag !== expectedTag) {
      errors.push(`${label}: playwright image tag is ${actualTag}, expected ${expectedTag}`);
    }
  }
}

function checkIsolationContainer(
  resolvedRoot: string,
  chromiumRevision: string,
  errors: string[],
): void {
  const label = 'packages/isolation/test/container.ts';
  const source = readOptionalFile(join(resolvedRoot, label), label, errors);
  if (source === undefined) {
    return;
  }

  const matches = [
    ...source.matchAll(/^\s*(?:export\s+)?const\s+CHROMIUM_REVISION\s*=\s*(['"])([^'"]+)\1/gm),
  ];
  if (matches.length === 0) {
    errors.push(`${label}: missing CHROMIUM_REVISION`);
    return;
  }

  for (const match of matches) {
    const actual = match[2] ?? '';
    if (actual !== chromiumRevision) {
      errors.push(`${label}: CHROMIUM_REVISION is ${actual}, expected ${chromiumRevision}`);
    }
  }
}

function checkIsolationTestFiles(
  resolvedRoot: string,
  chromiumRevision: string,
  errors: string[],
): void {
  const platformLabel = 'packages/isolation/test/platform.ts';
  const platformSource = readOptionalFile(join(resolvedRoot, platformLabel), platformLabel, errors);
  if (platformSource !== undefined) {
    const platformMatches = [...platformSource.matchAll(/\bchromium-(\d+)\b/g)];
    if (platformMatches.length === 0) {
      errors.push(`${platformLabel}: missing chromium-${chromiumRevision}`);
    } else {
      for (const match of platformMatches) {
        const actual = match[1] ?? '';
        if (actual !== chromiumRevision) {
          errors.push(
            `${platformLabel}: found chromium-${actual}, expected chromium-${chromiumRevision}`,
          );
        }
      }
    }
  }

  const isolationTestDir = join(resolvedRoot, 'packages/isolation/test');
  if (!existsSync(isolationTestDir) || !statSync(isolationTestDir).isDirectory()) {
    return;
  }

  const tsFiles = readdirSync(isolationTestDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.ts') && entry.name !== 'platform.ts')
    .map((entry) => entry.name)
    .sort(compareAscii);

  for (const fileName of tsFiles) {
    const label = `packages/isolation/test/${fileName}`;
    const source = readFileSync(join(isolationTestDir, fileName), 'utf8');
    const matches = [...source.matchAll(/\bchromium-(\d+)\b/g)];
    for (const match of matches) {
      const actual = match[1] ?? '';
      if (actual !== chromiumRevision) {
        errors.push(`${label}: found chromium-${actual}, expected chromium-${chromiumRevision}`);
      }
    }
  }
}

function shellVariable(source: string, name: string): string | undefined {
  const match = new RegExp(`^${name}=(?:'([^']*)'|"([^"]*)"|([^\\s#]+))\\s*(?:#.*)?$`, 'm').exec(
    source,
  );
  return match?.[1] ?? match?.[2] ?? match?.[3];
}

function checkGuardModelPins(
  resolvedRoot: string,
  runtimePinsSource: string,
  errors: string[],
): void {
  const contractLabel = 'packages/core/src/guard-contract.ts';
  const contract = readOptionalFile(join(resolvedRoot, contractLabel), contractLabel, errors);
  if (contract === undefined) {
    return;
  }
  const pinsLabel = 'packages/install/linux/runtime-pins.sh';
  const files = [
    ...contract.matchAll(
      /filename:\s*'([^']+)',\s*sha256:\s*'([0-9a-f]{64})',\s*bytes:\s*([0-9_]+)\s*,/g,
    ),
  ].map((m) => ({
    filename: m[1] ?? '',
    sha256: m[2] ?? '',
    bytes: (m[3] ?? '').replaceAll('_', ''),
  }));
  if (files.length === 0) {
    errors.push(`${contractLabel}: missing GUARD_MODEL_FILES entries`);
    return;
  }

  const contractUrl = /GUARD_MODEL_BASE_URL\s*=\s*'([^']+)'/.exec(contract)?.[1];
  const pinnedUrl = shellVariable(runtimePinsSource, 'GUARD_MODEL_BASE_URL');
  if (contractUrl === undefined || pinnedUrl !== contractUrl) {
    errors.push(
      `${pinsLabel}: GUARD_MODEL_BASE_URL is ${pinnedUrl ?? 'missing'}, expected ${contractUrl ?? 'the URL in guard-contract.ts'}`,
    );
  }
  const pinnedList = shellVariable(runtimePinsSource, 'GUARD_MODEL_FILES');
  const expectedList = files.map((f) => f.filename).join(' ');
  if (pinnedList !== expectedList) {
    errors.push(
      `${pinsLabel}: GUARD_MODEL_FILES is ${pinnedList ?? 'missing'}, expected ${expectedList}`,
    );
  }
  for (const file of files) {
    const key = file.filename.replace(/[.-]/g, '_');
    const sha = shellVariable(runtimePinsSource, `GUARD_SHA256_${key}`);
    if (sha !== file.sha256) {
      errors.push(
        `${pinsLabel}: GUARD_SHA256_${key} is ${sha ?? 'missing'}, expected ${file.sha256}`,
      );
    }
    const bytes = shellVariable(runtimePinsSource, `GUARD_BYTES_${key}`);
    if (bytes !== file.bytes) {
      errors.push(
        `${pinsLabel}: GUARD_BYTES_${key} is ${bytes ?? 'missing'}, expected ${file.bytes}`,
      );
    }
  }
}

export function checkPins(rootDir: string): PinCheckResult {
  const resolvedRoot = resolve(rootDir);
  const errors: string[] = [];

  const runtimePinsPath = join(resolvedRoot, 'packages/install/linux/runtime-pins.sh');
  const runtimePinsSource = readOptionalFile(
    runtimePinsPath,
    'packages/install/linux/runtime-pins.sh',
    errors,
  );
  let chromiumRevision = '';
  if (runtimePinsSource !== undefined) {
    const parsedRevision = extractChromiumRevision(runtimePinsSource);
    if (parsedRevision === undefined) {
      errors.push('packages/install/linux/runtime-pins.sh: missing CHROMIUM_REVISION');
    } else {
      chromiumRevision = parsedRevision;
    }
    checkGuardModelPins(resolvedRoot, runtimePinsSource, errors);
  }

  const shimManifestPath = join(resolvedRoot, 'packages/shim/package.json');
  const shimManifest = readJsonRecord(shimManifestPath, 'packages/shim/package.json', errors);
  let playwrightVersion = '';
  if (shimManifest !== undefined) {
    const parsedVersion = extractShimPlaywrightVersion(shimManifest);
    if (parsedVersion === undefined) {
      errors.push('packages/shim/package.json: missing dependencies.playwright');
    } else {
      playwrightVersion = parsedVersion;
    }
  }

  if (playwrightVersion.length > 0) {
    checkPackageManifests(resolvedRoot, playwrightVersion, errors);
    checkDemoContainerfile(resolvedRoot, playwrightVersion, errors);
  }

  if (chromiumRevision.length > 0) {
    checkIsolationContainer(resolvedRoot, chromiumRevision, errors);
    checkIsolationTestFiles(resolvedRoot, chromiumRevision, errors);
  }

  return {
    ok: errors.length === 0,
    errors,
    playwrightVersion,
    chromiumRevision,
  };
}

function parseCliArgs(argv: string[]): string {
  let positional: string | undefined;
  for (const arg of argv) {
    if (arg.startsWith('-')) {
      throw new Error(`unknown option: ${arg}`);
    }
    if (positional === undefined) {
      positional = arg;
    } else {
      throw new Error(`unexpected argument: ${arg}`);
    }
  }
  const defaultRoot = fileURLToPath(new URL('..', import.meta.url));
  return resolve(positional ?? defaultRoot);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const rootDir = parseCliArgs(process.argv.slice(2));
    const result = checkPins(rootDir);
    if (!result.ok) {
      process.stderr.write(
        `pin mismatch:\n${result.errors.map((error) => `  - ${error}`).join('\n')}\n`,
      );
      process.exit(1);
    }
    process.stdout.write(
      `pins ok: playwright ${result.playwrightVersion}, chromium ${result.chromiumRevision}\n`,
    );
  } catch (error) {
    process.stderr.write(`check-pins: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
