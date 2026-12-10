import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type ActiveIntentGuardMode,
  GUARD_MODEL_FILES,
  type GuardModelConfig,
  type IntentGuardConfig,
  installGuardModel,
  isIntentGuardMode,
  verifyModelDir,
} from '@aab/core';
import { parseCoreConfig } from './service/config.ts';
import type { ServiceManager } from './service/manager.ts';
import type { ServicePaths } from './service/paths.ts';
import { realSystem, type System } from './setup/system.ts';

type Out = (text: string) => void;

export const DEV_GUARD_CONFIG_FILE = 'guard.json';

export function devGuardModelDir(dataDir: string): string {
  return join(dataDir, 'guard');
}

export function serviceGuardModelDir(paths: ServicePaths): string {
  return join(paths.prefix, 'guard');
}

export function bundledGuardModelDir(
  appRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..'),
): string | null {
  return existsSync(join(appRoot, 'REVISION')) ? join(appRoot, '..', 'guard') : null;
}

function bundledOr(bundledDir: string | null | undefined): string | null {
  return bundledDir === undefined ? bundledGuardModelDir() : bundledDir;
}

export function resolveDevGuardModelDir(
  dataDir: string,
  bundled: string | null = bundledGuardModelDir(),
): string {
  const own = devGuardModelDir(dataDir);
  if (verifyModelDir(own).ok) return own;
  if (bundled !== null && verifyModelDir(bundled).ok) return bundled;
  return own;
}

export function devIntentGuard(
  dataDir: string,
  flag?: IntentGuardConfig,
  bundledDir?: string | null,
): IntentGuardConfig | undefined {
  const cfg = flag ?? readDevGuardConfig(dataDir);
  if (cfg.mode === 'off') return undefined;
  return {
    ...cfg,
    modelDir: cfg.modelDir ?? resolveDevGuardModelDir(dataDir, bundledOr(bundledDir)),
  };
}

export function readDevGuardConfig(dataDir: string): IntentGuardConfig {
  const path = join(dataDir, DEV_GUARD_CONFIG_FILE);
  if (!existsSync(path)) return { mode: 'off' };
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new Error(`${path} is not valid JSON`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${path} must be a JSON object`);
  }
  const obj = parsed as Record<string, unknown>;
  if (!isIntentGuardMode(obj.mode)) {
    throw new Error(`${path}: mode must be off, audit, or enforce`);
  }
  if (
    obj.modelDir !== undefined &&
    (typeof obj.modelDir !== 'string' || obj.modelDir.length === 0)
  ) {
    throw new Error(`${path}: modelDir must be a non-empty path`);
  }
  return {
    mode: obj.mode,
    ...(typeof obj.modelDir === 'string' ? { modelDir: obj.modelDir } : {}),
  };
}

function writeAtomic(path: string, text: string, mode: number): void {
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, text, { mode, flag: 'wx' });
  renameSync(tmp, path);
}

export function writeDevGuardConfig(dataDir: string, cfg: IntentGuardConfig): void {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  writeAtomic(join(dataDir, DEV_GUARD_CONFIG_FILE), `${JSON.stringify(cfg, null, 2)}\n`, 0o600);
}

export interface GuardStatusReport {
  scope: 'dev' | 'service';
  mode: IntentGuardConfig['mode'];
  modelDir: string;
  verified: boolean;
  error: string | null;
  calibration: GuardModelConfig['calibration'] | null;
  files: { filename: string; expectedSha256: string; bytes: number }[];
}

export function buildGuardStatusReport(
  scope: 'dev' | 'service',
  cfg: IntentGuardConfig,
  defaultModelDir: string,
): GuardStatusReport {
  const modelDir = cfg.modelDir ?? defaultModelDir;
  const check = verifyModelDir(modelDir);
  return {
    scope,
    mode: cfg.mode,
    modelDir,
    verified: check.ok,
    error: check.ok ? null : check.error,
    calibration: check.ok ? check.config.calibration : null,
    files: GUARD_MODEL_FILES.map((f) => ({
      filename: f.filename,
      expectedSha256: f.sha256,
      bytes: f.bytes,
    })),
  };
}

export function formatGuardStatus(report: GuardStatusReport, json: boolean): string {
  if (json) {
    return `${JSON.stringify(report, null, 2)}\n`;
  }
  const lines = [
    `Intent guard (${report.scope}): ${report.mode}`,
    `Model dir:     ${report.modelDir}`,
    `Model bundle:  ${report.verified ? 'installed and SHA-256 verified' : `not ready (${report.error})`}`,
  ];
  if (report.calibration) {
    const c = report.calibration;
    lines.push(
      `Calibration:   allow>=${c.allow_threshold}, block>=${c.block_threshold}, injection>=${c.injection_threshold}`,
    );
  }
  if (!report.verified) {
    const prefix = report.scope === 'service' ? 'sudo keyflap' : 'keyflap';
    lines.push(`Next step:     ${prefix} guard install`);
  }
  return `${lines.join('\n')}\n`;
}

export async function guardInstall(
  opts: {
    dataDir: string;
    modelDir?: string;
    url?: string;
    fetchImpl?: typeof fetch;
    bundledDir?: string | null;
  },
  out: Out,
): Promise<void> {
  const destDir = devGuardModelDir(opts.dataDir);
  const envUrl = process.env.KEYFLAP_GUARD_MODEL_URL;
  const baseUrl = opts.url ?? (envUrl && envUrl.length > 0 ? envUrl : undefined);
  if (opts.modelDir === undefined && baseUrl === undefined) {
    const ready = resolveDevGuardModelDir(opts.dataDir, bundledOr(opts.bundledDir));
    if (verifyModelDir(ready).ok) {
      out(`Guard model already installed and SHA-256 verified in ${ready}.\n`);
      return;
    }
  }
  const res = await installGuardModel({
    destDir,
    ...(opts.modelDir !== undefined ? { sourceDir: opts.modelDir } : {}),
    ...(baseUrl !== undefined ? { baseUrl } : {}),
    publicReadable: false,
    ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}),
  });
  out(
    `Installed and SHA-256 verified guard model (${res.files.length} files) into ${res.destDir}.\n`,
  );
}

export function guardEnable(
  opts: {
    dataDir: string;
    mode: ActiveIntentGuardMode;
    modelDir?: string;
    bundledDir?: string | null;
  },
  out: Out,
): void {
  const targetDir =
    opts.modelDir ?? resolveDevGuardModelDir(opts.dataDir, bundledOr(opts.bundledDir));
  const check = verifyModelDir(targetDir);
  if (!check.ok) {
    throw new Error(
      `guard model in ${targetDir} is not ready (${check.error}); run \`keyflap guard install\` first`,
    );
  }
  writeDevGuardConfig(opts.dataDir, {
    mode: opts.mode,
    ...(targetDir !== devGuardModelDir(opts.dataDir) ? { modelDir: targetDir } : {}),
  });
  out(
    `Intent guard enabled in ${opts.mode} mode (model: ${targetDir}). Restart a running daemon to apply.\n`,
  );
}

export function guardDisable(opts: { dataDir: string }, out: Out): void {
  const current = readDevGuardConfig(opts.dataDir);
  writeDevGuardConfig(opts.dataDir, {
    mode: 'off',
    ...(current.modelDir !== undefined ? { modelDir: current.modelDir } : {}),
  });
  out('Intent guard disabled (off). Restart a running daemon to apply.\n');
}

export function guardStatus(
  opts: { dataDir: string; json: boolean; bundledDir?: string | null },
  out: Out,
): GuardStatusReport {
  const cfg = readDevGuardConfig(opts.dataDir);
  const report = buildGuardStatusReport(
    'dev',
    cfg,
    resolveDevGuardModelDir(opts.dataDir, bundledOr(opts.bundledDir)),
  );
  out(formatGuardStatus(report, opts.json));
  return report;
}

function assertRoot(sys: System, action: string): void {
  if (sys.uid !== 0) {
    throw new Error(`guard ${action} in service mode changes root-owned files: run with sudo`);
  }
}

async function restartCoreIfActive(sys: System, m: ServiceManager, out: Out): Promise<void> {
  const state = await m.active(sys, 'core');
  if (!state.active) {
    out(
      `Service ${m.unit('core')} is not running (${state.state}); config will apply on next start.\n`,
    );
    return;
  }
  for (const cmd of m.restartCommands(['core'])) {
    const [bin, ...args] = cmd;
    if (!bin) continue;
    const r = await sys.exec(bin, args, { timeoutMs: 15_000 });
    if (r.code !== 0) {
      throw new Error(
        `failed to restart ${m.unit('core')}: ${r.stderr || r.error || `exit ${r.code}`}`,
      );
    }
  }
  out(`Restarted ${m.unit('core')}.\n`);
}

function readServiceCoreJson(sys: System, paths: ServicePaths): Record<string, unknown> {
  const text = sys.readFile(paths.coreConfig);
  if (text === null) {
    throw new Error(`cannot read ${paths.coreConfig}: is Keyflap installed in service mode?`);
  }
  parseCoreConfig(text, sys.platform);
  return JSON.parse(text) as Record<string, unknown>;
}

function writeServiceCoreJson(
  sys: System,
  paths: ServicePaths,
  next: Record<string, unknown>,
): void {
  const encoded = `${JSON.stringify(next, null, 2)}\n`;
  parseCoreConfig(encoded, sys.platform);
  sys.writeRootFile(paths.coreConfig, encoded, { mode: 0o644 });
}

export async function serviceGuardInstall(
  opts: {
    modelDir?: string;
    url?: string;
    paths: ServicePaths;
    sys?: System;
    fetchImpl?: typeof fetch;
  },
  out: Out,
): Promise<void> {
  const sys = opts.sys ?? realSystem();
  assertRoot(sys, 'install');
  const destDir = serviceGuardModelDir(opts.paths);
  const envUrl = sys.env.KEYFLAP_GUARD_MODEL_URL;
  const baseUrl = opts.url ?? (envUrl && envUrl.length > 0 ? envUrl : undefined);
  if (opts.modelDir === undefined && baseUrl === undefined && verifyModelDir(destDir).ok) {
    out(`Guard model already installed and SHA-256 verified in ${destDir}.\n`);
    return;
  }
  const res = await installGuardModel({
    destDir,
    ...(opts.modelDir !== undefined ? { sourceDir: opts.modelDir } : {}),
    ...(baseUrl !== undefined ? { baseUrl } : {}),
    publicReadable: true,
    ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}),
  });
  out(
    `Installed and SHA-256 verified guard model (${res.files.length} files) into ${res.destDir}.\n`,
  );
}

export async function serviceGuardEnable(
  opts: {
    mode: ActiveIntentGuardMode;
    modelDir?: string;
    paths: ServicePaths;
    m: ServiceManager;
    sys?: System;
  },
  out: Out,
): Promise<void> {
  const sys = opts.sys ?? realSystem();
  assertRoot(sys, 'enable');
  const targetDir = opts.modelDir ?? serviceGuardModelDir(opts.paths);
  const dirProblem = sys.rootOnlyProblem(targetDir, 'directory');
  if (dirProblem) {
    throw new Error(
      `guard model directory ${targetDir} must be owned by root and writable only by root (${dirProblem.detail})`,
    );
  }
  const check = verifyModelDir(targetDir);
  if (!check.ok) {
    throw new Error(
      `guard model in ${targetDir} is not ready (${check.error}); run \`sudo keyflap guard install\` first`,
    );
  }
  const coreObj = readServiceCoreJson(sys, opts.paths);
  coreObj.intentGuard = {
    mode: opts.mode,
    modelDir: targetDir,
  };
  writeServiceCoreJson(sys, opts.paths, coreObj);
  out(`Intent guard enabled in ${opts.mode} mode in ${opts.paths.coreConfig}.\n`);
  await restartCoreIfActive(sys, opts.m, out);
}

export async function serviceGuardDisable(
  opts: { paths: ServicePaths; m: ServiceManager; sys?: System },
  out: Out,
): Promise<void> {
  const sys = opts.sys ?? realSystem();
  assertRoot(sys, 'disable');
  const coreObj = readServiceCoreJson(sys, opts.paths);
  const prev = coreObj.intentGuard as { modelDir?: unknown } | undefined;
  coreObj.intentGuard = {
    mode: 'off',
    ...(typeof prev?.modelDir === 'string' ? { modelDir: prev.modelDir } : {}),
  };
  writeServiceCoreJson(sys, opts.paths, coreObj);
  out(`Intent guard disabled (off) in ${opts.paths.coreConfig}.\n`);
  await restartCoreIfActive(sys, opts.m, out);
}

export function serviceGuardStatus(
  opts: { json: boolean; paths: ServicePaths; sys?: System },
  out: Out,
): GuardStatusReport {
  const sys = opts.sys ?? realSystem();
  const text = sys.readFile(opts.paths.coreConfig);
  if (text === null) {
    throw new Error(`cannot read ${opts.paths.coreConfig}: is Keyflap installed in service mode?`);
  }
  const core = parseCoreConfig(text, sys.platform);
  const cfg = core.intentGuard ?? { mode: 'off' as const };
  const report = buildGuardStatusReport('service', cfg, serviceGuardModelDir(opts.paths));
  out(formatGuardStatus(report, opts.json));
  return report;
}
