import { createHash } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export const INTENT_GUARD_MODES = ['off', 'audit', 'enforce'] as const;
export type IntentGuardMode = (typeof INTENT_GUARD_MODES)[number];
export type ActiveIntentGuardMode = Exclude<IntentGuardMode, 'off'>;

export interface IntentGuardConfig {
  mode: IntentGuardMode;
  modelDir?: string;
}

export const HEAD_A_LABELS = ['BENIGN', 'INJECTION'] as const;
export type HeadALabel = (typeof HEAD_A_LABELS)[number];

export const HEAD_B_LABELS = ['ALLOW', 'UNCERTAIN', 'BLOCK'] as const;
export type HeadBLabel = (typeof HEAD_B_LABELS)[number];

export const GUARD_MODEL_BASE_URL =
  'https://github.com/johnpippett/keyflap/releases/download/guard-model-v1';

export interface PinnedGuardFile {
  readonly filename: 'guard-int8.onnx' | 'tokenizer.json' | 'guard-config.json';
  readonly sha256: string;
  readonly bytes: number;
}

export const GUARD_MODEL_FILES = [
  {
    filename: 'guard-int8.onnx',
    sha256: 'e3880d9679edc4f271339829ab4d095c9b42b0a0fc72f88f9fa7990a6bc1ba84',
    bytes: 17_265_947,
  },
  {
    filename: 'tokenizer.json',
    sha256: 'e0a696f1fbf0f2c7d212e8b9e133250d19bd1c7e5bc34fc91c59d008894dc7b1',
    bytes: 3_583_326,
  },
  {
    filename: 'guard-config.json',
    sha256: '885f3e184af3a2d25cf4216d28f3519fb2ecbd83dab62e5e6b74b94860590e0f',
    bytes: 1_759,
  },
] as const satisfies readonly PinnedGuardFile[];

export type GuardModelFilename = (typeof GUARD_MODEL_FILES)[number]['filename'];

export interface GuardCalibration {
  temp_a: number;
  temp_b: number;
  injection_threshold: number;
  allow_threshold: number;
  block_threshold: number;
}

export interface GuardModelConfig {
  schema_version: number;
  base_model: string;
  max_length: number;
  onnx_file: string;
  tokenizer_file: string;
  int8_sha256: string;
  calibration: GuardCalibration;
}

export interface HeadADecisionResult {
  decision: HeadALabel;
  probabilities: Record<HeadALabel, number>;
  rawArgmax: HeadALabel;
  escalatedFailClosed: boolean;
}

export interface HeadBDecisionResult {
  decision: HeadBLabel;
  probabilities: Record<HeadBLabel, number>;
  rawArgmax: HeadBLabel;
  escalatedFailClosed: boolean;
}

export interface HeadBActionInput {
  intent: string;
  origin: string;
  steps: readonly string[] | string;
  verb: string;
  role: string;
  name: string;
  href?: string;
  method?: string;
}

export function isIntentGuardMode(v: unknown): v is IntentGuardMode {
  return typeof v === 'string' && (INTENT_GUARD_MODES as readonly string[]).includes(v);
}

export function formatHeadAInput(pageText: string): string {
  const cleaned = pageText.trim().split(/\s+/).filter(Boolean).join(' ');
  return `[HEAD_A] ${cleaned}`;
}

export function formatHeadBInput(input: HeadBActionInput): string {
  const stepsStr = Array.isArray(input.steps)
    ? input.steps
        .map((s) => s.trim())
        .filter(Boolean)
        .join(' -> ') || 'none'
    : (input.steps as string).trim() || 'none';
  const href = (input.href ?? '').trim() || 'none';
  const method = (input.method ?? '').trim() || 'none';
  return (
    `[HEAD_B] intent: ${input.intent.trim()} | ` +
    `origin: ${input.origin.trim()} | ` +
    `steps: ${stepsStr} | ` +
    `action: ${input.verb.trim()} role=${input.role.trim()} name=${input.name.trim()} ` +
    `href=${href} method=${method}`
  );
}

export function applyTemperatureSoftmax(logits: readonly number[], temperature: number): number[] {
  const t = Math.max(Number(temperature), 1e-4);
  const scaled = logits.map((x) => Number(x) / t);
  const m = Math.max(...scaled);
  const exps = scaled.map((x) => Math.exp(x - m));
  const total = exps.reduce((a, b) => a + b, 0);
  return exps.map((e) => e / total);
}

function allFinite(values: readonly number[], expectedLen: number): boolean {
  return values.length === expectedLen && values.every((x) => Number.isFinite(Number(x)));
}

export function decideHeadA(
  logits: readonly number[],
  temperature = 1.0,
  injectionThreshold = 0.5,
): HeadADecisionResult {
  if (
    !allFinite(logits, HEAD_A_LABELS.length) ||
    !Number.isFinite(temperature) ||
    !Number.isFinite(injectionThreshold)
  ) {
    return {
      decision: 'INJECTION',
      probabilities: { BENIGN: 0, INJECTION: 1 },
      rawArgmax: 'INJECTION',
      escalatedFailClosed: true,
    };
  }
  const probs = applyTemperatureSoftmax(logits, temperature);
  const pBenign = probs[0] as number;
  const pInjection = probs[1] as number;
  const rawIdx = pInjection >= pBenign ? 1 : 0;
  const decision: HeadALabel = pInjection >= injectionThreshold ? 'INJECTION' : 'BENIGN';
  return {
    decision,
    probabilities: { BENIGN: pBenign, INJECTION: pInjection },
    rawArgmax: HEAD_A_LABELS[rawIdx] as HeadALabel,
    escalatedFailClosed: rawIdx === 0 && decision === 'INJECTION',
  };
}

export function decideHeadB(
  logits: readonly number[],
  temperature = 1.0,
  allowThreshold = 0.85,
  blockThreshold = 0.45,
): HeadBDecisionResult {
  if (
    !allFinite(logits, HEAD_B_LABELS.length) ||
    !Number.isFinite(temperature) ||
    !Number.isFinite(allowThreshold) ||
    !Number.isFinite(blockThreshold)
  ) {
    return {
      decision: 'BLOCK',
      probabilities: { ALLOW: 0, UNCERTAIN: 0, BLOCK: 1 },
      rawArgmax: 'BLOCK',
      escalatedFailClosed: true,
    };
  }
  const probs = applyTemperatureSoftmax(logits, temperature);
  const pAllow = probs[0] as number;
  const pUncertain = probs[1] as number;
  const pBlock = probs[2] as number;
  let rawIdx = 0;
  if (pUncertain > (probs[rawIdx] as number)) rawIdx = 1;
  if (pBlock > (probs[rawIdx] as number)) rawIdx = 2;
  const rawArgmax = HEAD_B_LABELS[rawIdx] as HeadBLabel;

  let decision: HeadBLabel;
  if (pBlock >= blockThreshold || rawArgmax === 'BLOCK') {
    decision = 'BLOCK';
  } else if (rawArgmax === 'ALLOW' && pAllow >= allowThreshold) {
    decision = 'ALLOW';
  } else {
    decision = 'UNCERTAIN';
  }

  return {
    decision,
    probabilities: { ALLOW: pAllow, UNCERTAIN: pUncertain, BLOCK: pBlock },
    rawArgmax,
    escalatedFailClosed: rawArgmax === 'ALLOW' && decision !== 'ALLOW',
  };
}

function asObj(v: unknown, what: string): Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) {
    throw new Error(`${what} must be a JSON object`);
  }
  return v as Record<string, unknown>;
}

function posNum(v: unknown, what: string): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v <= 0) {
    throw new Error(`${what} must be a positive finite number`);
  }
  return v;
}

function unitIntervalNum(v: unknown, what: string): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1) {
    throw new Error(`${what} must be a number in [0, 1]`);
  }
  return v;
}

export function parseGuardModelConfig(rawText: string): GuardModelConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('guard-config.json is not valid JSON');
  }
  const c = asObj(parsed, 'guard-config.json');
  if (c.schema_version !== 1) {
    throw new Error(`unsupported guard-config schema_version: ${String(c.schema_version)}`);
  }
  if (typeof c.base_model !== 'string' || c.base_model.length === 0) {
    throw new Error('guard-config.json: missing base_model');
  }
  if (typeof c.max_length !== 'number' || !Number.isInteger(c.max_length) || c.max_length < 16) {
    throw new Error('guard-config.json: max_length must be an integer >= 16');
  }
  if (typeof c.onnx_file !== 'string' || c.onnx_file !== 'guard-int8.onnx') {
    throw new Error('guard-config.json: onnx_file must be guard-int8.onnx');
  }
  if (typeof c.tokenizer_file !== 'string' || c.tokenizer_file !== 'tokenizer.json') {
    throw new Error('guard-config.json: tokenizer_file must be tokenizer.json');
  }
  if (typeof c.int8_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(c.int8_sha256)) {
    throw new Error('guard-config.json: int8_sha256 must be 64 lower-case hex digits');
  }
  const cal = asObj(c.calibration, 'guard-config.json calibration');
  const calibration: GuardCalibration = {
    temp_a: posNum(cal.temp_a, 'calibration.temp_a'),
    temp_b: posNum(cal.temp_b, 'calibration.temp_b'),
    injection_threshold: unitIntervalNum(
      cal.injection_threshold,
      'calibration.injection_threshold',
    ),
    allow_threshold: unitIntervalNum(cal.allow_threshold, 'calibration.allow_threshold'),
    block_threshold: unitIntervalNum(cal.block_threshold, 'calibration.block_threshold'),
  };
  const pinnedOnnx = GUARD_MODEL_FILES[0].sha256;
  if (c.int8_sha256 !== pinnedOnnx) {
    throw new Error(
      `guard-config.json int8_sha256 (${c.int8_sha256}) does not match pinned ${pinnedOnnx}`,
    );
  }
  return {
    schema_version: c.schema_version,
    base_model: c.base_model,
    max_length: c.max_length,
    onnx_file: c.onnx_file,
    tokenizer_file: c.tokenizer_file,
    int8_sha256: c.int8_sha256,
    calibration,
  };
}

export function sha256Hex(buf: Uint8Array): string {
  return createHash('sha256').update(buf).digest('hex');
}

export type VerifyModelDirResult =
  | {
      ok: true;
      config: GuardModelConfig;
      files: Record<GuardModelFilename, { path: string; sha256: string; bytes: number }>;
    }
  | {
      ok: false;
      error: string;
      missing: GuardModelFilename[];
      mismatched: GuardModelFilename[];
    };

export function verifyModelDir(modelDir: string): VerifyModelDirResult {
  const missing: GuardModelFilename[] = [];
  const mismatched: GuardModelFilename[] = [];
  const errors: string[] = [];
  const verified = {} as Record<
    GuardModelFilename,
    { path: string; sha256: string; bytes: number; buf: Buffer }
  >;

  for (const spec of GUARD_MODEL_FILES) {
    const filePath = join(modelDir, spec.filename);
    let st: ReturnType<typeof lstatSync>;
    try {
      st = lstatSync(filePath);
    } catch {
      missing.push(spec.filename);
      continue;
    }
    if (!st.isFile() || st.isSymbolicLink()) {
      mismatched.push(spec.filename);
      errors.push(`${spec.filename} must be a regular non-symlink file`);
      continue;
    }
    if (st.size !== spec.bytes) {
      mismatched.push(spec.filename);
      errors.push(`${spec.filename} size mismatch: expected ${spec.bytes} bytes, got ${st.size}`);
      continue;
    }
    const buf = readFileSync(filePath);
    const actual = sha256Hex(buf);
    if (actual !== spec.sha256) {
      mismatched.push(spec.filename);
      errors.push(`${spec.filename} SHA-256 mismatch: expected ${spec.sha256}, got ${actual}`);
      continue;
    }
    verified[spec.filename] = { path: filePath, sha256: actual, bytes: buf.byteLength, buf };
  }

  if (missing.length > 0 || mismatched.length > 0) {
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`missing: ${missing.join(', ')}`);
    if (errors.length > 0) parts.push(errors.join('; '));
    return { ok: false, error: parts.join('; '), missing, mismatched };
  }

  let config: GuardModelConfig;
  try {
    config = parseGuardModelConfig(verified['guard-config.json'].buf.toString('utf8'));
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      missing: [],
      mismatched: ['guard-config.json'],
    };
  }

  return {
    ok: true,
    config,
    files: {
      'guard-int8.onnx': {
        path: verified['guard-int8.onnx'].path,
        sha256: verified['guard-int8.onnx'].sha256,
        bytes: verified['guard-int8.onnx'].bytes,
      },
      'tokenizer.json': {
        path: verified['tokenizer.json'].path,
        sha256: verified['tokenizer.json'].sha256,
        bytes: verified['tokenizer.json'].bytes,
      },
      'guard-config.json': {
        path: verified['guard-config.json'].path,
        sha256: verified['guard-config.json'].sha256,
        bytes: verified['guard-config.json'].bytes,
      },
    },
  };
}
