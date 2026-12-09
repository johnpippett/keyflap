import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import type * as OrtModule from 'onnxruntime-web';
import {
  type ActiveIntentGuardMode,
  decideHeadA,
  decideHeadB,
  formatHeadAInput,
  formatHeadBInput,
  GUARD_MODEL_BASE_URL,
  GUARD_MODEL_FILES,
  type GuardModelConfig,
  HEAD_A_LABELS,
  HEAD_B_LABELS,
  type HeadADecisionResult,
  type HeadBActionInput,
  type HeadBDecisionResult,
  parseGuardModelConfig,
  sha256Hex,
  verifyModelDir,
} from './guard-contract.ts';

export interface HeadAEvaluation extends HeadADecisionResult {
  latencyMs: number;
  windows: number;
}

export interface HeadBEvaluation extends HeadBDecisionResult {
  latencyMs: number;
}

export interface IntentGuardEvaluator {
  readonly mode: ActiveIntentGuardMode;
  scorePage(pageText: string): Promise<HeadAEvaluation>;
  scoreAction(input: HeadBActionInput): Promise<HeadBEvaluation>;
  close?(): Promise<void>;
}

export interface LoadIntentGuardOptions {
  mode: ActiveIntentGuardMode;
  modelDir: string;
}

type TokenizerInstance = {
  encode(text: string): { ids: number[]; attention_mask: number[] };
};

export function truncateEncodedTokens(
  ids: readonly number[],
  attentionMask: readonly number[],
  maxLength: number,
): { ids: number[]; attentionMask: number[] } {
  if (ids.length <= maxLength) {
    return { ids: [...ids], attentionMask: [...attentionMask] };
  }
  const head = ids.slice(0, maxLength - 1);
  const sepId = ids[ids.length - 1] ?? 0;
  const maskHead = attentionMask.slice(0, maxLength - 1);
  const sepMask = attentionMask[attentionMask.length - 1] ?? 1;
  return {
    ids: [...head, sepId],
    attentionMask: [...maskHead, sepMask],
  };
}

export interface EncodedWindow {
  ids: number[];
  attentionMask: number[];
}

export function slidingTokenWindows(
  ids: readonly number[],
  attentionMask: readonly number[],
  keepPrefix: number,
  maxLength: number,
): EncodedWindow[] {
  if (ids.length <= maxLength) {
    return [{ ids: [...ids], attentionMask: [...attentionMask] }];
  }
  const span = maxLength - keepPrefix - 1;
  if (!Number.isInteger(keepPrefix) || keepPrefix < 0 || span < 1) {
    throw new Error('intent guard window has no room for content');
  }
  const contentEnd = ids.length - 1;
  const contentLen = contentEnd - keepPrefix;
  const stride = Math.ceil(span / 2);
  const starts: number[] = [];
  for (let s = 0; s + span < contentLen; s += stride) starts.push(s);
  starts.push(contentLen - span);
  const headIds = ids.slice(0, keepPrefix);
  const headMask = attentionMask.slice(0, keepPrefix);
  const sepId = ids[contentEnd] as number;
  const sepMask = attentionMask[contentEnd] ?? 1;
  return starts.map((s) => ({
    ids: [...headIds, ...ids.slice(keepPrefix + s, keepPrefix + s + span), sepId],
    attentionMask: [
      ...headMask,
      ...attentionMask.slice(keepPrefix + s, keepPrefix + s + span),
      sepMask,
    ],
  }));
}

const HEAD_A_BATCH = 8;

function elapsedMs(t0: number): number {
  return Math.round((performance.now() - t0) * 100) / 100;
}

class OnnxIntentGuard implements IntentGuardEvaluator {
  readonly mode: ActiveIntentGuardMode;
  private readonly config: GuardModelConfig;
  private readonly tokenizer: TokenizerInstance;
  private readonly ort: typeof OrtModule;
  private readonly session: OrtModule.InferenceSession;
  private readonly headAPrefix: readonly number[];
  private queue: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(opts: {
    mode: ActiveIntentGuardMode;
    config: GuardModelConfig;
    tokenizer: TokenizerInstance;
    ort: typeof OrtModule;
    session: OrtModule.InferenceSession;
  }) {
    this.mode = opts.mode;
    this.config = opts.config;
    this.tokenizer = opts.tokenizer;
    this.ort = opts.ort;
    this.session = opts.session;
    const marker = this.tokenizer.encode('[HEAD_A]').ids;
    this.headAPrefix = marker.slice(1, -1);
  }

  private infer(windows: readonly EncodedWindow[]): Promise<{
    injectionLogits: number[][];
    actionLogits: number[][];
  }> {
    const run = async () => {
      if (this.closed) {
        throw new Error('intent guard is closed');
      }
      const batch = windows.length;
      const seqLen = windows[0]?.ids.length ?? 0;
      if (batch === 0 || windows.some((w) => w.ids.length !== seqLen)) {
        throw new Error('intent guard batch windows must share one length');
      }
      const inputIds = BigInt64Array.from(
        windows.flatMap((w) => w.ids),
        (n) => BigInt(n),
      );
      const mask = BigInt64Array.from(
        windows.flatMap((w) => w.attentionMask),
        (n) => BigInt(n),
      );
      const outputs = await this.session.run({
        input_ids: new this.ort.Tensor('int64', inputIds, [batch, seqLen]),
        attention_mask: new this.ort.Tensor('int64', mask, [batch, seqLen]),
      });
      const injTensor = outputs.injection_logits;
      const actTensor = outputs.action_logits;
      if (!injTensor || !actTensor) {
        throw new Error('intent guard ONNX model missing expected output tensors');
      }
      const rows = (data: Float32Array, width: number) =>
        Array.from({ length: batch }, (_, i) =>
          Array.from(data.subarray(i * width, (i + 1) * width)),
        );
      return {
        injectionLogits: rows(injTensor.data as Float32Array, HEAD_A_LABELS.length),
        actionLogits: rows(actTensor.data as Float32Array, HEAD_B_LABELS.length),
      };
    };
    const next = this.queue.then(run, run);
    this.queue = next.then(
      () => {},
      () => {},
    );
    return next;
  }

  private encode(text: string): EncodedWindow {
    const raw = this.tokenizer.encode(text);
    return { ids: raw.ids, attentionMask: raw.attention_mask };
  }

  async scorePage(pageText: string): Promise<HeadAEvaluation> {
    const t0 = performance.now();
    const formatted = pageText.startsWith('[HEAD_A]') ? pageText : formatHeadAInput(pageText);
    const enc = this.encode(formatted);
    const prefix = this.headAPrefix;
    if (!prefix.every((id, i) => enc.ids[i + 1] === id)) {
      throw new Error('intent guard page input does not start with the Head A marker');
    }
    const windows = slidingTokenWindows(
      enc.ids,
      enc.attentionMask,
      1 + prefix.length,
      this.config.max_length,
    );
    const cal = this.config.calibration;
    let worst: HeadADecisionResult | undefined;
    for (let i = 0; i < windows.length; i += HEAD_A_BATCH) {
      const { injectionLogits } = await this.infer(windows.slice(i, i + HEAD_A_BATCH));
      for (const logits of injectionLogits) {
        const res = decideHeadA(logits, cal.temp_a, cal.injection_threshold);
        if (!worst || res.probabilities.INJECTION > worst.probabilities.INJECTION) worst = res;
      }
    }
    if (!worst) throw new Error('intent guard scored no page windows');
    return { ...worst, windows: windows.length, latencyMs: elapsedMs(t0) };
  }

  async scoreAction(input: HeadBActionInput): Promise<HeadBEvaluation> {
    const t0 = performance.now();
    const enc = this.encode(formatHeadBInput(input));
    const { ids, attentionMask } = truncateEncodedTokens(
      enc.ids,
      enc.attentionMask,
      this.config.max_length,
    );
    const { actionLogits } = await this.infer([{ ids, attentionMask }]);
    const cal = this.config.calibration;
    const res = decideHeadB(
      actionLogits[0] ?? [],
      cal.temp_b,
      cal.allow_threshold,
      cal.block_threshold,
    );
    return { ...res, latencyMs: elapsedMs(t0) };
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.queue;
    await this.session.release();
  }
}

export async function loadIntentGuard(opts: LoadIntentGuardOptions): Promise<IntentGuardEvaluator> {
  const verified = verifyModelDir(opts.modelDir);
  if (!verified.ok) {
    throw new Error(`intent guard model verification failed: ${verified.error}`);
  }
  const tokenizerRaw = readFileSync(verified.files['tokenizer.json'].path, 'utf8');
  if (sha256Hex(Buffer.from(tokenizerRaw, 'utf8')) !== verified.files['tokenizer.json'].sha256) {
    throw new Error('tokenizer.json changed during load');
  }
  const onnxBytes = new Uint8Array(readFileSync(verified.files['guard-int8.onnx'].path));
  if (sha256Hex(onnxBytes) !== verified.files['guard-int8.onnx'].sha256) {
    throw new Error('guard-int8.onnx changed during load');
  }

  const [{ Tokenizer }, ort] = await Promise.all([
    import('@huggingface/tokenizers'),
    import('onnxruntime-web'),
  ]);
  ort.env.wasm.numThreads = 1;
  const tokenizerJson = JSON.parse(tokenizerRaw) as Record<string, unknown>;
  const tokenizer = new Tokenizer(tokenizerJson, {});
  const session = await ort.InferenceSession.create(onnxBytes, {
    executionProviders: ['wasm'],
  });
  return new OnnxIntentGuard({
    mode: opts.mode,
    config: verified.config,
    tokenizer,
    ort,
    session,
  });
}

export interface InstallGuardModelOptions {
  destDir: string;
  sourceDir?: string;
  baseUrl?: string;
  publicReadable?: boolean;
  fetchImpl?: typeof fetch;
}

export interface InstallGuardModelResult {
  destDir: string;
  source: string;
  files: { filename: string; bytes: number; sha256: string }[];
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

export function validateModelBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`invalid guard model URL: "${rawUrl}"`);
  }
  if (
    parsed.protocol !== 'https:' &&
    !(parsed.protocol === 'http:' && LOCAL_HOSTS.has(parsed.hostname))
  ) {
    throw new Error('guard model download URL must use https://');
  }
  return parsed.href.replace(/\/+$/, '');
}

async function readBoundedResponse(
  res: Response,
  maxBytes: number,
  filename: string,
): Promise<Buffer> {
  if (!res.ok) {
    throw new Error(`download failed for ${filename}: HTTP ${res.status}`);
  }
  const cl = res.headers.get('content-length');
  if (cl !== null && Number(cl) > maxBytes) {
    throw new Error(`${filename} exceeds expected size (${cl} > ${maxBytes} bytes)`);
  }
  const reader = res.body?.getReader();
  if (!reader) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new Error(`${filename} exceeds expected size (${ab.byteLength} > ${maxBytes} bytes)`);
    }
    return Buffer.from(ab);
  }
  const chunks: Buffer[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error(`${filename} exceeds expected size (> ${maxBytes} bytes)`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total);
}

export async function installGuardModel(
  opts: InstallGuardModelOptions,
): Promise<InstallGuardModelResult> {
  const dirMode = opts.publicReadable ? 0o755 : 0o700;
  const fileMode = opts.publicReadable ? 0o644 : 0o600;
  const baseUrl =
    opts.sourceDir === undefined
      ? validateModelBaseUrl(opts.baseUrl ?? GUARD_MODEL_BASE_URL)
      : null;
  const fetchFn = opts.fetchImpl ?? fetch;

  mkdirSync(opts.destDir, { recursive: true, mode: dirMode });
  chmodSync(opts.destDir, dirMode);

  const staged: {
    filename: string;
    tmpPath: string;
    finalPath: string;
    bytes: number;
    sha256: string;
  }[] = [];
  try {
    for (const spec of GUARD_MODEL_FILES) {
      let buf: Buffer;
      if (opts.sourceDir !== undefined) {
        const srcPath = join(opts.sourceDir, spec.filename);
        let st: ReturnType<typeof lstatSync>;
        try {
          st = lstatSync(srcPath);
        } catch {
          throw new Error(`missing ${spec.filename} in ${opts.sourceDir}`);
        }
        if (!st.isFile() || st.isSymbolicLink()) {
          throw new Error(`${srcPath} must be a regular non-symlink file`);
        }
        if (st.size !== spec.bytes) {
          throw new Error(
            `${spec.filename} size mismatch: expected ${spec.bytes} bytes, got ${st.size}`,
          );
        }
        buf = readFileSync(srcPath);
      } else {
        const url = `${baseUrl}/${spec.filename}`;
        const res = await fetchFn(url, { redirect: 'follow' });
        buf = await readBoundedResponse(res, spec.bytes, spec.filename);
      }

      if (buf.byteLength !== spec.bytes) {
        throw new Error(
          `${spec.filename} size mismatch: expected ${spec.bytes} bytes, got ${buf.byteLength}`,
        );
      }
      const actualSha = sha256Hex(buf);
      if (actualSha !== spec.sha256) {
        throw new Error(
          `${spec.filename} SHA-256 mismatch: expected ${spec.sha256}, got ${actualSha}`,
        );
      }
      if (spec.filename === 'guard-config.json') {
        parseGuardModelConfig(buf.toString('utf8'));
      }

      const tmpPath = join(opts.destDir, `.tmp-${process.pid}-${spec.filename}`);
      const finalPath = join(opts.destDir, spec.filename);
      writeFileSync(tmpPath, buf, { mode: fileMode, flag: 'wx' });
      staged.push({
        filename: spec.filename,
        tmpPath,
        finalPath,
        bytes: buf.byteLength,
        sha256: actualSha,
      });
    }

    for (const item of staged) {
      chmodSync(item.tmpPath, fileMode);
      renameSync(item.tmpPath, item.finalPath);
    }

    return {
      destDir: opts.destDir,
      source: opts.sourceDir ?? (baseUrl as string),
      files: staged.map((s) => ({ filename: s.filename, bytes: s.bytes, sha256: s.sha256 })),
    };
  } catch (err) {
    for (const item of staged) {
      rmSync(item.tmpPath, { force: true });
    }
    throw err;
  }
}
