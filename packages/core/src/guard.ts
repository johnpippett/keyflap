import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import {
  type ActiveIntentGuardMode,
  DEFAULT_HEAD_B_FIELD_CHARS,
  decideHeadA,
  decideHeadB,
  fitHeadBShell,
  formatHeadAInput,
  GUARD_MODEL_BASE_URL,
  GUARD_MODEL_FILES,
  type GuardModelConfig,
  HEAD_A_LABELS,
  HEAD_B_LABELS,
  type HeadADecisionResult,
  type HeadBActionInput,
  type HeadBDecisionResult,
  type PreparedHeadBParts,
  parseGuardModelConfig,
  prepareHeadBParts,
  renderHeadBParts,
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
  maxHeadAWindows?: number;
  callTimeoutMs?: number;
}

export type GuardTokenizer = {
  encode(text: string): { ids: number[]; attention_mask: number[] };
};

export type GuardTensorData = {
  data: Float32Array;
};

export type GuardSession = {
  run(feeds: Record<string, unknown>): Promise<Record<string, GuardTensorData | undefined>>;
  release(): Promise<void>;
};

export interface CreateIntentGuardEvaluatorOptions {
  mode: ActiveIntentGuardMode;
  config: GuardModelConfig;
  tokenizer: GuardTokenizer;
  createTensor: (data: BigInt64Array, dims: readonly number[]) => unknown;
  session: GuardSession;
  maxHeadAWindows?: number;
  callTimeoutMs?: number;
}

export const DEFAULT_MAX_HEAD_A_WINDOWS = 48;
export const DEFAULT_GUARD_CALL_TIMEOUT_MS = 10_000;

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

function raceWithTimeout<T>(promise: Promise<T>, deadline: number, timeoutMs: number): Promise<T> {
  const remaining = deadline - performance.now();
  if (remaining <= 0) {
    return Promise.reject(new Error(`intent guard call timed out after ${timeoutMs} ms`));
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`intent guard call timed out after ${timeoutMs} ms`));
      }, remaining);
      timer.unref?.();
    }),
  ]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}

class OnnxIntentGuard implements IntentGuardEvaluator {
  readonly mode: ActiveIntentGuardMode;
  private readonly config: GuardModelConfig;
  private readonly tokenizer: GuardTokenizer;
  private readonly createTensor: (data: BigInt64Array, dims: readonly number[]) => unknown;
  private readonly session: GuardSession;
  private readonly headAPrefix: readonly number[];
  private readonly maxHeadAWindows: number;
  private readonly callTimeoutMs: number;
  private queue: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(opts: CreateIntentGuardEvaluatorOptions) {
    this.mode = opts.mode;
    this.config = opts.config;
    this.tokenizer = opts.tokenizer;
    this.createTensor = opts.createTensor;
    this.session = opts.session;
    const maxW = opts.maxHeadAWindows ?? DEFAULT_MAX_HEAD_A_WINDOWS;
    if (!Number.isInteger(maxW) || maxW < 1) {
      throw new Error('intent guard maxHeadAWindows must be a positive integer');
    }
    const timeoutMs = opts.callTimeoutMs ?? DEFAULT_GUARD_CALL_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new Error('intent guard callTimeoutMs must be a positive finite number');
    }
    this.maxHeadAWindows = maxW;
    this.callTimeoutMs = timeoutMs;
    const marker = this.tokenizer.encode('[HEAD_A]').ids;
    this.headAPrefix = marker.slice(1, -1);
  }

  private infer(
    windows: readonly EncodedWindow[],
    deadline: number,
  ): Promise<{
    injectionLogits: number[][];
    actionLogits: number[][];
  }> {
    const run = async () => {
      if (this.closed) {
        throw new Error('intent guard is closed');
      }
      if (performance.now() >= deadline) {
        throw new Error(`intent guard call timed out after ${this.callTimeoutMs} ms`);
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
        input_ids: this.createTensor(inputIds, [batch, seqLen]),
        attention_mask: this.createTensor(mask, [batch, seqLen]),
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
        injectionLogits: rows(injTensor.data, HEAD_A_LABELS.length),
        actionLogits: rows(actTensor.data, HEAD_B_LABELS.length),
      };
    };
    const next = this.queue.then(run, run);
    this.queue = next.then(
      () => {},
      () => {},
    );
    return raceWithTimeout(next, deadline, this.callTimeoutMs);
  }

  private encode(text: string): EncodedWindow {
    const raw = this.tokenizer.encode(text);
    return { ids: raw.ids, attentionMask: raw.attention_mask };
  }

  private fitStringToMaxTokens(
    build: (text: string) => PreparedHeadBParts,
    text: string,
    maxTokens: number,
  ): string {
    if (this.encode(renderHeadBParts(build(text))).ids.length <= maxTokens) return text;
    let lo = 0;
    let hi = text.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      const candidate = text.slice(0, mid).trim();
      if (this.encode(renderHeadBParts(build(candidate))).ids.length <= maxTokens) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    return text.slice(0, lo).trim();
  }

  private fitShellToMaxTokens(parts: PreparedHeadBParts, maxTokens: number): PreparedHeadBParts {
    return fitHeadBShell(parts, (p) => this.encode(renderHeadBParts(p)).ids.length <= maxTokens);
  }

  private encodeHeadBWithBudget(input: HeadBActionInput): EncodedWindow {
    const maxTokens = this.config.max_length;
    const prepared = prepareHeadBParts(input, DEFAULT_HEAD_B_FIELD_CHARS);
    const full = this.encode(renderHeadBParts(prepared));
    if (full.ids.length <= maxTokens) return full;

    const base = this.fitShellToMaxTokens(prepared, maxTokens);
    const shellTokens = this.encode(renderHeadBParts(base)).ids.length;
    const available = Math.max(0, maxTokens - shellTokens);

    if (prepared.steps.length === 0) {
      const intent = this.fitStringToMaxTokens(
        (t) => ({ ...base, intent: t }),
        prepared.intent,
        maxTokens,
      );
      return this.encode(renderHeadBParts({ ...base, intent }));
    }

    const stepsOnlyTokens = Math.max(
      0,
      this.encode(renderHeadBParts({ ...base, steps: prepared.steps })).ids.length - shellTokens,
    );
    const stepsShare = Math.min(stepsOnlyTokens, Math.floor(available * 0.35));
    const intentBudget = Math.max(shellTokens, maxTokens - stepsShare);
    let intent = this.fitStringToMaxTokens(
      (t) => ({ ...base, intent: t }),
      prepared.intent,
      intentBudget,
    );

    const steps = [...prepared.steps];
    while (
      steps.length > 0 &&
      this.encode(renderHeadBParts({ ...base, intent, steps })).ids.length > maxTokens
    ) {
      steps.shift();
    }

    const finalText = renderHeadBParts({ ...base, intent, steps });
    const encoded = this.encode(finalText);
    if (encoded.ids.length <= maxTokens) return encoded;
    intent = this.fitStringToMaxTokens((t) => ({ ...base, intent: t }), intent, maxTokens);
    return this.encode(renderHeadBParts({ ...base, intent, steps }));
  }

  async scorePage(pageText: string): Promise<HeadAEvaluation> {
    const t0 = performance.now();
    const deadline = t0 + this.callTimeoutMs;
    const formatted = formatHeadAInput(pageText);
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
    let targetWindows = windows;
    if (windows.length > this.maxHeadAWindows) {
      if (this.mode === 'enforce') {
        throw new Error(
          `intent guard Head A exceeded maximum window limit (${windows.length} > ${this.maxHeadAWindows})`,
        );
      }
      targetWindows = windows.slice(0, this.maxHeadAWindows);
    }
    const cal = this.config.calibration;
    let worst: HeadADecisionResult | undefined;
    for (let i = 0; i < targetWindows.length; i += HEAD_A_BATCH) {
      if (performance.now() >= deadline) {
        throw new Error(`intent guard call timed out after ${this.callTimeoutMs} ms`);
      }
      const { injectionLogits } = await this.infer(
        targetWindows.slice(i, i + HEAD_A_BATCH),
        deadline,
      );
      for (const logits of injectionLogits) {
        const res = decideHeadA(logits, cal.temp_a, cal.injection_threshold);
        if (!worst || res.probabilities.INJECTION > worst.probabilities.INJECTION) worst = res;
      }
    }
    if (!worst) throw new Error('intent guard scored no page windows');
    return { ...worst, windows: targetWindows.length, latencyMs: elapsedMs(t0) };
  }

  async scoreAction(input: HeadBActionInput): Promise<HeadBEvaluation> {
    const t0 = performance.now();
    const deadline = t0 + this.callTimeoutMs;
    const enc = this.encodeHeadBWithBudget(input);
    const { ids, attentionMask } = truncateEncodedTokens(
      enc.ids,
      enc.attentionMask,
      this.config.max_length,
    );
    const { actionLogits } = await this.infer([{ ids, attentionMask }], deadline);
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

export function createIntentGuardEvaluator(
  opts: CreateIntentGuardEvaluatorOptions,
): IntentGuardEvaluator {
  return new OnnxIntentGuard(opts);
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
    createTensor: (data, dims) => new ort.Tensor('int64', data, [...dims]),
    session: session as unknown as GuardSession,
    ...(opts.maxHeadAWindows !== undefined ? { maxHeadAWindows: opts.maxHeadAWindows } : {}),
    ...(opts.callTimeoutMs !== undefined ? { callTimeoutMs: opts.callTimeoutMs } : {}),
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
const MAX_MODEL_REDIRECTS = 10;

function parseAllowedModelUrl(rawUrl: string, requireHttps = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`invalid guard model URL: "${rawUrl}"`);
  }
  if (requireHttps && parsed.protocol !== 'https:') {
    throw new Error('guard model download redirect must stay on https://');
  }
  if (
    parsed.protocol !== 'https:' &&
    !(parsed.protocol === 'http:' && LOCAL_HOSTS.has(parsed.hostname))
  ) {
    throw new Error('guard model download URL must use https://');
  }
  return parsed;
}

export function validateModelBaseUrl(rawUrl: string): string {
  return parseAllowedModelUrl(rawUrl).href.replace(/\/+$/, '');
}

async function fetchGuardAsset(
  fetchFn: typeof fetch,
  url: string,
  filename: string,
): Promise<Response> {
  const requireHttps = new URL(url).protocol === 'https:';
  let currentUrl = url;
  for (let redirects = 0; redirects <= MAX_MODEL_REDIRECTS; redirects += 1) {
    const res = await fetchFn(currentUrl, { redirect: 'manual' });
    if (res.type === 'opaqueredirect') {
      throw new Error(`refusing unverified redirect for ${filename}`);
    }
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      const location = res.headers.get('location');
      if (!location) {
        throw new Error(`download failed for ${filename}: HTTP ${res.status} without location`);
      }
      if (redirects === MAX_MODEL_REDIRECTS) {
        throw new Error(`too many redirects downloading ${filename}`);
      }
      currentUrl = parseAllowedModelUrl(new URL(location, currentUrl).href, requireHttps).href;
      continue;
    }
    if (res.url) {
      try {
        parseAllowedModelUrl(res.url, requireHttps);
      } catch (err) {
        await res.body?.cancel().catch(() => {});
        throw err;
      }
    }
    return res;
  }
  throw new Error(`too many redirects downloading ${filename}`);
}

function readLocalModelFile(sourceDir: string, filename: string, expectedBytes: number): Buffer {
  const srcPath = join(sourceDir, filename);
  const flags =
    constants.O_RDONLY |
    constants.O_NOFOLLOW |
    (constants.O_NONBLOCK ?? 0) |
    (constants.O_NOCTTY ?? 0);
  let fd: number;
  try {
    fd = openSync(srcPath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new Error(`missing ${filename} in ${sourceDir}`);
    }
    if (code === 'ELOOP') {
      throw new Error(`${srcPath} must be a regular non-symlink file`);
    }
    throw new Error(`cannot open ${filename} in ${sourceDir}: ${code ?? 'error'}`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`${srcPath} must be a regular non-symlink file`);
    }
    if (st.size !== expectedBytes) {
      throw new Error(`${filename} size mismatch: expected ${expectedBytes} bytes, got ${st.size}`);
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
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
        buf = readLocalModelFile(opts.sourceDir, spec.filename, spec.bytes);
      } else {
        const url = `${baseUrl}/${spec.filename}`;
        const res = await fetchGuardAsset(fetchFn, url, spec.filename);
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
