import { readFileSync } from 'node:fs';

interface SignerCoreExports {
  memory: WebAssembly.Memory;
  in_buf_ptr: () => number;
  in_buf_cap: () => number;
  out_buf_ptr: () => number;
  out_buf_cap: () => number;
  wasm_base32_decode: (inLen: number) => number;
  wasm_base32_encode: (inLen: number) => number;
  wasm_hotp_code: (macLen: number, digits: number) => number;
  wasm_totp_counter: (nowMs: bigint, period: number) => bigint;
  wasm_validate_totp_params: (
    keyLen: number,
    algId: number,
    digits: number,
    period: number,
  ) => number;
  wasm_check_strong_requirement: (flags: number, issuedAt: bigint, expiresAt: bigint) => number;
  wasm_check_grant_creation: (
    flags: number,
    kind: number,
    issuedAt: bigint,
    until: bigint,
  ) => number;
  wasm_check_grant_use: (
    now: bigint,
    grantUntil: bigint,
    issuedAt: bigint,
    expiresAt: bigint,
    flags: number,
  ) => number;
  wasm_host_matches_risk_entry: (hostLen: number, entryLen: number) => number;
}

const WASM_FILE = new URL('./verified/signer_core.wasm', import.meta.url);

interface LoadedCore {
  exports: SignerCoreExports;
  inPtr: number;
  inCap: number;
  outPtr: number;
  outCap: number;
}

let cachedCore: LoadedCore | undefined;

function loadCore(): LoadedCore {
  if (cachedCore !== undefined) return cachedCore;
  const bytes = readFileSync(WASM_FILE);
  const mod = new WebAssembly.Module(bytes);
  const instance = new WebAssembly.Instance(mod, {});
  const exports = instance.exports as unknown as SignerCoreExports;
  const inPtr = exports.in_buf_ptr() >>> 0;
  const inCap = exports.in_buf_cap() >>> 0;
  const outPtr = exports.out_buf_ptr() >>> 0;
  const outCap = exports.out_buf_cap() >>> 0;
  cachedCore = { exports, inPtr, inCap, outPtr, outCap };
  return cachedCore;
}

function toSafeBigInt(value: number): bigint | null {
  if (!Number.isSafeInteger(value)) return null;
  return BigInt(value);
}

export function verifiedBase32Decode(input: string): Buffer | null {
  const core = loadCore();
  const byteLen = Buffer.byteLength(input, 'utf8');
  if (byteLen > core.inCap) return null;
  const inView = new Uint8Array(core.exports.memory.buffer, core.inPtr, core.inCap);
  const written = Buffer.from(inView.buffer, inView.byteOffset, core.inCap).write(input, 0, 'utf8');
  if (written !== byteLen) return null;
  const outLen = core.exports.wasm_base32_decode(byteLen);
  if (outLen < 0 || outLen > core.outCap) return null;
  const outView = new Uint8Array(core.exports.memory.buffer, core.outPtr, outLen);
  return Buffer.from(outView);
}

export function verifiedBase32Encode(bytes: Uint8Array): string {
  const core = loadCore();
  if (bytes.byteLength > 8192 || bytes.byteLength > core.inCap) {
    throw new RangeError('base32 input too large');
  }
  const inView = new Uint8Array(core.exports.memory.buffer, core.inPtr, core.inCap);
  inView.set(bytes, 0);
  const outLen = core.exports.wasm_base32_encode(bytes.byteLength);
  if (outLen < 0 || outLen > core.outCap) {
    throw new Error('base32 encode failed');
  }
  return Buffer.from(core.exports.memory.buffer, core.outPtr, outLen).toString('ascii');
}

export function verifiedHotpCodeFromMac(mac: Uint8Array, digits: number): string | null {
  if (!Number.isInteger(digits) || digits < 0) return null;
  const core = loadCore();
  if (mac.byteLength > core.inCap) return null;
  const inView = new Uint8Array(core.exports.memory.buffer, core.inPtr, core.inCap);
  inView.set(mac, 0);
  const outLen = core.exports.wasm_hotp_code(mac.byteLength, digits);
  if (outLen <= 0 || outLen > core.outCap) return null;
  return Buffer.from(core.exports.memory.buffer, core.outPtr, outLen).toString('ascii');
}

export function verifiedTotpCounter(nowMs: number, period: number): number | null {
  if (!Number.isFinite(nowMs) || !Number.isInteger(period) || period < 0) return null;
  const floorMs = Math.floor(nowMs);
  const nowBig = toSafeBigInt(floorMs);
  if (nowBig === null) return null;
  const core = loadCore();
  const counter = core.exports.wasm_totp_counter(nowBig, period);
  if (counter < 0n || counter > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(counter);
}

export function verifiedValidateTotpParams(
  keyLen: number,
  algId: number,
  digits: number,
  period: number,
): boolean {
  if (
    !Number.isInteger(keyLen) ||
    keyLen < 0 ||
    !Number.isInteger(algId) ||
    algId < 0 ||
    !Number.isInteger(digits) ||
    digits < 0 ||
    !Number.isInteger(period) ||
    period < 0
  ) {
    return false;
  }
  const core = loadCore();
  return core.exports.wasm_validate_totp_params(keyLen, algId, digits, period) === 1;
}

export type StrongRequirementError = 'user_verification_required' | 'lifetime_too_long';

export function verifiedCheckStrongRequirement(params: {
  strongRequested: boolean;
  domainHighRisk: boolean;
  originHighRisk: boolean;
  userVerifiedMethod: boolean;
  issuedAt: number;
  expiresAt: number;
}): StrongRequirementError | null {
  const issued = toSafeBigInt(params.issuedAt);
  const expires = toSafeBigInt(params.expiresAt);
  if (issued === null || expires === null) return 'lifetime_too_long';
  const flags =
    (params.strongRequested ? 1 : 0) |
    (params.domainHighRisk ? 2 : 0) |
    (params.originHighRisk ? 4 : 0) |
    (params.userVerifiedMethod ? 8 : 0);
  const core = loadCore();
  const code = core.exports.wasm_check_strong_requirement(flags, issued, expires);
  if (code === 0) return null;
  if (code === 1) return 'user_verification_required';
  return 'lifetime_too_long';
}

export function verifiedCheckGrantCreation(params: {
  methodIsGrant: boolean;
  kind: string;
  scopeNonEmpty: boolean;
  hasCredentialId: boolean;
  strongRequested: boolean;
  domainHighRisk: boolean;
  originHighRisk: boolean;
  issuedAt: number;
  until: number;
  isHandoff: boolean;
}): boolean {
  const issued = toSafeBigInt(params.issuedAt);
  const until = toSafeBigInt(params.until);
  if (issued === null || until === null) return false;
  const kindCode = params.kind === 'webauthn.get' ? 0 : params.kind === 'fill' ? 1 : 2;
  const flags =
    (params.methodIsGrant ? 1 : 0) |
    (params.scopeNonEmpty ? 2 : 0) |
    (params.hasCredentialId ? 4 : 0) |
    (params.strongRequested ? 8 : 0) |
    (params.domainHighRisk ? 16 : 0) |
    (params.originHighRisk ? 32 : 0) |
    (params.isHandoff ? 64 : 0);
  const core = loadCore();
  return core.exports.wasm_check_grant_creation(flags, kindCode, issued, until) === 1;
}

const GRANT_USE_ERRORS = [
  null,
  'grant_expired',
  'lifetime_too_long',
  'expired',
  'not_yet_valid',
  'bad_statement',
  'uv_requires_phone_approver',
  'grant_agent_mismatch',
  'grant_kind_mismatch',
  'grant_origin_mismatch',
  'grant_rp_mismatch',
  'grant_credential_mismatch',
  'grant_scope_mismatch',
] as const;

export type GrantUseError = Exclude<(typeof GRANT_USE_ERRORS)[number], null>;

export function verifiedCheckGrantUse(params: {
  now: number;
  grantUntil: number;
  issuedAt: number;
  expiresAt: number;
  hasDisallowedExtras: boolean;
  userVerifiedFlag: boolean;
  agentMatches: boolean;
  kindMatches: boolean;
  originMatches: boolean;
  rpMatches: boolean;
  credentialMatches: boolean;
  scopeMatches: boolean;
}): GrantUseError | null {
  const now = toSafeBigInt(params.now);
  const grantUntil = toSafeBigInt(params.grantUntil);
  const issuedAt = toSafeBigInt(params.issuedAt);
  const expiresAt = toSafeBigInt(params.expiresAt);
  if (now === null || grantUntil === null || issuedAt === null || expiresAt === null) {
    return 'bad_statement';
  }
  const flags =
    (params.hasDisallowedExtras ? 1 : 0) |
    (params.userVerifiedFlag ? 2 : 0) |
    (params.agentMatches ? 4 : 0) |
    (params.kindMatches ? 8 : 0) |
    (params.originMatches ? 16 : 0) |
    (params.rpMatches ? 32 : 0) |
    (params.credentialMatches ? 64 : 0) |
    (params.scopeMatches ? 128 : 0);
  const core = loadCore();
  const code = core.exports.wasm_check_grant_use(now, grantUntil, issuedAt, expiresAt, flags);
  if (code === 0) return null;
  return GRANT_USE_ERRORS[code] ?? 'bad_statement';
}

export function verifiedHostMatchesRiskEntry(host: string, entry: string): boolean {
  const core = loadCore();
  const hostLen = Buffer.byteLength(host, 'utf8');
  const entryLen = Buffer.byteLength(entry, 'utf8');
  if (hostLen + entryLen > core.inCap) return true;
  const buf = Buffer.from(core.exports.memory.buffer, core.inPtr, core.inCap);
  buf.write(host, 0, 'utf8');
  buf.write(entry, hostLen, 'utf8');
  return core.exports.wasm_host_matches_risk_entry(hostLen, entryLen) === 1;
}
