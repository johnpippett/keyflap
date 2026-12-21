import { createHmac } from 'node:crypto';
import {
  verifiedBase32Decode,
  verifiedBase32Encode,
  verifiedHotpCodeFromMac,
  verifiedTotpCounter,
  verifiedValidateTotpParams,
} from './verified.ts';

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';

export interface TotpParams {
  secret: string;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
}

const ALGORITHM_IDS: Record<TotpAlgorithm, number> = {
  SHA1: 0,
  SHA256: 1,
  SHA512: 2,
};

export function base32Decode(input: string): Buffer | null {
  return verifiedBase32Decode(input);
}

export function base32Encode(bytes: Uint8Array): string {
  return verifiedBase32Encode(bytes);
}

export function normalizeTotp(raw: unknown): TotpParams | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.secret !== 'string' || r.secret.length > 1024) return null;
  const key = base32Decode(r.secret);
  if (!key) return null;
  const algorithm = r.algorithm ?? 'SHA1';
  if (algorithm !== 'SHA1' && algorithm !== 'SHA256' && algorithm !== 'SHA512') return null;
  const digits = r.digits ?? 6;
  const period = r.period ?? 30;
  if (typeof digits !== 'number' || typeof period !== 'number') return null;
  if (!verifiedValidateTotpParams(key.length, ALGORITHM_IDS[algorithm], digits, period)) {
    return null;
  }
  return {
    secret: base32Encode(key),
    algorithm,
    digits,
    period,
  };
}

export function hotp(key: Buffer, counter: number, digits: number, algorithm: TotpAlgorithm) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac(algorithm.toLowerCase(), key).update(msg).digest();
  const code = verifiedHotpCodeFromMac(mac, digits);
  if (code === null) throw new Error('bad hotp parameters');
  return code;
}

export function totpCode(p: TotpParams, nowMs: number): string {
  const key = base32Decode(p.secret);
  if (!key) throw new Error('bad totp secret');
  const counter = verifiedTotpCounter(nowMs, p.period);
  if (counter === null) throw new Error('bad totp parameters');
  return hotp(key, counter, p.digits, p.algorithm);
}
