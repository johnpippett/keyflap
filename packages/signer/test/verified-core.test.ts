import { describe, expect, it } from 'vitest';
import { HANDOFF_GRANT_MAX_MS, MAX_APPROVAL_LIFETIME_MS, MAX_GRANT_MS } from '../src/approval.ts';
import { STRONG_APPROVAL_MAX_LIFETIME_MS } from '../src/risk.ts';
import {
  base32Decode,
  base32Encode,
  hotp,
  normalizeTotp,
  type TotpAlgorithm,
  totpCode,
} from '../src/totp.ts';
import {
  verifiedCheckGrantCreation,
  verifiedCheckGrantUse,
  verifiedCheckStrongRequirement,
  verifiedHostMatchesRiskEntry,
  verifiedHotpCodeFromMac,
  verifiedTotpCounter,
  verifiedValidateTotpParams,
} from '../src/verified.ts';

const CLOCK_SKEW_MS = 30_000;

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ASCII_WS_OR_HYPHEN = [' ', '\t', '\n', '\v', '\f', '\r', '-'];

function makeRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rng: () => number, lo: number, hi: number): number {
  return lo + Math.floor(rng() * (hi - lo + 1));
}

function refBase32Decode(input: string): Buffer | null {
  if (Buffer.byteLength(input, 'utf8') > 16384) return null;
  for (let i = 0; i < input.length; i++) {
    if (input.charCodeAt(i) >= 0x80) return null;
  }
  const clean = input
    .replace(/[ \t\n\v\f\r-]/g, '')
    .toUpperCase()
    .replace(/=+$/, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx < 0) return null;
    value = ((value << 5) | idx) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function refBase32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function refHotpFromMac(mac: Buffer, digits: number): string | null {
  if (mac.length < 20 || !Number.isInteger(digits) || digits < 6 || digits > 8) return null;
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return code.toString().padStart(digits, '0');
}

describe('verified signer core: RFC vectors and differential property tests', () => {
  it('matches all 10 RFC 4226 Appendix D HOTP vectors', () => {
    const key = Buffer.from('12345678901234567890', 'ascii');
    const vectors = [
      '755224',
      '287082',
      '359152',
      '969429',
      '338314',
      '254676',
      '287922',
      '162583',
      '399871',
      '520489',
    ];
    for (const [counter, expected] of vectors.entries()) {
      expect(hotp(key, counter, 6, 'SHA1')).toBe(expected);
    }
  });

  it('matches all RFC 6238 Appendix B TOTP vectors across SHA1, SHA256, and SHA512', () => {
    const seeds: Record<TotpAlgorithm, Buffer> = {
      SHA1: Buffer.from('12345678901234567890', 'ascii'),
      SHA256: Buffer.from('12345678901234567890123456789012', 'ascii'),
      SHA512: Buffer.from(
        '1234567890123456789012345678901234567890123456789012345678901234',
        'ascii',
      ),
    };
    const vectors: readonly [number, string, string, string][] = [
      [59, '94287082', '46119246', '90693936'],
      [1111111109, '07081804', '68084774', '25091201'],
      [1111111111, '14050471', '67062674', '99943326'],
      [1234567890, '89005924', '91819424', '93441116'],
      [2000000000, '69279037', '90698825', '38618901'],
      [20000000000, '65353130', '77737706', '47863826'],
    ];
    for (const [sec, sha1, sha256, sha512] of vectors) {
      for (const [algorithm, want] of [
        ['SHA1', sha1],
        ['SHA256', sha256],
        ['SHA512', sha512],
      ] as const) {
        const secret = base32Encode(seeds[algorithm]);
        expect(totpCode({ secret, algorithm, digits: 8, period: 30 }, sec * 1000)).toBe(want);
      }
    }
  });

  it('matches RFC 4648 Section 10 Base32 test vectors', () => {
    const vectors: readonly [string, string][] = [
      ['', ''],
      ['f', 'MY======'],
      ['fo', 'MZXQ===='],
      ['foo', 'MZXW6==='],
      ['foob', 'MZXW6YQ='],
      ['fooba', 'MZXW6YTB'],
      ['foobar', 'MZXW6YTBOI======'],
    ];
    for (const [plain, padded] of vectors) {
      const expected = Buffer.from(plain, 'ascii');
      expect(base32Decode(padded)).toEqual(expected);
      expect(base32Decode(padded.toLowerCase())).toEqual(expected);
      expect(base32Encode(expected)).toBe(padded.replace(/=+$/, ''));
    }
  });

  it('fails closed on invalid Base32 inputs, non-ASCII, internal padding, and oversized input', () => {
    const invalid = [
      '0',
      '1',
      '8',
      '9',
      'JBSW=Y3DP',
      'JBSW=Y3DP===',
      'JBSWY3DP!',
      'JBSWY3DP\u0000',
      'ſ',
      'é',
      'JBSW\u00a0Y3DP',
      'A'.repeat(16385),
    ];
    for (const bad of invalid) {
      expect(base32Decode(bad)).toBeNull();
    }
    expect(base32Decode('  -- == \t\n ')).toEqual(Buffer.alloc(0));
    expect(base32Decode('jbsw-y3dp == \r\n')).toEqual(Buffer.from('Hello', 'ascii'));
  });

  it('differential tests 10,000 randomized Base32 decode and encode cases', () => {
    const rng = makeRng(0x5eed1001);
    const validChars = [...B32_ALPHABET, ...B32_ALPHABET.toLowerCase(), ...ASCII_WS_OR_HYPHEN];
    const extraChars = ['0', '1', '8', '9', '=', '!', '@', '_', '/', '+'];

    for (let i = 0; i < 5000; i++) {
      const len = randInt(rng, 0, 80);
      const bytes = Buffer.allocUnsafe(len);
      for (let j = 0; j < len; j++) bytes[j] = randInt(rng, 0, 255);
      const encoded = base32Encode(bytes);
      expect(encoded).toBe(refBase32Encode(bytes));
      expect(base32Decode(encoded)).toEqual(bytes);
    }

    for (let i = 0; i < 5000; i++) {
      const len = randInt(rng, 0, 64);
      let s = '';
      const injectBad = rng() < 0.25;
      const badPos = injectBad ? randInt(rng, 0, Math.max(0, len - 1)) : -1;
      for (let j = 0; j < len; j++) {
        if (j === badPos) {
          s += extraChars[randInt(rng, 0, extraChars.length - 1)];
        } else {
          s += validChars[randInt(rng, 0, validChars.length - 1)];
        }
      }
      const trailEq = randInt(rng, 0, 6);
      for (let j = 0; j < trailEq; j++) {
        s += rng() < 0.3 ? ASCII_WS_OR_HYPHEN[randInt(rng, 0, ASCII_WS_OR_HYPHEN.length - 1)] : '=';
      }
      const actual = base32Decode(s);
      const expected = refBase32Decode(s);
      expect(actual).toEqual(expected);
    }
  });

  it('differential tests 5,000 randomized HOTP dynamic truncation and formatting cases', () => {
    const rng = makeRng(0x5eed2002);
    const macSizes = [20, 32, 64];
    for (let i = 0; i < 5000; i++) {
      const size = macSizes[randInt(rng, 0, macSizes.length - 1)] as number;
      const digits = randInt(rng, 6, 8);
      const mac = Buffer.allocUnsafe(size);
      for (let j = 0; j < size; j++) mac[j] = randInt(rng, 0, 255);
      const actual = verifiedHotpCodeFromMac(mac, digits);
      const expected = refHotpFromMac(mac, digits);
      expect(actual).toBe(expected);
      expect(actual).not.toBeNull();
      expect(actual).toMatch(/^[0-9]+$/);
      expect(actual?.length).toBe(digits);
    }
    expect(verifiedHotpCodeFromMac(Buffer.alloc(19), 6)).toBeNull();
    expect(verifiedHotpCodeFromMac(Buffer.alloc(20), 5)).toBeNull();
    expect(verifiedHotpCodeFromMac(Buffer.alloc(20), 9)).toBeNull();
    expect(verifiedHotpCodeFromMac(Buffer.alloc(20), Number.NaN)).toBeNull();
    expect(verifiedTotpCounter(-1, 30)).toBeNull();
    expect(verifiedTotpCounter(Number.NaN, 30)).toBeNull();
    expect(verifiedTotpCounter(Number.POSITIVE_INFINITY, 30)).toBeNull();
    expect(verifiedTotpCounter(1000, 14)).toBeNull();
    expect(verifiedTotpCounter(1000, 121)).toBeNull();
    expect(normalizeTotp({ secret: 'JBSWY3DPEHPK3PXP', digits: 5 })).toBeNull();
    expect(normalizeTotp({ secret: 'JBSWY3DPEHPK3PXP', digits: 9 })).toBeNull();
    expect(normalizeTotp({ secret: 'JBSWY3DPEHPK3PXP', digits: 2 ** 32 + 6 })).toBeNull();
    expect(normalizeTotp({ secret: 'JBSWY3DPEHPK3PXP', period: 2 ** 32 + 30 })).toBeNull();
    expect(verifiedHotpCodeFromMac(Buffer.alloc(20), 2 ** 32 + 6)).toBeNull();
    expect(verifiedTotpCounter(30_000, 2 ** 32 + 30)).toBeNull();
    expect(verifiedValidateTotpParams(2 ** 32 + 20, 0, 6, 30)).toBe(false);
    expect(verifiedValidateTotpParams(20, 2 ** 32, 6, 30)).toBe(false);
    expect(verifiedValidateTotpParams(20, 0, 2 ** 32 + 6, 30)).toBe(false);
    expect(verifiedValidateTotpParams(20, 0, 6, 2 ** 32 + 30)).toBe(false);
    expect(verifiedValidateTotpParams(20, 0, Number.MAX_SAFE_INTEGER, 30)).toBe(false);
  });

  it('differential tests 6,000 randomized signer policy and high-risk host matching cases', () => {
    const rng = makeRng(0x5eed3003);

    for (let i = 0; i < 2000; i++) {
      const strongRequested = rng() < 0.4;
      const domainHighRisk = rng() < 0.4;
      const originHighRisk = rng() < 0.4;
      const userVerifiedMethod = rng() < 0.5;
      const issuedAt = randInt(rng, 1_000_000, 1_900_000_000) * 1000;
      const delta = randInt(rng, -5000, STRONG_APPROVAL_MAX_LIFETIME_MS + 10_000);
      const expiresAt = issuedAt + delta;

      const actual = verifiedCheckStrongRequirement({
        strongRequested,
        domainHighRisk,
        originHighRisk,
        userVerifiedMethod,
        issuedAt,
        expiresAt,
      });
      const mustStrong = strongRequested || domainHighRisk || originHighRisk;
      const expected = !mustStrong
        ? null
        : !userVerifiedMethod
          ? 'user_verification_required'
          : expiresAt - issuedAt > STRONG_APPROVAL_MAX_LIFETIME_MS
            ? 'lifetime_too_long'
            : null;
      expect(actual).toBe(expected);
      if (mustStrong && !userVerifiedMethod) expect(actual).toBe('user_verification_required');
    }

    const kinds = ['webauthn.get', 'fill', 'webauthn.create', 'approver.add', 'other'];
    for (let i = 0; i < 2000; i++) {
      const methodIsGrant = rng() < 0.25;
      const kind = kinds[randInt(rng, 0, kinds.length - 1)] as string;
      const scopeNonEmpty = rng() < 0.7;
      const hasCredentialId = rng() < 0.8;
      const strongRequested = rng() < 0.25;
      const domainHighRisk = rng() < 0.25;
      const originHighRisk = rng() < 0.25;
      const isHandoff = rng() < 0.4;
      const issuedAt = randInt(rng, 1_000_000, 1_900_000_000) * 1000;
      const maxWin = isHandoff ? HANDOFF_GRANT_MAX_MS : MAX_GRANT_MS;
      const delta = randInt(rng, -1000, maxWin + 5000);
      const until = issuedAt + delta;

      const actual = verifiedCheckGrantCreation({
        methodIsGrant,
        kind,
        scopeNonEmpty,
        hasCredentialId,
        strongRequested,
        domainHighRisk,
        originHighRisk,
        issuedAt,
        until,
        isHandoff,
      });
      const expected =
        !methodIsGrant &&
        (kind === 'webauthn.get' || (kind === 'fill' && scopeNonEmpty)) &&
        hasCredentialId &&
        !strongRequested &&
        !domainHighRisk &&
        !originHighRisk &&
        until > issuedAt &&
        until - issuedAt <= maxWin;
      expect(actual).toBe(expected);
      if (strongRequested || domainHighRisk || originHighRisk || methodIsGrant) {
        expect(actual).toBe(false);
      }
    }

    for (let i = 0; i < 2000; i++) {
      const base = randInt(rng, 1_000_000, 1_900_000_000) * 1000;
      const now = base + randInt(rng, -60_000, 60_000);
      const grantUntil = base + randInt(rng, -60_000, 120_000);
      const issuedAt = base + randInt(rng, -60_000, 60_000);
      const expiresAt = issuedAt + randInt(rng, -10_000, MAX_APPROVAL_LIFETIME_MS + 20_000);
      const hasDisallowedExtras = rng() < 0.2;
      const userVerifiedFlag = rng() < 0.2;
      const agentMatches = rng() < 0.85;
      const kindMatches = rng() < 0.85;
      const originMatches = rng() < 0.85;
      const rpMatches = rng() < 0.85;
      const credentialMatches = rng() < 0.85;
      const scopeMatches = rng() < 0.85;

      const actual = verifiedCheckGrantUse({
        now,
        grantUntil,
        issuedAt,
        expiresAt,
        hasDisallowedExtras,
        userVerifiedFlag,
        agentMatches,
        kindMatches,
        originMatches,
        rpMatches,
        credentialMatches,
        scopeMatches,
      });

      const expected =
        now > grantUntil
          ? 'grant_expired'
          : expiresAt - issuedAt > MAX_APPROVAL_LIFETIME_MS
            ? 'lifetime_too_long'
            : now > expiresAt
              ? 'expired'
              : now + CLOCK_SKEW_MS < issuedAt
                ? 'not_yet_valid'
                : hasDisallowedExtras
                  ? 'bad_statement'
                  : userVerifiedFlag
                    ? 'uv_requires_phone_approver'
                    : !agentMatches
                      ? 'grant_agent_mismatch'
                      : !kindMatches
                        ? 'grant_kind_mismatch'
                        : !originMatches
                          ? 'grant_origin_mismatch'
                          : !rpMatches
                            ? 'grant_rp_mismatch'
                            : !credentialMatches
                              ? 'grant_credential_mismatch'
                              : !scopeMatches
                                ? 'grant_scope_mismatch'
                                : null;

      expect(actual).toBe(expected);
    }

    expect(
      verifiedCheckStrongRequirement({
        strongRequested: true,
        domainHighRisk: false,
        originHighRisk: false,
        userVerifiedMethod: true,
        issuedAt: Number.NaN,
        expiresAt: 1000,
      }),
    ).toBe('lifetime_too_long');
    expect(
      verifiedCheckGrantCreation({
        methodIsGrant: false,
        kind: 'webauthn.get',
        scopeNonEmpty: false,
        hasCredentialId: true,
        strongRequested: false,
        domainHighRisk: false,
        originHighRisk: false,
        issuedAt: 0,
        until: Number.POSITIVE_INFINITY,
        isHandoff: false,
      }),
    ).toBe(false);
    expect(verifiedHostMatchesRiskEntry('google.com', 'google.com')).toBe(true);
    expect(verifiedHostMatchesRiskEntry('accounts.google.com', 'google.com')).toBe(true);
    expect(verifiedHostMatchesRiskEntry('notgoogle.com', 'google.com')).toBe(false);
    expect(verifiedHostMatchesRiskEntry('google.com.evil.example', 'google.com')).toBe(false);
    expect(verifiedHostMatchesRiskEntry('google.com', '')).toBe(false);
  });
});
