import { describe, expect, it } from 'vitest';
import { Deny, parseCreateOptions, parseGetOptions } from '../src/webauthn-options.ts';

describe('webauthn-options pre-decode bounds', () => {
  it('rejects oversized base64url challenge and credential ids', () => {
    const huge = 'A'.repeat(10_000);
    expect(() => parseGetOptions({ challenge: { $b: huge } })).toThrow(Deny);
    expect(() =>
      parseGetOptions({
        challenge: { $b: 'A'.repeat(32) },
        allowCredentials: [{ type: 'public-key', id: { $b: huge } }],
      }),
    ).toThrow(Deny);
    expect(() =>
      parseCreateOptions({
        challenge: { $b: 'A'.repeat(32) },
        user: { id: { $b: 'A'.repeat(200) } },
      }),
    ).toThrow(Deny);
  });

  it('rejects pubKeyCredParams arrays larger than 64 entries', () => {
    const params = Array.from({ length: 65 }, () => ({ type: 'public-key', alg: -7 }));
    expect(() =>
      parseCreateOptions({
        challenge: { $b: 'A'.repeat(32) },
        user: { id: { $b: 'AAAA' } },
        pubKeyCredParams: params,
      }),
    ).toThrow(Deny);
  });
});
