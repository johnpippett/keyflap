import { describe, expect, it } from 'vitest';
import { formActionAllowed } from '../src/fill.ts';

describe('Finding 5: formActionAllowed blocks cleartext HTTP downgrades', () => {
  it('requires https: targets when the verified page origin is https:', () => {
    const httpsPage = new URL('https://login.example.test');
    expect(
      formActionAllowed(new URL('https://login.example.test/login'), httpsPage, 'example.test'),
    ).toBe(true);
    expect(
      formActionAllowed(new URL('https://auth.example.test/login'), httpsPage, 'example.test'),
    ).toBe(true);
    expect(
      formActionAllowed(new URL('http://login.example.test/login'), httpsPage, 'example.test'),
    ).toBe(false);
    expect(
      formActionAllowed(new URL('http://auth.example.test/login'), httpsPage, 'example.test'),
    ).toBe(false);
    expect(formActionAllowed(new URL('javascript:alert(1)'), httpsPage, 'example.test')).toBe(
      false,
    );
  });

  it('blocks https://*.localhost downgrades to http://*.localhost while allowing http://*.localhost -> http://*.localhost', () => {
    const httpsLocal = new URL('https://rp.localhost:3000');
    const httpLocal = new URL('http://rp.localhost:3000');
    expect(
      formActionAllowed(new URL('http://rp.localhost:3000/login'), httpsLocal, 'rp.localhost'),
    ).toBe(false);
    expect(
      formActionAllowed(new URL('https://rp.localhost:3000/login'), httpsLocal, 'rp.localhost'),
    ).toBe(true);
    expect(
      formActionAllowed(new URL('http://rp.localhost:3000/login'), httpLocal, 'rp.localhost'),
    ).toBe(true);
    expect(
      formActionAllowed(new URL('http://sub.rp.localhost:3000/login'), httpLocal, 'rp.localhost'),
    ).toBe(true);
    expect(
      formActionAllowed(new URL('http://evil.example.test/login'), httpLocal, 'example.test'),
    ).toBe(false);
  });
});
