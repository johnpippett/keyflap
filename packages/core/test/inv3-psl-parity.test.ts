import { readFileSync } from 'node:fs';
import { domainToASCII } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  registrableDomain as signerRegistrableDomain,
  rpIdAllowedForHost as signerRpIdAllowed,
} from '../../signer/src/psl.ts';
import {
  registrableDomain as coreRegistrableDomain,
  rpIdAllowedForHost as coreRpIdAllowed,
} from '../src/origin.ts';

const NEW_PRIVATE_SUFFIXES = [
  'agental.site',
  'aiwebinfra.app',
  'deed.page',
  'deepdynamic.space',
  'eureka.zone',
  'freshasite.com',
  'lambforge.app',
  'runable.site',
  'runable.tech',
  'tnas.online',
];

const HOSTS = [
  'example.com',
  'www.example.com',
  'a.b.c.example.com',
  'com',
  'bbc.co.uk',
  'www.bbc.co.uk',
  'co.uk',
  'uk',
  'shop.example.com.au',
  'com.au',
  'foo.ck',
  'a.foo.ck',
  'ck',
  'www.ck',
  'a.www.ck',
  'x.kawasaki.jp',
  'a.x.kawasaki.jp',
  'kawasaki.jp',
  'city.kawasaki.jp',
  'a.city.kawasaki.jp',
  'shop.bw',
  'merchant.shop.bw',
  'manus.space',
  'app.manus.space',
  'ex.futurecms.at',
  'in.futurecms.at',
  'mtls.run.app',
  'github.io',
  'victim.github.io',
  'a.victim.github.io',
  'blogspot.com',
  'victim.blogspot.com',
  'herokuapp.com',
  'victim.herokuapp.com',
  's3.amazonaws.com',
  'bucket.s3.amazonaws.com',
  'vercel.app',
  'victim.vercel.app',
  'xn--55qx5d.cn',
  'a.xn--55qx5d.cn',
  'xn--fiqs8s',
  'example.xn--fiqs8s',
  'a.example.xn--fiqs8s',
  'localhost',
  'rp.localhost',
  'a.rp.localhost',
  'intranet',
  'a',
  '',
  'WWW.EXAMPLE.COM',
  'example.com.',
  '.example.com',
  '127.0.0.1',
  '[::1]',
  'a..example.com',
  'exa mple.com',
  '-bad.example.com',
  'bad-.example.com',
  `${'a'.repeat(64)}.example.com`,
  `${'a'.repeat(63)}.example.com`,
  `${'a.'.repeat(130)}com`,
  'münchen.de',
  'xn--mnchen-3ya.de',
  ...NEW_PRIVATE_SUFFIXES.flatMap((suffix) => [suffix, `tenant.${suffix}`, `a.tenant.${suffix}`]),
];

const unrelated = [
  'example.org',
  'notexample.com',
  'xample.com',
  'evil.example.com',
  'evil.github.io',
];

function rpIdCandidates(host: string): string[] {
  const labels = host.split('.');
  const suffixes = labels.map((_, i) => labels.slice(i).join('.'));
  return [
    ...new Set([host, ...suffixes, `evil.${host}`, `x${host}`, ...unrelated, 'com', 'co.uk', '']),
  ];
}

describe('invariant 3: the signer applies the same public suffix rules as the core', () => {
  it.each(HOSTS)('registrable domain of %j', (host) => {
    expect(signerRegistrableDomain(host), host).toBe(coreRegistrableDomain(host));
  });

  it.each(HOSTS)('rpId candidates for host %j', (host) => {
    for (const rpId of rpIdCandidates(host)) {
      expect(signerRpIdAllowed(rpId, host), `${rpId} for ${host}`).toBe(
        coreRpIdAllowed(rpId, host),
      );
    }
  });

  it('the table is not vacuous: both sides accept and refuse', () => {
    const decisions = HOSTS.flatMap((host) =>
      rpIdCandidates(host).map((rpId) => coreRpIdAllowed(rpId, host)),
    );
    expect(decisions.filter(Boolean).length).toBeGreaterThan(30);
    expect(decisions.filter((d) => !d).length).toBeGreaterThan(200);
    expect(coreRegistrableDomain('www.bbc.co.uk')).toBe('bbc.co.uk');
    expect(coreRegistrableDomain('a.victim.github.io')).toBe('victim.github.io');
    expect(coreRegistrableDomain('co.uk')).toBeNull();
  });

  it.each(NEW_PRIVATE_SUFFIXES)('both sides scope tenants under new suffix %j', (suffix) => {
    const tenant = `tenant.${suffix}`;
    expect(coreRegistrableDomain(suffix)).toBeNull();
    expect(signerRegistrableDomain(suffix)).toBeNull();
    expect(coreRegistrableDomain(tenant)).toBe(tenant);
    expect(signerRegistrableDomain(tenant)).toBe(tenant);
    expect(coreRegistrableDomain(`app.${tenant}`)).toBe(tenant);
    expect(signerRegistrableDomain(`app.${tenant}`)).toBe(tenant);
    expect(coreRpIdAllowed(suffix, tenant)).toBe(false);
    expect(signerRpIdAllowed(suffix, tenant)).toBe(false);
    expect(coreRpIdAllowed(tenant, `app.${tenant}`)).toBe(true);
    expect(signerRpIdAllowed(tenant, `app.${tenant}`)).toBe(true);
  });

  it('matches across every rule in the signer Public Suffix List snapshot', () => {
    const text = readFileSync(
      new URL('../../signer/src/psl/public_suffix_list.dat', import.meta.url),
      'utf8',
    );
    const mismatches: { rule: string; host: string; signer: string | null; core: string | null }[] =
      [];
    for (const raw of text.split('\n')) {
      const rule = raw.trim().split(/\s/)[0] ?? '';
      if (rule === '' || rule.startsWith('//')) continue;
      let body = rule;
      if (body.startsWith('!')) body = body.slice(1);
      else if (body.startsWith('*.')) body = `sub.${body.slice(2)}`;
      const ascii = domainToASCII(body);
      if (!ascii) continue;
      for (const host of [ascii, `tenant.${ascii}`]) {
        const signer = signerRegistrableDomain(host);
        const core = coreRegistrableDomain(host);
        if (signer !== core) mismatches.push({ rule, host, signer, core });
      }
    }
    expect(mismatches).toEqual([]);
  });
});
