import { describe, expect, it } from 'vitest';
import { checkEgress, checkEgressUrlSync, classifyIpAddress } from '../src/egress.ts';

describe('egress IP and URL SSRF blocking', () => {
  it('always blocks loopback, link-local, unspecified, multicast, and embedded IPv4 forms', () => {
    const blockedAlways = [
      '127.0.0.1',
      '127.255.0.1',
      '0.0.0.0',
      '0.10.20.30',
      '169.254.169.254',
      '169.254.0.1',
      '224.0.0.1',
      '255.255.255.255',
      '::1',
      '::',
      'fe80::1',
      'fe80::1%eth0',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:169.254.169.254',
      '::ffff:a9fe:a9fe',
      '::127.0.0.1',
      '2002:7f00:0001::1',
      '64:ff9b::169.254.169.254',
    ];
    for (const ip of blockedAlways) {
      expect(classifyIpAddress(ip, false), ip).not.toBeNull();
    }
    for (const ip of ['192.0.2.1', '198.51.100.1', '203.0.113.1', '2001:db8::1']) {
      expect(classifyIpAddress(ip, false), ip).toBeNull();
    }
  });

  it('blocks RFC1918, CGNAT (Tailnet), and IPv6 ULA only when blockPrivateNetworks is enabled', () => {
    const privateIps = [
      '10.0.0.1',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.1.1',
      '100.64.0.1',
      '100.127.255.254',
      'fd7a:115c:a1e0::1',
      '::ffff:10.0.0.1',
      '::ffff:100.64.0.1',
    ];
    for (const ip of privateIps) {
      expect(classifyIpAddress(ip, false), `${ip} default`).toBeNull();
      expect(classifyIpAddress(ip, true), `${ip} strict`).not.toBeNull();
    }
    expect(classifyIpAddress('172.32.0.1', true)).toBeNull();
    expect(classifyIpAddress('100.128.0.1', true)).toBeNull();
  });

  it('normalizes integer, hex, and octal IPv4 encodings via URL parsing and blocks them', () => {
    for (const raw of [
      'http://2130706433/',
      'http://0x7f000001/',
      'http://0177.0.0.1/',
      'http://127.1/',
      'http://[::ffff:127.0.0.1]/',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
    ]) {
      const r = checkEgressUrlSync(raw, { allowLocalhost: true });
      expect(r.ok, raw).toBe(false);
    }
  });

  it('blocks localhost by default and enforces explicit localhost allowlists and Keyflap ports', () => {
    expect(checkEgressUrlSync('http://localhost:3000/').ok).toBe(false);
    expect(checkEgressUrlSync('http://rp.localhost:3000/').ok).toBe(false);
    expect(checkEgressUrlSync('http://ip6-localhost/').ok).toBe(false);
    expect(checkEgressUrlSync('http://metadata.google.internal/').ok).toBe(false);

    const devPolicy = {
      allowLocalhost: ['rp.localhost', '*.rp.localhost'],
      blockedPorts: [80, 443, 8080, 8443, 8765, 8766],
      blockedOrigins: ['https://approver.example.ts.net'],
    };
    expect(checkEgressUrlSync('http://rp.localhost:3000/', devPolicy).ok).toBe(true);
    expect(checkEgressUrlSync('http://waf.rp.localhost:3000/', devPolicy).ok).toBe(true);
    expect(checkEgressUrlSync('http://evil.localhost:3000/', devPolicy).ok).toBe(false);
    expect(checkEgressUrlSync('http://localhost:3000/', devPolicy).ok).toBe(false);
    expect(checkEgressUrlSync('http://rp.localhost.:3000/', devPolicy).ok).toBe(false);
    expect(checkEgressUrlSync('http://127.0.0.1:3000/', devPolicy).ok).toBe(false);
    expect(checkEgressUrlSync('http://rp.localhost:8765/mcp', devPolicy)).toEqual({
      ok: false,
      reason: 'blocked_port',
    });
    expect(checkEgressUrlSync('http://rp.localhost:8766/api/state', devPolicy)).toEqual({
      ok: false,
      reason: 'blocked_port',
    });
    expect(checkEgressUrlSync('http://192.168.1.50:8765/', devPolicy)).toEqual({
      ok: false,
      reason: 'blocked_port',
    });
    expect(checkEgressUrlSync('https://192.0.2.10:443/', devPolicy).ok).toBe(true);
    expect(checkEgressUrlSync('https://public.example:443/', devPolicy).ok).toBe(true);
    expect(checkEgressUrlSync('https://public.example:8443/', devPolicy).ok).toBe(true);
    expect(checkEgressUrlSync('https://approver.example.ts.net/', devPolicy)).toEqual({
      ok: false,
      reason: 'blocked_origin',
    });
    expect(
      checkEgressUrlSync('wss://approver.example.ts.net/ws', devPolicy, { allowWebSocket: true }),
    ).toEqual({
      ok: false,
      reason: 'blocked_origin',
    });
    expect(
      checkEgressUrlSync('ws://rp.localhost:8765/ws', devPolicy, { allowWebSocket: true }),
    ).toEqual({
      ok: false,
      reason: 'blocked_port',
    });
  });

  it('blocks hostnames whose DNS resolves to loopback, link-local, or private IPs', async () => {
    const dnsTo = (address: string) => async () => [
      { address, family: address.includes(':') ? 6 : 4 },
    ];
    expect(
      await checkEgress('https://rebind.example/', {
        dnsLookup: dnsTo('127.0.0.1'),
      }),
    ).toEqual({ ok: false, reason: 'loopback_ip' });
    expect(
      await checkEgress('https://imds.example/', {
        dnsLookup: dnsTo('169.254.169.254'),
      }),
    ).toEqual({ ok: false, reason: 'link_local_ip' });
    expect(
      await checkEgress('https://lan-keyflap.example:8765/', {
        blockedPorts: [8765],
        dnsLookup: dnsTo('10.0.0.5'),
      }),
    ).toEqual({ ok: false, reason: 'blocked_port' });
    expect(
      await checkEgress('https://lan.example/', {
        blockPrivateNetworks: true,
        dnsLookup: dnsTo('10.0.0.5'),
      }),
    ).toEqual({ ok: false, reason: 'private_ip' });
    expect(
      await checkEgress('https://public.example:443/', {
        blockedPorts: [443, 8765],
        blockPrivateNetworks: true,
        dnsLookup: dnsTo('192.0.2.10'),
      }),
    ).toEqual({ ok: true });
    expect(
      await checkEgress(
        'https://missing.example/',
        {
          dnsLookup: async () => {
            throw new Error('ENOTFOUND');
          },
        },
        { failOnDnsError: true },
      ),
    ).toEqual({ ok: false, reason: 'dns_lookup_failed' });
  });
});
