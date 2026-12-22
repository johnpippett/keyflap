import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { startEgressProxy } from '../src/egress-proxy.ts';

function proxyGet(
  proxy: { url: string; username: string; password: string },
  targetUrl: string,
): Promise<{ status: number; body: string }> {
  const u = new URL(proxy.url);
  const auth = `Basic ${Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')}`;
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: u.hostname,
        port: Number(u.port),
        method: 'GET',
        path: targetUrl,
        headers: {
          host: new URL(targetUrl).host,
          'proxy-authorization': auth,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }),
        );
      },
    );
    req.on('error', reject);
    req.end();
  });
}

describe('egress proxy DNS pinning and auth', () => {
  const closers: (() => Promise<void>)[] = [];
  afterEach(async () => {
    while (closers.length > 0) await closers.pop()?.();
  });

  it('requires proxy authentication', async () => {
    const proxy = await startEgressProxy({});
    closers.push(proxy.close);
    const u = new URL(proxy.url);
    const status = await new Promise<number>((resolve, reject) => {
      const req = httpRequest(
        { host: u.hostname, port: Number(u.port), method: 'GET', path: 'http://example.com/' },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on('error', reject);
      req.end();
    });
    expect(status).toBe(407);
  });

  it('resolves DNS once per connection and blocks private/loopback answers', async () => {
    const srv = createServer((_req, res) => {
      res.writeHead(200);
      res.end('local-secret');
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    closers.push(() => new Promise((r) => srv.close(() => r())));
    const port = (srv.address() as AddressInfo).port;

    let calls = 0;
    const proxy = await startEgressProxy({
      blockPrivateNetworks: true,
      dnsLookup: async () => {
        calls++;
        return [{ address: '127.0.0.1', family: 4 }];
      },
    });
    closers.push(proxy.close);

    const res = await proxyGet(proxy, `http://rebind.example:${port}/secret`);
    expect(res.status).toBe(403);
    expect(calls).toBe(1);
    expect(res.body).not.toContain('local-secret');
  });

  it('strips proxy-authorization before forwarding to allowed loopback target', async () => {
    let seenProxyAuth: string | undefined;
    const srv = createServer((req, res) => {
      seenProxyAuth = req.headers['proxy-authorization'];
      res.writeHead(200);
      res.end('ok');
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    closers.push(() => new Promise((r) => srv.close(() => r())));
    const port = (srv.address() as AddressInfo).port;

    const proxy = await startEgressProxy({
      allowLocalhost: ['rp.localhost'],
      dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
    });
    closers.push(proxy.close);

    const res = await proxyGet(proxy, `http://rp.localhost:${port}/hello`);
    expect(res).toEqual({ status: 200, body: 'ok' });
    expect(seenProxyAuth).toBeUndefined();
  });

  it('blocks DNS rebinding when second lookup flips to loopback', async () => {
    let lookups = 0;
    const proxy = await startEgressProxy({
      dnsLookup: async () => {
        lookups++;
        return lookups === 1
          ? [{ address: '127.0.0.1', family: 4 }]
          : [{ address: '93.184.216.34', family: 4 }];
      },
    });
    closers.push(proxy.close);
    const res = await proxyGet(proxy, 'http://rebind.example/');
    expect(res.status).toBe(403);
    expect(lookups).toBe(1);
  });
});
