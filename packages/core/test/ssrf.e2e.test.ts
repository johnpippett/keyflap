import { createHash } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { ApproverKey, ScriptedApprover } from '@aab/approver';
import { ToolError } from '@aab/mcp';
import { launchManagedBrowser } from '@aab/shim';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startDaemon } from '../src/daemon.ts';
import { type Harness, startHarness, tmpDir } from './harness.ts';

async function startLocalTarget(): Promise<{
  port: number;
  hits: string[];
  close: () => Promise<void>;
}> {
  const hits: string[] = [];
  const server: Server = createServer((req, res) => {
    const path = req.url ?? '/';
    hits.push(path);
    const port = (server.address() as AddressInfo).port;
    if (path === '/redir-loopback') {
      const target = ['http://', '127.0.0.1', `:${port}/secret`].join('');
      res.writeHead(302, { Location: target });
      res.end();
      return;
    }
    if (path === '/redir-hop1') {
      res.writeHead(302, { Location: `http://rp.localhost:${port}/redir-hop2` });
      res.end();
      return;
    }
    if (path === '/redir-hop2') {
      const imds = ['http://', '169.254.169.254', '/latest/meta-data/'].join('');
      res.writeHead(302, { Location: imds });
      res.end();
      return;
    }
    if (path === '/redir-ok') {
      res.writeHead(302, { Location: `http://rp.localhost:${port}/ok` });
      res.end();
      return;
    }
    if (path === '/fetch-ssrf') {
      const target = ['http://', '127.0.0.1', `:${port}/secret`].join('');
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(
        `<!doctype html><title>probe</title><script>fetch(${JSON.stringify(target)}).then(() => document.title='ok', () => document.title='blocked')</script>`,
      );
      return;
    }
    if (path === '/ws-ssrf') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<!doctype html><title>ws-probe</title><script>
        window.__probeWs = (url) => new Promise((resolve) => {
          const s = new WebSocket(url);
          s.onopen = () => { s.send('hi'); };
          s.onmessage = (e) => { resolve('open:' + e.data); s.close(); };
          s.onerror = () => resolve('error');
          s.onclose = (e) => resolve('closed:' + e.code);
        });
      </script>`);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!doctype html><title>ok</title><p>${path}</p>`);
  });
  server.on('upgrade', (req, socket) => {
    hits.push(`upgrade:${req.url ?? '/'}`);
    const key = req.headers['sec-websocket-key'];
    if (typeof key !== 'string') {
      socket.destroy();
      return;
    }
    const accept = createHash('sha1')
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    const msg = Buffer.from('pong');
    socket.write(Buffer.concat([Buffer.from([0x81, msg.length]), msg]));
    socket.end();
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return {
    port: (server.address() as AddressInfo).port,
    hits,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

describe('Finding 3: SSRF blocking in AgentPort.open and launchManagedBrowser', () => {
  let h: Harness;
  let target: Awaited<ReturnType<typeof startLocalTarget>>;
  let mcpPort: number;

  beforeAll(async () => {
    target = await startLocalTarget();
    const { startMcpHttpServer } = await import('@aab/mcp');
    h = await startHarness({
      daemon: {
        mcpPort: 0,
        startMcp: (deps) => startMcpHttpServer(deps),
        egress: {
          allowLocalhost: ['rp.localhost'],
        },
      },
    });
    mcpPort = Number(new URL(h.daemon.mcpUrl as string).port);
  });

  afterAll(async () => {
    await h?.close();
    await target?.close();
  });

  it('blocks direct loopback, link-local, disallowed localhost, and Keyflap own ports without hitting target', async () => {
    const port = h.daemon.resolveAgent(h.agent.token)?.port;
    if (!port) throw new Error('missing port');
    const hitsBefore = target.hits.length;
    const blockedUrls = [
      `http://127.0.0.1:${target.port}/secret`,
      `http://[::1]:${target.port}/secret`,
      `http://0.0.0.0:${target.port}/secret`,
      `http://[::ffff:127.0.0.1]:${target.port}/secret`,
      ['http://', '169.254.169.254', '/latest/meta-data/'].join(''),
      'http://[fe80::1]/',
      `http://evil.localhost:${target.port}/secret`,
      `http://localhost:${target.port}/secret`,
      `http://rp.localhost:${mcpPort}/mcp`,
    ];
    for (const url of blockedUrls) {
      await expect(port.open(url), url).rejects.toThrow(ToolError);
    }
    expect(target.hits.slice(hitsBefore)).toEqual([]);
  });

  it('allows allowlisted dev/test localhost on non-Keyflap ports and single/multi-hop safe redirects', async () => {
    const port = h.daemon.resolveAgent(h.agent.token)?.port;
    if (!port) throw new Error('missing port');
    const info = await port.open(`http://rp.localhost:${target.port}/redir-ok`);
    expect(info.url).toBe(`http://rp.localhost:${target.port}/ok`);
  });

  it('blocks single-hop and multi-hop 3xx redirects to loopback or link-local before reaching target', async () => {
    const port = h.daemon.resolveAgent(h.agent.token)?.port;
    if (!port) throw new Error('missing port');
    const hitsBefore = target.hits.length;
    await expect(port.open(`http://rp.localhost:${target.port}/redir-loopback`)).rejects.toThrow(
      /navigation failed/,
    );
    await expect(port.open(`http://rp.localhost:${target.port}/redir-hop1`)).rejects.toThrow(
      /navigation failed/,
    );
    expect(target.hits.slice(hitsBefore)).not.toContain('/secret');
  });

  it('blocks subresource fetch() SSRF from an allowed page via Playwright context route', async () => {
    const port = h.daemon.resolveAgent(h.agent.token)?.port;
    if (!port) throw new Error('missing port');
    const hitsBefore = target.hits.length;
    await port.open(`http://rp.localhost:${target.port}/fetch-ssrf`);
    await expect.poll(() => h.page.title()).toBe('blocked');
    expect(target.hits.slice(hitsBefore)).not.toContain('/secret');
  });

  it('blocks WebSocket SSRF via Playwright routeWebSocket while allowing allowlisted localhost WebSockets', async () => {
    const port = h.daemon.resolveAgent(h.agent.token)?.port;
    if (!port) throw new Error('missing port');
    await port.open(`http://rp.localhost:${target.port}/ws-ssrf`);
    const hitsBefore = target.hits.length;
    const blockedWsUrls = [
      `ws://127.0.0.1:${target.port}/ws`,
      `ws://[::1]:${target.port}/ws`,
      `ws://evil.localhost:${target.port}/ws`,
      `ws://rp.localhost:${mcpPort}/ws`,
    ];
    for (const wsUrl of blockedWsUrls) {
      const outcome = await h.page.evaluate(
        (u) => (window as unknown as { __probeWs: (x: string) => Promise<string> }).__probeWs(u),
        wsUrl,
      );
      expect(outcome, wsUrl).not.toMatch(/^open:/);
    }
    expect(target.hits.slice(hitsBefore)).toEqual([]);

    const allowedOutcome = await h.page.evaluate(
      (u) => (window as unknown as { __probeWs: (x: string) => Promise<string> }).__probeWs(u),
      `ws://rp.localhost:${target.port}/ws`,
    );
    expect(allowedOutcome).toBe('open:pong');
    expect(target.hits.slice(hitsBefore)).toContain('upgrade:/ws');
  });

  it('blocks localhost by default when no allowlist is configured, and blocks private networks when enabled', async () => {
    const approverKey = ApproverKey.generate('strict-approver');
    const strictDaemon = await startDaemon({
      dataDir: tmpDir(),
      passphrase: 'test-passphrase',
      approver: new ScriptedApprover(approverKey),
      trustedApproverKeys: approverKey.trustEntry(),
    });
    try {
      const agent = strictDaemon.registry.add('strict-agent');
      const resolved = strictDaemon.resolveAgent(agent.token);
      await expect(resolved?.port.open(`http://rp.localhost:${target.port}/ok`)).rejects.toThrow(
        /blocked URL/,
      );
    } finally {
      await strictDaemon.stop();
    }

    const browser = await launchManagedBrowser({
      egress: {
        blockPrivateNetworks: true,
        dnsLookup: async (host) =>
          host === 'internal.example' ? [{ address: '10.0.0.1', family: 4 }] : [],
      },
    });
    try {
      const ctx = await browser.newContext(async () => ({ ok: false, name: 'NotAllowedError' }));
      const page = await ctx.newPage();
      await expect(page.goto('https://internal.example/')).rejects.toThrow(
        /ERR_TUNNEL_CONNECTION_FAILED/,
      );
    } finally {
      await browser.close();
    }
  });

  it('blocks service worker registration in managed browser contexts', async () => {
    const port = h.daemon.resolveAgent(h.agent.token)?.port;
    if (!port) throw new Error('missing port');
    const hitsBefore = target.hits.length;
    await port.open(`http://rp.localhost:${target.port}/ok`);
    const result = await h.page.evaluate(async () => {
      try {
        const reg = await navigator.serviceWorker.register('/sw.js');
        return reg === undefined ? 'blocked' : 'registered';
      } catch {
        return 'blocked';
      }
    });
    expect(result).toBe('blocked');
    expect(target.hits.slice(hitsBefore)).not.toContain('/sw.js');
  });
});
