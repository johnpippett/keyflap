import { randomBytes, timingSafeEqual } from 'node:crypto';
import {
  createServer,
  request as httpRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import { type AddressInfo, connect as netConnect, type Socket } from 'node:net';
import { checkEgressUrlSync, type EgressPolicy, resolveEgress } from './egress.ts';

export interface EgressProxy {
  url: string;
  username: string;
  password: string;
  close(): Promise<void>;
}

const CONNECT_TIMEOUT_MS = 15_000;
const REQUEST_TIMEOUT_MS = 30_000;

function authorized(headers: IncomingHttpHeaders, expected: Buffer): boolean {
  const raw = headers['proxy-authorization'];
  if (typeof raw !== 'string') return false;
  const given = Buffer.from(raw, 'utf8');
  if (given.length !== expected.length) return false;
  return timingSafeEqual(given, expected);
}

function parseConnectTarget(rawTarget: string): { host: string; port: number } | null {
  if (!rawTarget) return null;
  let host: string;
  let portStr: string;
  if (rawTarget.startsWith('[')) {
    const close = rawTarget.indexOf(']');
    if (close < 2 || rawTarget[close + 1] !== ':') return null;
    host = rawTarget.slice(0, close + 1);
    portStr = rawTarget.slice(close + 2);
  } else {
    const colon = rawTarget.lastIndexOf(':');
    if (colon <= 0 || rawTarget.indexOf(':') !== colon) return null;
    host = rawTarget.slice(0, colon);
    portStr = rawTarget.slice(colon + 1);
  }
  if (!/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

function stripProxyHeaders(headers: IncomingHttpHeaders): IncomingHttpHeaders {
  const out: IncomingHttpHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (lk === 'proxy-authorization' || lk === 'proxy-connection') continue;
    out[k] = v;
  }
  return out;
}

function denyHttp(res: ServerResponse, status: number, body: string): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const headers: Record<string, string> =
    status === 407 ? { 'proxy-authenticate': 'Basic realm="keyflap"' } : {};
  res.writeHead(status, { 'content-type': 'text/plain', ...headers });
  res.end(body);
}

function denySocket(socket: Socket, statusLine: string, extraHeader = ''): void {
  if (!socket.destroyed) {
    socket.write(`HTTP/1.1 ${statusLine}\r\n${extraHeader}Connection: close\r\n\r\n`);
    socket.destroy();
  }
}

export async function startEgressProxy(policy: EgressPolicy = {}): Promise<EgressProxy> {
  const username = 'keyflap';
  const password = randomBytes(24).toString('base64url');
  const expectedAuth = Buffer.from(
    `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`,
    'utf8',
  );
  const sockets = new Set<Socket>();

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    if (!authorized(req.headers, expectedAuth)) {
      denyHttp(res, 407, 'proxy authentication required');
      return;
    }
    const rawUrl = req.url ?? '';
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      denyHttp(res, 400, 'invalid url');
      return;
    }
    if (parsed.protocol !== 'http:') {
      denyHttp(res, 403, 'forbidden protocol');
      return;
    }
    void resolveEgress(rawUrl, policy, { allowWebSocket: true, failOnDnsError: true })
      .then((resolved) => {
        if (!resolved.ok) {
          denyHttp(res, 403, 'egress blocked');
          return;
        }
        const attempt = (idx: number): void => {
          const ep = resolved.addresses[idx] ?? {
            address: resolved.address,
            family: resolved.family,
          };
          const upstream = httpRequest(
            {
              host: ep.address,
              family: ep.family,
              port: resolved.port,
              method: req.method,
              path: `${parsed.pathname}${parsed.search}`,
              headers: stripProxyHeaders(req.headers),
              timeout: REQUEST_TIMEOUT_MS,
            },
            (upRes) => {
              res.writeHead(upRes.statusCode ?? 502, upRes.headers);
              upRes.pipe(res);
            },
          );
          upstream.on('timeout', () => upstream.destroy(new Error('timeout')));
          upstream.on('error', (err: NodeJS.ErrnoException) => {
            if (
              err.code === 'ECONNREFUSED' &&
              !res.headersSent &&
              req.method !== 'POST' &&
              req.method !== 'PUT' &&
              req.method !== 'PATCH' &&
              idx + 1 < resolved.addresses.length
            ) {
              req.unpipe(upstream);
              attempt(idx + 1);
              return;
            }
            if (!res.headersSent) denyHttp(res, 502, 'upstream error');
            else res.destroy();
          });
          req.on('aborted', () => upstream.destroy());
          res.on('close', () => {
            if (!res.writableEnded) upstream.destroy();
          });
          if (req.readableEnded) upstream.end();
          else req.pipe(upstream);
        };
        attempt(0);
      })
      .catch(() => denyHttp(res, 403, 'egress error'));
  });

  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
  });

  server.on('connect', (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
    clientSocket.on('error', () => clientSocket.destroy());
    if (!authorized(req.headers, expectedAuth)) {
      denySocket(
        clientSocket,
        '407 Proxy Authentication Required',
        'Proxy-Authenticate: Basic realm="keyflap"\r\n',
      );
      return;
    }
    const target = parseConnectTarget(req.url ?? '');
    if (!target) {
      denySocket(clientSocket, '400 Bad Request');
      return;
    }
    const httpSync = checkEgressUrlSync(`http://${target.host}:${target.port}/`, policy, {
      allowWebSocket: true,
    });
    if (!httpSync.ok) {
      denySocket(clientSocket, '403 Forbidden');
      return;
    }
    void resolveEgress(`https://${target.host}:${target.port}/`, policy, {
      allowWebSocket: true,
      failOnDnsError: true,
    })
      .then((resolved) => {
        if (!resolved.ok) {
          denySocket(clientSocket, '403 Forbidden');
          return;
        }
        const connectAttempt = (idx: number): void => {
          const ep = resolved.addresses[idx] ?? {
            address: resolved.address,
            family: resolved.family,
          };
          const upstream = netConnect({
            host: ep.address,
            port: resolved.port,
            family: ep.family,
          });
          sockets.add(upstream);
          upstream.on('close', () => sockets.delete(upstream));
          upstream.setTimeout(CONNECT_TIMEOUT_MS, () => upstream.destroy());
          let connected = false;
          upstream.once('connect', () => {
            connected = true;
            upstream.setTimeout(0);
            if (clientSocket.destroyed) {
              upstream.destroy();
              return;
            }
            clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            if (head.length > 0) upstream.write(head);
            upstream.pipe(clientSocket);
            clientSocket.pipe(upstream);
          });
          upstream.on('error', (err: NodeJS.ErrnoException) => {
            if (!connected && err.code === 'ECONNREFUSED' && idx + 1 < resolved.addresses.length) {
              connectAttempt(idx + 1);
              return;
            }
            if (!clientSocket.destroyed) denySocket(clientSocket, '502 Bad Gateway');
          });
          clientSocket.on('close', () => upstream.destroy());
        };
        connectAttempt(0);
      })
      .catch(() => denySocket(clientSocket, '403 Forbidden'));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    username,
    password,
    close: async () => {
      for (const s of [...sockets]) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
