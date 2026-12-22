import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export type DnsLookup = (host: string) => Promise<readonly { address: string; family: number }[]>;

export interface EgressPolicy {
  allowLocalhost?: boolean | readonly string[];
  blockPrivateNetworks?: boolean;
  blockedPorts?: ReadonlySet<number> | readonly number[];
  blockedOrigins?: ReadonlySet<string> | readonly string[];
  dnsLookup?: DnsLookup;
}

export type EgressVerdict = { ok: true } | { ok: false; reason: string };

const BLOCKED_HOSTNAMES = new Set([
  'ip6-localhost',
  'ip6-loopback',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
]);

function stripBrackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function defaultPortFor(protocol: string): number {
  return protocol === 'https:' || protocol === 'wss:' ? 443 : 80;
}

function hasPort(
  collection: ReadonlySet<number> | readonly number[] | undefined,
  port: number,
): boolean {
  if (!collection) return false;
  return collection instanceof Set
    ? collection.has(port)
    : (collection as readonly number[]).includes(port);
}

function canonicalBlockOrigin(origin: string): string {
  try {
    const u = new URL(origin);
    const proto = u.protocol === 'ws:' ? 'http:' : u.protocol === 'wss:' ? 'https:' : u.protocol;
    return `${proto}//${u.host}`;
  } catch {
    return origin;
  }
}

function hasOrigin(
  collection: ReadonlySet<string> | readonly string[] | undefined,
  url: URL,
): boolean {
  if (!collection) return false;
  const target = canonicalBlockOrigin(url.origin);
  for (const item of collection) {
    if (canonicalBlockOrigin(item) === target) return true;
  }
  return false;
}

function isLocalhostName(host: string): boolean {
  const bare = host.toLowerCase().replace(/\.+$/, '');
  return bare === 'localhost' || bare.endsWith('.localhost');
}

function isAllowedLocalhost(host: string, allow: EgressPolicy['allowLocalhost']): boolean {
  const lower = host.toLowerCase();
  if (lower.endsWith('.')) return false;
  if (!isLocalhostName(lower)) return false;
  if (allow === true) return true;
  if (!Array.isArray(allow)) return false;
  for (const raw of allow) {
    const pat = String(raw).trim().toLowerCase();
    if (!pat || !isLocalhostName(pat.startsWith('*.') ? pat.slice(2) : pat)) continue;
    if (pat.startsWith('*.')) {
      const suffix = pat.slice(1);
      if (lower.endsWith(suffix) && lower.length > suffix.length) return true;
    } else if (lower === pat) {
      return true;
    }
  }
  return false;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  if (isIP(ip) !== 4) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums as [number, number, number, number];
}

function checkIpv4Octets(
  octets: [number, number, number, number],
  blockPrivateNetworks: boolean,
): string | null {
  const [a, b] = octets;
  if (a === 0) return 'unspecified_ip';
  if (a === 127) return 'loopback_ip';
  if (a === 169 && b === 254) return 'link_local_ip';
  if (a >= 224) return 'multicast_or_reserved_ip';
  if (blockPrivateNetworks) {
    if (a === 10) return 'private_ip';
    if (a === 172 && b >= 16 && b <= 31) return 'private_ip';
    if (a === 192 && b === 168) return 'private_ip';
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat_ip';
  }
  return null;
}

function parseIpv6Groups(ip: string): number[] | null {
  if (isIP(ip) !== 6) return null;
  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i] as string;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Octets(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseSide(halves[0] as string);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseSide(halves[0] as string);
  const right = parseSide(halves[1] as string);
  if (!left || !right) return null;
  const fill = 8 - left.length - right.length;
  if (fill < 1) return null;
  return [...left, ...new Array<number>(fill).fill(0), ...right];
}

function embeddedIpv4FromGroups(g: number[]): [number, number, number, number] | null {
  const fromPair = (hi: number, lo: number): [number, number, number, number] => [
    (hi >>> 8) & 0xff,
    hi & 0xff,
    (lo >>> 8) & 0xff,
    lo & 0xff,
  ];
  const g0 = g[0] ?? 0;
  const g1 = g[1] ?? 0;
  const g2 = g[2] ?? 0;
  const g3 = g[3] ?? 0;
  const g4 = g[4] ?? 0;
  const g5 = g[5] ?? 0;
  const g6 = g[6] ?? 0;
  const g7 = g[7] ?? 0;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && (g5 === 0xffff || g5 === 0)) {
    return fromPair(g6, g7);
  }
  if (g0 === 0x2002) {
    return fromPair(g1, g2);
  }
  if (
    g0 === 0x0064 &&
    g1 === 0xff9b &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0 &&
    (g2 === 0 || g2 === 1)
  ) {
    return fromPair(g6, g7);
  }
  return null;
}

export function classifyIpAddress(rawIp: string, blockPrivateNetworks = false): string | null {
  const clean = stripBrackets(rawIp.trim());
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx >= 0) return 'link_local_ip';
  const v4 = parseIpv4Octets(clean);
  if (v4) return checkIpv4Octets(v4, blockPrivateNetworks);
  const g = parseIpv6Groups(clean);
  if (!g) return 'invalid_ip';
  const allZero = g.every((x) => x === 0);
  if (allZero) return 'unspecified_ip';
  const isLoopback =
    g[0] === 0 &&
    g[1] === 0 &&
    g[2] === 0 &&
    g[3] === 0 &&
    g[4] === 0 &&
    g[5] === 0 &&
    g[6] === 0 &&
    g[7] === 1;
  if (isLoopback) return 'loopback_ip';
  const g0 = g[0] ?? 0;
  if ((g0 & 0xffc0) === 0xfe80) return 'link_local_ip';
  if ((g0 & 0xff00) === 0xff00) return 'multicast_or_reserved_ip';
  if (blockPrivateNetworks && (g0 & 0xfe00) === 0xfc00) return 'private_ip';
  const embedded = embeddedIpv4FromGroups(g);
  if (embedded) return checkIpv4Octets(embedded, blockPrivateNetworks);
  return null;
}

function isIpLiteralHost(hostname: string): boolean {
  const clean = stripBrackets(hostname);
  if (clean.includes('%')) return true;
  return isIP(clean) !== 0;
}

export function checkEgressUrlSync(
  rawUrl: string,
  policy: EgressPolicy = {},
  opts: { allowWebSocket?: boolean } = {},
): EgressVerdict & { needsDns?: string; port?: number } {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'invalid_url' };
  }
  const webOk = url.protocol === 'http:' || url.protocol === 'https:';
  const wsOk = opts.allowWebSocket === true && (url.protocol === 'ws:' || url.protocol === 'wss:');
  if (!webOk && !wsOk) {
    return { ok: false, reason: 'disallowed_protocol' };
  }
  const port = url.port ? Number(url.port) : defaultPortFor(url.protocol);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, reason: 'invalid_port' };
  }
  if (hasOrigin(policy.blockedOrigins, url)) {
    return { ok: false, reason: 'blocked_origin' };
  }
  const host = url.hostname.toLowerCase();
  if (!host) return { ok: false, reason: 'empty_host' };
  const blockPrivate = policy.blockPrivateNetworks === true;
  if (isIpLiteralHost(host)) {
    const ipProblem = classifyIpAddress(host, blockPrivate);
    if (ipProblem) return { ok: false, reason: ipProblem };
    if (classifyIpAddress(host, true) !== null && hasPort(policy.blockedPorts, port)) {
      return { ok: false, reason: 'blocked_port' };
    }
    return { ok: true };
  }
  const bare = host.replace(/\.+$/, '');
  if (BLOCKED_HOSTNAMES.has(bare)) {
    return { ok: false, reason: 'blocked_hostname' };
  }
  if (isLocalhostName(host)) {
    if (!isAllowedLocalhost(host, policy.allowLocalhost)) {
      return { ok: false, reason: 'loopback_hostname' };
    }
    if (hasPort(policy.blockedPorts, port)) {
      return { ok: false, reason: 'blocked_port' };
    }
    return { ok: true };
  }
  return { ok: true, needsDns: bare, port };
}

export interface EgressEndpoint {
  address: string;
  family: 4 | 6;
}

export type ResolvedEgress =
  | {
      ok: true;
      host: string;
      port: number;
      address: string;
      family: 4 | 6;
      addresses: EgressEndpoint[];
    }
  | { ok: false; reason: string };

export async function resolveEgress(
  rawUrl: string,
  policy: EgressPolicy = {},
  opts: { allowWebSocket?: boolean; failOnDnsError?: boolean } = {},
): Promise<ResolvedEgress> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'invalid_url' };
  }
  const sync = checkEgressUrlSync(rawUrl, policy, opts);
  if (!sync.ok) return sync;
  const port = url.port ? Number(url.port) : defaultPortFor(url.protocol);
  const host = url.hostname.toLowerCase();
  const bare = stripBrackets(host).replace(/\.+$/, '');
  const blockPrivate = policy.blockPrivateNetworks === true;
  if (isIpLiteralHost(host)) {
    const family = isIP(bare);
    if (family !== 4 && family !== 6) return { ok: false, reason: 'invalid_ip' };
    return {
      ok: true,
      host: bare,
      port,
      address: bare,
      family,
      addresses: [{ address: bare, family }],
    };
  }
  if (!sync.needsDns) {
    const resolveDns =
      policy.dnsLookup ?? ((h: string) => lookup(h, { all: true, verbatim: true }));
    let addrs: readonly { address: string; family: number }[] = [];
    try {
      addrs = await resolveDns(bare);
    } catch {
      addrs = [];
    }
    if (addrs.length > 0) {
      const endpoints: EgressEndpoint[] = [];
      for (const a of addrs) {
        const problem = classifyIpAddress(a.address, true);
        if (problem !== 'loopback_ip') return { ok: false, reason: problem ?? 'non_loopback_ip' };
        const fam = isIP(a.address);
        if (fam === 4 || fam === 6) endpoints.push({ address: a.address, family: fam });
      }
      if (endpoints.length > 0) {
        endpoints.sort((a, b) => a.family - b.family);
        const first = endpoints[0] as EgressEndpoint;
        return {
          ok: true,
          host: bare,
          port,
          address: first.address,
          family: first.family,
          addresses: endpoints,
        };
      }
    }
    return {
      ok: true,
      host: bare,
      port,
      address: '127.0.0.1',
      family: 4,
      addresses: [
        { address: '127.0.0.1', family: 4 },
        { address: '::1', family: 6 },
      ],
    };
  }
  const resolveDns = policy.dnsLookup ?? ((h: string) => lookup(h, { all: true, verbatim: true }));
  let addrs: readonly { address: string; family: number }[];
  try {
    addrs = await resolveDns(sync.needsDns);
  } catch {
    return { ok: false, reason: 'dns_lookup_failed' };
  }
  if (addrs.length === 0) {
    return { ok: false, reason: 'dns_lookup_failed' };
  }
  const endpoints: EgressEndpoint[] = [];
  for (const a of addrs) {
    const problem = classifyIpAddress(a.address, blockPrivate);
    if (problem) return { ok: false, reason: problem };
    if (classifyIpAddress(a.address, true) !== null && hasPort(policy.blockedPorts, port)) {
      return { ok: false, reason: 'blocked_port' };
    }
    const cleanAddr = stripBrackets(a.address);
    const fam = isIP(cleanAddr);
    if (fam !== 4 && fam !== 6) return { ok: false, reason: 'invalid_ip' };
    endpoints.push({ address: cleanAddr, family: fam });
  }
  const first = endpoints[0] as EgressEndpoint;
  return {
    ok: true,
    host: sync.needsDns,
    port,
    address: first.address,
    family: first.family,
    addresses: endpoints,
  };
}

export async function checkEgress(
  rawUrl: string,
  policy: EgressPolicy = {},
  opts: { allowWebSocket?: boolean; failOnDnsError?: boolean } = {},
): Promise<EgressVerdict> {
  const sync = checkEgressUrlSync(rawUrl, policy, opts);
  if (!sync.ok) return sync;
  if (!sync.needsDns) return { ok: true };
  const resolveDns =
    policy.dnsLookup ?? ((host: string) => lookup(host, { all: true, verbatim: true }));
  let addrs: readonly { address: string; family: number }[];
  try {
    addrs = await resolveDns(sync.needsDns);
  } catch {
    return opts.failOnDnsError ? { ok: false, reason: 'dns_lookup_failed' } : { ok: true };
  }
  if (addrs.length === 0) {
    return opts.failOnDnsError ? { ok: false, reason: 'dns_lookup_failed' } : { ok: true };
  }
  const blockPrivate = policy.blockPrivateNetworks === true;
  for (const a of addrs) {
    const problem = classifyIpAddress(a.address, blockPrivate);
    if (problem) return { ok: false, reason: problem };
    if (
      sync.port !== undefined &&
      classifyIpAddress(a.address, true) !== null &&
      hasPort(policy.blockedPorts, sync.port)
    ) {
      return { ok: false, reason: 'blocked_port' };
    }
  }
  return { ok: true };
}
