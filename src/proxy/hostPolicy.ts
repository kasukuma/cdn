import dns from 'node:dns/promises';
import net from 'node:net';
import type { ProxyConfig } from './config.ts';

const STATIC_EXTENSIONS = new Set([
  'html', 'htm', 'xhtml', 'xml', 'json', 'webmanifest', 'txt', 'md', 'csv', 'map',
  'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'css', 'scss', 'less', 'wasm',
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico', 'bmp', 'tiff',
  'woff', 'woff2', 'ttf', 'otf', 'eot',
  'mp4', 'webm', 'ogg', 'ogv', 'mp3', 'wav', 'm4a', 'flac', 'm3u8', 'ts',
  'pdf', 'zip', 'gz', 'tar', 'rar', '7z',
  'rss', 'atom', 'php', 'asp', 'aspx', 'jsp', 'cgi',
]);

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export type ResolvedProxyRoute =
  | {
      kind: 'proxy';
      upstreamUrl: URL;
      isExternalHost: boolean;
      hostPrefix: string;
    }
  | {
      kind: 'forbidden';
      host: string;
      reason: string;
    }
  | {
      kind: 'invalid';
      reason: string;
    };

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inCidr4(ip: string, base: string, bits: number): boolean {
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

/**
 * Returns true if the given IP address is loopback, private, link-local,
 * carrier-grade NAT, metadata, multicast, or otherwise non-public.
 */
export function isIpPrivateOrReserved(rawIp: string): boolean {
  let ip = rawIp.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }

  const version = net.isIP(ip);
  if (version === 4) {
    return (
      inCidr4(ip, '0.0.0.0', 8) ||
      inCidr4(ip, '10.0.0.0', 8) ||
      inCidr4(ip, '100.64.0.0', 10) ||
      inCidr4(ip, '127.0.0.0', 8) ||
      inCidr4(ip, '169.254.0.0', 16) ||
      inCidr4(ip, '172.16.0.0', 12) ||
      inCidr4(ip, '192.0.0.0', 24) ||
      inCidr4(ip, '192.0.2.0', 24) ||
      inCidr4(ip, '192.168.0.0', 16) ||
      inCidr4(ip, '198.18.0.0', 15) ||
      inCidr4(ip, '198.51.100.0', 24) ||
      inCidr4(ip, '203.0.113.0', 24) ||
      inCidr4(ip, '224.0.0.0', 4) ||
      inCidr4(ip, '240.0.0.0', 4)
    );
  }

  if (version === 6) {
    // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:7f00:1
    const v4MappedMatch = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (v4MappedMatch) {
      return isIpPrivateOrReserved(v4MappedMatch[1]);
    }
    const v4MappedHexMatch = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4MappedHexMatch) {
      const hi = Number.parseInt(v4MappedHexMatch[1], 16);
      const lo = Number.parseInt(v4MappedHexMatch[2], 16);
      const dotted = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isIpPrivateOrReserved(dotted);
    }

    if (ip === '::' || ip === '::1') return true;
    // fc00::/7 (unique local), fe80::/10 (link-local), ff00::/8 (multicast), 2001:db8::/32 (docs)
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true;
    if (/^fe[89ab]/.test(ip)) return true;
    if (ip.startsWith('ff')) return true;
    if (ip.startsWith('2001:db8:')) return true;
    if (ip.startsWith('::') && !ip.startsWith('::ffff:')) return true;
    return false;
  }

  return false;
}

export function normalizeHostname(input: string): string {
  let host = input.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1);
  }
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return host;
}

export function isLocalhostName(hostname: string): boolean {
  const h = normalizeHostname(hostname);
  return (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h === 'metadata.google.internal' ||
    h === 'metadata' ||
    h.endsWith('.internal')
  );
}

/**
 * Matches a hostname against an allowlist pattern.
 * - Exact match: "example.com" matches only "example.com"
 * - Wildcard match: "*.example.com" matches "api.example.com" and "a.b.example.com" (not "example.com" itself)
 */
export function matchHostPattern(hostname: string, rawPattern: string): boolean {
  const host = normalizeHostname(hostname);
  const pattern = normalizeHostname(rawPattern);
  if (!host || !pattern) return false;
  if (pattern === host) return true;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1); // includes leading dot
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return false;
}

export function isHostAllowed(hostname: string, allowedHosts: readonly string[]): boolean {
  const host = normalizeHostname(hostname);
  if (!host) return false;
  if (isLocalhostName(host)) return false;
  if (net.isIP(host) !== 0) return false;
  return allowedHosts.some((pattern) => matchHostPattern(host, pattern));
}

export function isLikelyExternalHostSegment(segment: string): boolean {
  if (!segment || segment.length > 253) return false;

  // Check raw IPv4 or bracketed IPv6 literal (always treated as a host segment so SSRF blocks it)
  if (net.isIP(segment) !== 0) return true;
  if (segment.startsWith('[') && segment.endsWith(']') && net.isIP(segment.slice(1, -1)) !== 0) {
    return true;
  }
  if (isLocalhostName(segment)) return true;

  // Must contain at least one dot to look like a domain name
  if (!segment.includes('.')) return false;
  if (segment.startsWith('.') || segment.endsWith('.')) return false;

  const labels = segment.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) return false;
  }

  const tld = labels[labels.length - 1].toLowerCase();
  if (STATIC_EXTENSIONS.has(tld)) return false;
  if (!/^[a-z]{2,24}$|^xn--[a-z0-9-]+$/i.test(tld)) return false;

  return true;
}

function splitFirstPathSegment(pathname: string): { first: string; rest: string } {
  const trimmed = pathname.startsWith('/') ? pathname.slice(1) : pathname;
  if (!trimmed) return { first: '', rest: '/' };
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    return { first: trimmed, rest: '/' };
  }
  return {
    first: trimmed.slice(0, slashIdx),
    rest: trimmed.slice(slashIdx) || '/',
  };
}

/**
 * Resolves an incoming request URL (`req.originalUrl`) to either:
 * - `/<host>/<path>` -> `https://<host>/<path>` if `<host>` is in `config.allowedHosts`
 * - `/<host>/<path>` -> forbidden (403) if `<host>` looks like a host/IP not in `config.allowedHosts`
 * - `/<path>`        -> `${config.target}/<path>` otherwise
 */
export function resolveTargetUrl(rawOriginalUrl: string, config: ProxyConfig): ResolvedProxyRoute {
  let parsed: URL;
  try {
    // Reject protocol-relative trickery like "//evil.com/foo" by pinning against dummy origin
    if (rawOriginalUrl.startsWith('//')) {
      return { kind: 'invalid', reason: 'Protocol-relative paths are not allowed.' };
    }
    parsed = new URL(rawOriginalUrl, 'http://proxy.local');
  } catch {
    return { kind: 'invalid', reason: 'Malformed request URL.' };
  }

  const { first, rest } = splitFirstPathSegment(parsed.pathname);
  const firstLower = first.toLowerCase();
  const targetHost = config.targetUrl.hostname.toLowerCase();

  // Explicitly allowlisted `/<host>/<path>` route
  if (first && isHostAllowed(firstLower, config.allowedHosts)) {
    const upstreamUrl = new URL(`https://${firstLower}${rest}${parsed.search}`);
    const isExternalHost = firstLower !== targetHost;
    return {
      kind: 'proxy',
      upstreamUrl,
      isExternalHost,
      hostPrefix: isExternalHost ? `/${firstLower}` : '',
    };
  }

  // Block `/<disallowed-host>/...` and `/<ip>/...` and `/localhost/...`
  if (first && isLikelyExternalHostSegment(firstLower)) {
    return {
      kind: 'forbidden',
      host: firstLower,
      reason: `Host "${firstLower}" is not allowed in proxy.config.js.`,
    };
  }

  // Reject path-level credentials or traversal oddities; proxy normal paths to primary target
  const upstreamUrl = new URL(`${parsed.pathname}${parsed.search}`, config.target);
  if (upstreamUrl.origin !== config.targetUrl.origin) {
    return { kind: 'invalid', reason: 'Resolved path escaped target origin.' };
  }

  return {
    kind: 'proxy',
    upstreamUrl,
    isExternalHost: false,
    hostPrefix: '',
  };
}

export function validateOutboundUrl(url: URL, config: ProxyConfig): { ok: true } | { ok: false; reason: string } {
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { ok: false, reason: `Unsupported protocol: ${url.protocol}` };
  }
  if (url.username || url.password) {
    return { ok: false, reason: 'Embedded URL credentials are not allowed.' };
  }
  const hostname = normalizeHostname(url.hostname);
  if (isLocalhostName(hostname) || (net.isIP(hostname) !== 0 && isIpPrivateOrReserved(hostname))) {
    return { ok: false, reason: `Blocked non-public destination: ${hostname}` };
  }
  if (!isHostAllowed(hostname, config.allowedHosts)) {
    return { ok: false, reason: `Host "${hostname}" is not allowed in proxy.config.js.` };
  }
  return { ok: true };
}

/**
 * Resolves DNS for the outbound hostname and ensures none of the resolved IPs
 * point to loopback, private, link-local, or reserved networks.
 */
export async function assertPublicDnsResolution(hostname: string): Promise<void> {
  const host = normalizeHostname(hostname);
  if (isLocalhostName(host)) {
    throw new Error(`Blocked localhost hostname: ${host}`);
  }
  if (net.isIP(host) !== 0) {
    if (isIpPrivateOrReserved(host)) {
      throw new Error(`Blocked non-public IP: ${host}`);
    }
    return;
  }

  const records = await dns.lookup(host, { all: true, verbatim: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for ${host}`);
  }
  for (const record of records) {
    if (isIpPrivateOrReserved(record.address)) {
      throw new Error(`Blocked host "${host}" resolving to non-public IP.`);
    }
  }
}
