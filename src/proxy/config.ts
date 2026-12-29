import path from 'node:path';
import { pathToFileURL } from 'node:url';

export interface ProxyConfig {
  target: string;
  targetUrl: URL;
  allowedHosts: string[];
  timeoutMs: number;
  maxBodyBytes: number;
  rewriteContentTypes: string[];
  stripResponseHeaders: string[];
}

interface RawProxyConfig {
  target?: unknown;
  allowedHosts?: unknown;
  timeoutMs?: unknown;
  maxBodyBytes?: unknown;
  rewriteContentTypes?: unknown;
  stripResponseHeaders?: unknown;
}

const DEFAULT_REWRITE_CONTENT_TYPES = [
  'text/html',
  'text/css',
  'application/javascript',
  'text/javascript',
  'application/x-javascript',
  'application/json',
  'application/manifest+json',
  'application/xml',
  'text/xml',
  'image/svg+xml',
];

const DEFAULT_STRIP_RESPONSE_HEADERS = [
  'x-frame-options',
  'content-security-policy',
  'content-security-policy-report-only',
  'strict-transport-security',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'report-to',
  'nel',
  'alt-svc',
];

export function parseAllowedHostsEnv(raw: unknown): string[] {
  if (typeof raw !== 'string') return [];
  const seen = new Set<string>();
  for (const part of raw.split(',')) {
    const cleaned = part.trim().toLowerCase();
    if (cleaned.length > 0) {
      seen.add(cleaned);
    }
  }
  return [...seen];
}

export function normalizeProxyConfig(raw: RawProxyConfig): ProxyConfig {
  const targetStr = typeof raw.target === 'string' ? raw.target.trim().replace(/\/+$/, '') : '';
  if (!targetStr) {
    throw new Error('PROXY_TARGET environment variable is required.');
  }

  const targetUrl = new URL(targetStr);
  if (targetUrl.protocol !== 'https:' && targetUrl.protocol !== 'http:') {
    throw new Error(`Invalid proxy target protocol: ${targetUrl.protocol}`);
  }
  if (targetUrl.username || targetUrl.password) {
    throw new Error('Proxy target URL must not embed credentials.');
  }

  const rawHosts = Array.isArray(raw.allowedHosts) ? raw.allowedHosts : [];
  const allowedHostSet = new Set(
    rawHosts
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim().toLowerCase())
      .filter((item) => item.length > 0),
  );
  allowedHostSet.add(targetUrl.hostname.toLowerCase());
  const allowedHosts = [...allowedHostSet];

  const timeoutMs =
    typeof raw.timeoutMs === 'number' && Number.isFinite(raw.timeoutMs) && raw.timeoutMs > 0
      ? Math.min(raw.timeoutMs, 120_000)
      : 30_000;

  const maxBodyBytes =
    typeof raw.maxBodyBytes === 'number' && Number.isFinite(raw.maxBodyBytes) && raw.maxBodyBytes > 0
      ? Math.min(raw.maxBodyBytes, 100 * 1024 * 1024)
      : 25 * 1024 * 1024;

  const rewriteContentTypes = Array.isArray(raw.rewriteContentTypes)
    ? raw.rewriteContentTypes
        .filter((item): item is string => typeof item === 'string')
        .map((item) => item.trim().toLowerCase())
        .filter((item) => item.length > 0)
    : DEFAULT_REWRITE_CONTENT_TYPES;

  const stripResponseHeaders = Array.isArray(raw.stripResponseHeaders)
    ? raw.stripResponseHeaders
        .filter((item): item is string => typeof item === 'string')
        .map((item) => item.trim().toLowerCase())
        .filter((item) => item.length > 0)
    : DEFAULT_STRIP_RESPONSE_HEADERS;

  return {
    target: targetUrl.origin,
    targetUrl,
    allowedHosts,
    timeoutMs,
    maxBodyBytes,
    rewriteContentTypes,
    stripResponseHeaders,
  };
}

export async function loadProxyConfig(configPath?: string): Promise<ProxyConfig> {
  const resolvedPath = configPath
    ? path.resolve(configPath)
    : path.resolve(process.cwd(), 'proxy.config.js');
  const mod = await import(pathToFileURL(resolvedPath).href);
  const raw: RawProxyConfig = (mod && typeof mod === 'object' && 'default' in mod ? mod.default : mod) ?? {};
  return normalizeProxyConfig(raw);
}
