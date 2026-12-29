/**
 * Reverse Proxy Configuration
 *
 * Domains are configured via environment variables:
 * - `PROXY_TARGET`: Primary upstream origin mapped directly to `/`.
 * - `PROXY_ALLOWED_HOSTS`: Comma-separated hostnames or wildcard patterns
 *   permitted for `/<host>/<path>` proxying and URL rewriting.
 *
 * Private, loopback, and link-local addresses are always blocked regardless of this list.
 */
const allowedHosts = (process.env.PROXY_ALLOWED_HOSTS ?? '')
  .split(',')
  .map((host) => host.trim())
  .filter(Boolean);

export default {
  target: (process.env.PROXY_TARGET ?? '').trim(),

  allowedHosts,

  /** Upstream request timeout in milliseconds */
  timeoutMs: 30_000,

  /** Maximum allowed request body size in bytes (25 MB) */
  maxBodyBytes: 25 * 1024 * 1024,

  /** Content types whose body URLs are rewritten to stay inside the proxy */
  rewriteContentTypes: [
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
  ],

  /** Additional upstream response headers stripped before returning to client */
  stripResponseHeaders: [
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
  ],
};
