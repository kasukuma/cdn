import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import { Readable } from 'node:stream';
import { loadProxyConfig, type ProxyConfig } from './src/proxy/config.ts';
import {
  assertPublicDnsResolution,
  resolveTargetUrl,
  validateOutboundUrl,
} from './src/proxy/hostPolicy.ts';
import {
  rewriteAbsoluteUrlsInText,
  rewriteCss,
  rewriteHtml,
  rewriteLocationHeader,
  rewriteSetCookieHeader,
  shouldRewriteContentType,
} from './src/proxy/rewrite.ts';
import {
  checkRateLimit,
  claimInitialPassword,
  clearSessionCookie,
  createAuthState,
  createSessionToken,
  getEnvPassword,
  isOriginAllowedForCsrf,
  isPasswordConfigured,
  isRequestAuthenticated,
  renderAuthPage,
  sanitizeNextPath,
  setSessionCookie,
  stripSessionCookieFromHeader,
  verifyPassword,
} from './src/proxy/auth.ts';

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
]);

const PORT = Number.parseInt(process.env.PORT ?? '3000', 10) || 3000;

function wantsHtmlResponse(req: Request): boolean {
  const accept = req.headers.accept ?? '';
  if (accept.includes('text/html')) return true;
  if (req.method.toUpperCase() === 'GET' && !accept.includes('application/json') && !req.headers['x-requested-with']) {
    const secFetchDest = req.headers['sec-fetch-dest'];
    if (secFetchDest === 'document' || secFetchDest === 'iframe' || !secFetchDest) {
      return true;
    }
  }
  return false;
}

function sendAuthChallenge(
  res: Response,
  req: Request,
  mode: 'login' | 'setup',
  error?: string,
  nextPath?: string,
): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'",
  );
  if (wantsHtmlResponse(req)) {
    res.status(401).type('html').send(
      renderAuthPage({
        mode,
        nextPath: nextPath ?? req.originalUrl ?? '/',
        error,
      }),
    );
  } else {
    res.status(401).json({ error: error ?? 'Authentication required.' });
  }
}

function readRawBody(req: Request, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function buildUpstreamRequestHeaders(
  req: Request,
  upstreamUrl: URL,
  hostPrefix: string,
): Headers {
  const headers = new Headers();

  for (const [key, rawValue] of Object.entries(req.headers)) {
    if (rawValue === undefined) continue;
    const lower = key.toLowerCase();
    if (
      HOP_BY_HOP_HEADERS.has(lower) ||
      lower.startsWith('cf-') ||
      lower.startsWith('x-forwarded-') ||
      lower === 'x-real-ip' ||
      lower === 'accept-encoding' ||
      lower === 'origin' ||
      lower === 'referer' ||
      lower === 'cookie' ||
      lower === 'authorization'
    ) {
      continue;
    }

    const value = Array.isArray(rawValue) ? rawValue.join(', ') : rawValue;
    headers.set(lower, value);
  }

  // Strip our proxy session cookie before forwarding cookies upstream
  const forwardedCookie = stripSessionCookieFromHeader(req.headers.cookie);
  if (forwardedCookie) {
    headers.set('cookie', forwardedCookie);
  }

  // Rewrite Origin and Referer to match the upstream target origin so antiforgery checks pass
  if (req.headers.origin) {
    headers.set('origin', upstreamUrl.origin);
  }
  if (typeof req.headers.referer === 'string') {
    try {
      const refUrl = new URL(req.headers.referer);
      let refPath = refUrl.pathname;
      if (hostPrefix && refPath.startsWith(hostPrefix)) {
        refPath = refPath.slice(hostPrefix.length) || '/';
      }
      headers.set('referer', `${upstreamUrl.origin}${refPath}${refUrl.search}`);
    } catch {
      headers.set('referer', upstreamUrl.origin);
    }
  }

  return headers;
}

async function handleProxyRequest(
  req: Request,
  res: Response,
  config: ProxyConfig,
): Promise<void> {
  const route = resolveTargetUrl(req.originalUrl, config);

  if (route.kind === 'invalid') {
    res.status(400).type('text/plain').send(route.reason);
    return;
  }

  if (route.kind === 'forbidden') {
    res.status(403).type('text/plain').send(route.reason);
    return;
  }

  const { upstreamUrl, hostPrefix } = route;
  const check = validateOutboundUrl(upstreamUrl, config);
  if (!check.ok) {
    res.status(403).type('text/plain').send(check.reason);
    return;
  }

  try {
    await assertPublicDnsResolution(upstreamUrl.hostname);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Blocked destination host.';
    res.status(403).type('text/plain').send(message);
    return;
  }

  const method = req.method.toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD';
  let requestBody: Buffer | undefined;

  if (hasBody) {
    try {
      const raw = await readRawBody(req, config.maxBodyBytes);
      if (raw.length > 0) {
        requestBody = raw;
      }
    } catch (err) {
      if (err instanceof Error && err.message === 'PAYLOAD_TOO_LARGE') {
        res.status(413).type('text/plain').send('Request body exceeds maxBodyBytes.');
        return;
      }
      res.status(400).type('text/plain').send('Failed to read request body.');
      return;
    }
  }

  const upstreamHeaders = buildUpstreamRequestHeaders(req, upstreamUrl, hostPrefix);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.timeoutMs);

  let upstreamRes: globalThis.Response;
  try {
    upstreamRes = await fetch(upstreamUrl.href, {
      method,
      headers: upstreamHeaders,
      body: requestBody ? new Uint8Array(requestBody) : undefined,
      redirect: 'manual',
      signal: controller.signal,
    });
  } catch (err) {
    clearTimeout(timeout);
    if (err instanceof Error && err.name === 'AbortError') {
      res.status(504).type('text/plain').send('Upstream request timed out.');
      return;
    }
    const detail = err instanceof Error ? err.message : 'Upstream fetch failed.';
    res.status(502).type('text/plain').send(`Bad Gateway: ${detail}`);
    return;
  }

  clearTimeout(timeout);

  // Determine whether body should be decoded & rewritten
  const contentType = upstreamRes.headers.get('content-type');
  const rewriteMode = method === 'HEAD' || upstreamRes.status === 204 || upstreamRes.status === 304
    ? null
    : shouldRewriteContentType(contentType, config);
  const wasEncoded = upstreamRes.headers.has('content-encoding');
  const strippedSet = new Set(config.stripResponseHeaders);

  res.status(upstreamRes.status);

  // Copy safe response headers
  upstreamRes.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (
      lower === 'set-cookie' ||
      lower === 'location' ||
      lower === 'content-encoding' ||
      strippedSet.has(lower) ||
      HOP_BY_HOP_HEADERS.has(lower)
    ) {
      return;
    }
    // Preserve content-length only when streaming unmodified, unencoded bytes
    if (lower === 'content-length' && (rewriteMode !== null || wasEncoded)) {
      return;
    }
    res.setHeader(key, value);
  });

  // Preserve original content-length if not rewritten and not decompressed
  if (rewriteMode === null && !wasEncoded) {
    const cl = upstreamRes.headers.get('content-length');
    if (cl) {
      res.setHeader('content-length', cl);
    }
  }

  // Rewrite Location redirect header
  const location = upstreamRes.headers.get('location');
  if (location) {
    res.setHeader('location', rewriteLocationHeader(location, upstreamUrl, config));
  }

  // Rewrite Set-Cookie headers for proxy origin & iframe compatibility
  const setCookies = typeof upstreamRes.headers.getSetCookie === 'function'
    ? upstreamRes.headers.getSetCookie()
    : [];
  for (const cookie of setCookies) {
    res.append('Set-Cookie', rewriteSetCookieHeader(cookie, hostPrefix));
  }

  if (method === 'HEAD' || upstreamRes.status === 204 || upstreamRes.status === 304 || !upstreamRes.body) {
    res.end();
    return;
  }

  if (rewriteMode !== null) {
    try {
      const text = await upstreamRes.text();
      let rewritten = text;
      if (rewriteMode === 'html') {
        rewritten = rewriteHtml(text, upstreamUrl, config);
      } else if (rewriteMode === 'css') {
        rewritten = rewriteCss(text, upstreamUrl, config);
      } else {
        rewritten = rewriteAbsoluteUrlsInText(text, config);
      }
      const buf = Buffer.from(rewritten, 'utf8');
      res.setHeader('content-length', String(buf.length));
      res.send(buf);
    } catch {
      res.status(502).type('text/plain').send('Failed to rewrite upstream response.');
    }
    return;
  }

  // Stream binary / non-rewritten responses directly (supports images, video, fonts, range requests)
  try {
    const readable = Readable.fromWeb(upstreamRes.body as unknown as import('node:stream/web').ReadableStream);
    readable.on('error', () => {
      if (!res.headersSent) {
        res.status(502).end();
      } else {
        res.destroy();
      }
    });
    res.on('close', () => {
      if (!readable.destroyed) {
        readable.destroy();
      }
    });
    readable.pipe(res);
  } catch {
    res.status(502).end();
  }
}

async function start(): Promise<void> {
  let config: ProxyConfig | null = null;
  let configError: string | null = null;
  try {
    config = await loadProxyConfig();
  } catch (err) {
    configError = err instanceof Error ? err.message : 'Invalid proxy configuration.';
  }
  const authState = createAuthState(process.env.PROXY_SESSION_SECRET);
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  const authBodyParser = express.urlencoded({ extended: false, limit: '16kb' });
  const authJsonParser = express.json({ limit: '16kb' });

  app.post('/__proxy_auth/setup', authBodyParser, authJsonParser, (req, res) => {
    if (!isOriginAllowedForCsrf(req)) {
      res.status(403).type('text/plain').send('Forbidden origin.');
      return;
    }
    const clientKey = req.ip ?? 'unknown';
    if (!checkRateLimit(clientKey, authState)) {
      res.status(429).type('text/plain').send('Too many attempts. Please wait and try again.');
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const nextPath = sanitizeNextPath(req.body?.next);
    const result = claimInitialPassword(password, authState);
    if (!result.ok) {
      sendAuthChallenge(
        res,
        req,
        isPasswordConfigured(authState) ? 'login' : 'setup',
        result.error,
        nextPath,
      );
      return;
    }

    const token = createSessionToken(authState);
    setSessionCookie(res, token);
    if (req.headers.accept?.includes('application/json') && !req.headers.accept.includes('text/html')) {
      res.status(200).json({ ok: true, redirect: nextPath });
      return;
    }
    res.redirect(303, nextPath);
  });

  app.post('/__proxy_auth/login', authBodyParser, authJsonParser, (req, res) => {
    if (!isOriginAllowedForCsrf(req)) {
      res.status(403).type('text/plain').send('Forbidden origin.');
      return;
    }
    const clientKey = req.ip ?? 'unknown';
    if (!checkRateLimit(clientKey, authState)) {
      res.status(429).type('text/plain').send('Too many attempts. Please wait and try again.');
      return;
    }

    const nextPath = sanitizeNextPath(req.body?.next);
    if (!isPasswordConfigured(authState)) {
      sendAuthChallenge(res, req, 'setup', undefined, nextPath);
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!verifyPassword(password, authState)) {
      sendAuthChallenge(res, req, 'login', 'パスワードが正しくありません。', nextPath);
      return;
    }

    const token = createSessionToken(authState);
    setSessionCookie(res, token);
    if (req.headers.accept?.includes('application/json') && !req.headers.accept.includes('text/html')) {
      res.status(200).json({ ok: true, redirect: nextPath });
      return;
    }
    res.redirect(303, nextPath);
  });

  app.post('/__proxy_auth/logout', (req, res) => {
    if (!isOriginAllowedForCsrf(req)) {
      res.status(403).type('text/plain').send('Forbidden origin.');
      return;
    }
    clearSessionCookie(res);
    res.redirect(303, '/');
  });

  app.all('*', async (req, res) => {
    if (!isPasswordConfigured(authState)) {
      sendAuthChallenge(res, req, 'setup');
      return;
    }

    if (!isRequestAuthenticated(req, authState)) {
      sendAuthChallenge(res, req, 'login');
      return;
    }

    if (!isOriginAllowedForCsrf(req)) {
      res.status(403).type('text/plain').send('Cross-site request blocked.');
      return;
    }

    if (!config) {
      res.status(503).type('text/plain').send(
        configError ?? 'PROXY_TARGET environment variable is not configured.',
      );
      return;
    }

    await handleProxyRequest(req, res, config);
  });

  app.listen(PORT, '0.0.0.0', () => {
    const authMode = getEnvPassword().length > 0 ? 'env' : 'first-run setup';
    if (config) {
      console.log(
        `Reverse proxy listening on http://0.0.0.0:${PORT} -> ${config.target} (allowedHosts: ${config.allowedHosts.length}, auth: ${authMode})`,
      );
    } else {
      console.log(
        `Reverse proxy listening on http://0.0.0.0:${PORT} (waiting for PROXY_TARGET env var, auth: ${authMode})`,
      );
    }
  });
}

start().catch((err) => {
  console.error('Failed to start reverse proxy:', err);
  process.exit(1);
});
