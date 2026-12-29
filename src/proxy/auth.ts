import crypto from 'node:crypto';
import type { Request, Response } from 'express';

export const SESSION_COOKIE_NAME = '__proxy_session';
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_ATTEMPTS = 15;

export interface AuthState {
  sessionSecret: Buffer;
  claimedPasswordHash: { salt: string; hash: string } | null;
  attempts: Map<string, number[]>;
}

export function createAuthState(envSecret?: string): AuthState {
  const sessionSecret = envSecret && envSecret.length >= 16
    ? crypto.createHash('sha256').update(envSecret).digest()
    : crypto.randomBytes(32);

  return {
    sessionSecret,
    claimedPasswordHash: null,
    attempts: new Map(),
  };
}

export function getEnvPassword(): string {
  const raw = process.env.PROXY_PASSWORD;
  return typeof raw === 'string' ? raw : '';
}

export function isPasswordConfigured(state: AuthState): boolean {
  return getEnvPassword().length > 0 || state.claimedPasswordHash !== null;
}

export function getActivePasswordFingerprint(state: AuthState): string {
  const envPw = getEnvPassword();
  if (envPw.length > 0) {
    return crypto.createHash('sha256').update(`env:${envPw}`).digest('base64url').slice(0, 16);
  }
  if (state.claimedPasswordHash) {
    return crypto
      .createHash('sha256')
      .update(`claimed:${state.claimedPasswordHash.salt}:${state.claimedPasswordHash.hash}`)
      .digest('base64url')
      .slice(0, 16);
  }
  return 'none';
}

export function hashPassword(password: string, salt?: string): { salt: string; hash: string } {
  const actualSalt = salt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return { salt: actualSalt, hash: derived };
}

function timingSafeEqualString(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function verifyPassword(candidate: string, state: AuthState): boolean {
  if (typeof candidate !== 'string' || candidate.length === 0) return false;

  const envPw = getEnvPassword();
  if (envPw.length > 0) {
    return timingSafeEqualString(candidate, envPw);
  }

  if (state.claimedPasswordHash) {
    const { salt, hash } = state.claimedPasswordHash;
    const derived = crypto.scryptSync(candidate, salt, 64);
    const expected = Buffer.from(hash, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  }

  return false;
}

export function claimInitialPassword(password: string, state: AuthState): { ok: true } | { ok: false; error: string } {
  if (getEnvPassword().length > 0) {
    return { ok: false, error: 'Password is already configured via environment variable.' };
  }
  if (state.claimedPasswordHash !== null) {
    return { ok: false, error: 'Password has already been set.' };
  }
  if (typeof password !== 'string' || password.length < 4) {
    return { ok: false, error: 'Password must be at least 4 characters.' };
  }
  state.claimedPasswordHash = hashPassword(password);
  return { ok: true };
}

export function createSessionToken(state: AuthState, nowMs = Date.now()): string {
  const payload = {
    exp: Math.floor(nowMs / 1000) + SESSION_TTL_SECONDS,
    fp: getActivePasswordFingerprint(state),
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', state.sessionSecret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string | undefined, state: AuthState, nowMs = Date.now()): boolean {
  if (!token || typeof token !== 'string') return false;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== token.lastIndexOf('.')) return false;

  const encoded = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  if (!encoded || !sig) return false;

  const expectedSig = crypto.createHmac('sha256', state.sessionSecret).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return false;
  }

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      exp?: unknown;
      fp?: unknown;
    };
    if (typeof parsed.exp !== 'number' || parsed.exp < Math.floor(nowMs / 1000)) {
      return false;
    }
    if (parsed.fp !== getActivePasswordFingerprint(state)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function parseCookieHeader(headerValue: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!headerValue) return result;
  for (const part of headerValue.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key) {
      result[key] = val;
    }
  }
  return result;
}

export function stripSessionCookieFromHeader(headerValue: string | undefined): string | undefined {
  if (!headerValue) return undefined;
  const kept = headerValue
    .split(';')
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && !p.startsWith(`${SESSION_COOKIE_NAME}=`));
  return kept.length > 0 ? kept.join('; ') : undefined;
}

export function setSessionCookie(res: Response, token: string): void {
  res.append(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${SESSION_TTL_SECONDS}`,
  );
}

export function clearSessionCookie(res: Response): void {
  res.append(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0`,
  );
}

export function isRequestAuthenticated(req: Request, state: AuthState): boolean {
  if (!isPasswordConfigured(state)) {
    return false;
  }

  // 1. Check Authorization header (Bearer or Basic) for CLI/API clients
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string') {
    if (authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      if (verifyPassword(token, state)) return true;
    } else if (authHeader.startsWith('Basic ')) {
      try {
        const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
        const colonIdx = decoded.indexOf(':');
        const pw = colonIdx === -1 ? decoded : decoded.slice(colonIdx + 1);
        if (verifyPassword(pw, state)) return true;
      } catch {
        // ignore malformed basic header
      }
    }
  }

  // 2. Check signed session cookie
  const cookies = parseCookieHeader(req.headers.cookie);
  return verifySessionToken(cookies[SESSION_COOKIE_NAME], state);
}

/**
 * Verifies Origin header matches X-Forwarded-Host or Host on cookie-authenticated
 * mutating requests to protect against CSRF.
 */
export function isOriginAllowedForCsrf(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return true;
  }
  if (req.headers['x-requested-with']) {
    return true;
  }
  const origin = req.headers.origin;
  if (!origin || typeof origin !== 'string') {
    return true;
  }
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const forwardedHostRaw = req.headers['x-forwarded-host'];
    const forwardedHost = (Array.isArray(forwardedHostRaw) ? forwardedHostRaw[0] : forwardedHostRaw)
      ?.split(',')[0]
      .trim()
      .toLowerCase();
    const hostHeader = req.headers.host?.toLowerCase();
    return originHost === hostHeader || (Boolean(forwardedHost) && originHost === forwardedHost);
  } catch {
    return false;
  }
}

export function checkRateLimit(clientKey: string, state: AuthState, nowMs = Date.now()): boolean {
  const timestamps = state.attempts.get(clientKey) ?? [];
  const fresh = timestamps.filter((t) => nowMs - t < RATE_LIMIT_WINDOW_MS);
  if (fresh.length >= RATE_LIMIT_MAX_ATTEMPTS) {
    state.attempts.set(clientKey, fresh);
    return false;
  }
  fresh.push(nowMs);
  state.attempts.set(clientKey, fresh);
  return true;
}

export function sanitizeNextPath(rawNext: unknown): string {
  if (typeof rawNext !== 'string') return '/';
  const trimmed = rawNext.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/__proxy_auth')) {
    return '/';
  }
  return trimmed;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderAuthPage(options: {
  mode: 'login' | 'setup';
  nextPath: string;
  error?: string;
}): string {
  const isSetup = options.mode === 'setup';
  const action = isSetup ? '/__proxy_auth/setup' : '/__proxy_auth/login';
  const heading = isSetup ? 'パスワード設定' : 'パスワード';
  const hint = isSetup
    ? '環境変数 PROXY_PASSWORD が未設定のため、初回パスワードを設定してください。'
    : '';
  const buttonLabel = isSetup ? '設定して続行' : '入室';
  const errorHtml = options.error
    ? `<p role="alert" style="margin:0 0 12px;color:#f87171;font-size:13px">${escapeHtml(options.error)}</p>`
    : '';
  const hintHtml = hint
    ? `<p style="margin:0 0 16px;color:#9ca3af;font-size:12px;line-height:1.5">${escapeHtml(hint)}</p>`
    : '';

  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(heading)}</title>
</head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0a0c;color:#f3f4f6;font-family:system-ui,-apple-system,sans-serif">
<main style="width:100%;max-width:320px;padding:24px;box-sizing:border-box">
<form method="post" action="${action}" style="display:flex;flex-direction:column">
<input type="hidden" name="next" value="${escapeHtml(sanitizeNextPath(options.nextPath))}">
<label for="proxy-password" style="font-size:14px;font-weight:500;margin:0 0 10px">${escapeHtml(heading)}</label>
${hintHtml}
${errorHtml}
<input id="proxy-password" name="password" type="password" autocomplete="${isSetup ? 'new-password' : 'current-password'}" required autofocus placeholder="Password" style="padding:10px 12px;border:1px solid #27272a;border-radius:6px;background:#141418;color:#f3f4f6;font-size:14px;outline:none;margin:0 0 12px">
<button type="submit" style="padding:10px 12px;border:0;border-radius:6px;background:#e5e7eb;color:#0a0a0c;font-size:14px;font-weight:600;cursor:pointer">${escapeHtml(buttonLabel)}</button>
</form>
</main>
</body>
</html>`;
}
