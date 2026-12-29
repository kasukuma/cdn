import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeProxyConfig, parseAllowedHostsEnv } from './config.ts';
import {
  isHostAllowed,
  isIpPrivateOrReserved,
  matchHostPattern,
  resolveTargetUrl,
  validateOutboundUrl,
} from './hostPolicy.ts';
import {
  rewriteAbsoluteUrlsInText,
  rewriteCss,
  rewriteHtml,
  rewriteLocationHeader,
  rewriteSetCookieHeader,
  rewriteSrcset,
  rewriteUrlValue,
} from './rewrite.ts';
import {
  checkRateLimit,
  claimInitialPassword,
  createAuthState,
  createSessionToken,
  sanitizeNextPath,
  stripSessionCookieFromHeader,
  verifyPassword,
  verifySessionToken,
} from './auth.ts';

const testConfig = normalizeProxyConfig({
  target: 'https://origin.example.com',
  allowedHosts: [
    'origin.example.com',
    '*.origin.example.com',
    'cdn.example.net',
    'assets.example.org',
    'fonts.example.org',
  ],
});

test('parseAllowedHostsEnv and normalizeProxyConfig require PROXY_TARGET and normalize env lists', () => {
  assert.deepEqual(
    parseAllowedHostsEnv(' Example.COM , *.example.com,, example.com , cdn.example.net '),
    ['example.com', '*.example.com', 'cdn.example.net'],
  );
  assert.deepEqual(parseAllowedHostsEnv(''), []);
  assert.throws(() => normalizeProxyConfig({ target: '', allowedHosts: [] }), /PROXY_TARGET/);

  const cfg = normalizeProxyConfig({
    target: 'https://app.example.com/',
    allowedHosts: ['cdn.example.net', 'APP.example.com'],
  });
  assert.equal(cfg.target, 'https://app.example.com');
  assert.equal(cfg.allowedHosts.includes('app.example.com'), true);
  assert.equal(cfg.allowedHosts.includes('cdn.example.net'), true);
});

test('isIpPrivateOrReserved detects loopback, private, metadata, and IPv4-mapped IPv6 addresses', () => {
  assert.equal(isIpPrivateOrReserved('127.0.0.1'), true);
  assert.equal(isIpPrivateOrReserved('10.0.0.5'), true);
  assert.equal(isIpPrivateOrReserved('172.16.0.1'), true);
  assert.equal(isIpPrivateOrReserved('192.168.1.10'), true);
  assert.equal(isIpPrivateOrReserved('169.254.169.254'), true);
  assert.equal(isIpPrivateOrReserved('0.0.0.0'), true);
  assert.equal(isIpPrivateOrReserved('::1'), true);
  assert.equal(isIpPrivateOrReserved('::ffff:127.0.0.1'), true);
  assert.equal(isIpPrivateOrReserved('::ffff:7f00:1'), true);
  assert.equal(isIpPrivateOrReserved('fd00::1'), true);
  assert.equal(isIpPrivateOrReserved('fe80::1'), true);

  assert.equal(isIpPrivateOrReserved('1.1.1.1'), false);
  assert.equal(isIpPrivateOrReserved('8.8.8.8'), false);
  assert.equal(isIpPrivateOrReserved('104.21.10.20'), false);
});

test('matchHostPattern and isHostAllowed enforce exact and wildcard patterns safely', () => {
  assert.equal(matchHostPattern('origin.example.com', 'origin.example.com'), true);
  assert.equal(matchHostPattern('api.origin.example.com', '*.origin.example.com'), true);
  assert.equal(matchHostPattern('sub.api.origin.example.com', '*.origin.example.com'), true);
  assert.equal(matchHostPattern('origin.example.com', '*.origin.example.com'), false);
  assert.equal(matchHostPattern('evilorigin.example.com', '*.origin.example.com'), false);

  assert.equal(isHostAllowed('cdn.example.net', testConfig.allowedHosts), true);
  assert.equal(isHostAllowed('evil.example.com', testConfig.allowedHosts), false);
  assert.equal(isHostAllowed('localhost', ['localhost']), false);
  assert.equal(isHostAllowed('127.0.0.1', ['127.0.0.1']), false);
});

test('resolveTargetUrl maps / to target, /<allowed-host>/ to host, and blocks disallowed hosts', () => {
  const root = resolveTargetUrl('/', testConfig);
  assert.equal(root.kind, 'proxy');
  assert.equal(root.upstreamUrl.href, 'https://origin.example.com/');
  assert.equal(root.isExternalHost, false);

  const post = resolveTargetUrl('/post/123?page=2', testConfig);
  assert.equal(post.kind, 'proxy');
  assert.equal(post.upstreamUrl.href, 'https://origin.example.com/post/123?page=2');

  const staticFile = resolveTargetUrl('/robots.txt', testConfig);
  assert.equal(staticFile.kind, 'proxy');
  assert.equal(staticFile.upstreamUrl.href, 'https://origin.example.com/robots.txt');

  const extCdn = resolveTargetUrl('/cdn.example.net/images/a.webp?w=200', testConfig);
  assert.equal(extCdn.kind, 'proxy');
  assert.equal(extCdn.upstreamUrl.href, 'https://cdn.example.net/images/a.webp?w=200');
  assert.equal(extCdn.isExternalHost, true);
  assert.equal(extCdn.hostPrefix, '/cdn.example.net');

  const extSub = resolveTargetUrl('/api.origin.example.com/v1/status', testConfig);
  assert.equal(extSub.kind, 'proxy');
  assert.equal(extSub.upstreamUrl.href, 'https://api.origin.example.com/v1/status');
  assert.equal(extSub.hostPrefix, '/api.origin.example.com');

  const blockedDomain = resolveTargetUrl('/evil.com/secret', testConfig);
  assert.equal(blockedDomain.kind, 'forbidden');

  const blockedIp = resolveTargetUrl('/169.254.169.254/latest/meta-data/', testConfig);
  assert.equal(blockedIp.kind, 'forbidden');

  const blockedLocalhost = resolveTargetUrl('/localhost/admin', testConfig);
  assert.equal(blockedLocalhost.kind, 'forbidden');

  const protoRel = resolveTargetUrl('//evil.com/foo', testConfig);
  assert.equal(protoRel.kind, 'invalid');
});

test('validateOutboundUrl rejects non-http protocols and embedded credentials', () => {
  assert.equal(validateOutboundUrl(new URL('https://origin.example.com/'), testConfig).ok, true);
  assert.equal(validateOutboundUrl(new URL('ftp://origin.example.com/file'), testConfig).ok, false);
  assert.equal(validateOutboundUrl(new URL('https://user:pass@origin.example.com/'), testConfig).ok, false);
  assert.equal(validateOutboundUrl(new URL('https://other.org/'), testConfig).ok, false);
});

test('URL, Location, Set-Cookie, srcset, CSS, and text rewriters work accurately', () => {
  const targetOrigin = new URL('https://origin.example.com/');
  const extOrigin = new URL('https://cdn.example.net/css/main.css');

  assert.equal(rewriteUrlValue('https://origin.example.com/search?q=test', targetOrigin, testConfig), '/search?q=test');
  assert.equal(rewriteUrlValue('//cdn.example.net/a.png', targetOrigin, testConfig), '/cdn.example.net/a.png');
  assert.equal(rewriteUrlValue('/fonts/f.woff2', extOrigin, testConfig), '/cdn.example.net/fonts/f.woff2');
  assert.equal(rewriteUrlValue('https://other.example.net/x', targetOrigin, testConfig), 'https://other.example.net/x');
  assert.equal(rewriteUrlValue('data:image/png;base64,abc', targetOrigin, testConfig), 'data:image/png;base64,abc');

  assert.equal(
    rewriteLocationHeader('https://origin.example.com/login?ok=1', targetOrigin, testConfig),
    '/login?ok=1',
  );
  assert.equal(
    rewriteLocationHeader('/next', extOrigin, testConfig),
    '/cdn.example.net/next',
  );
  assert.equal(
    rewriteLocationHeader('https://other.org/out', targetOrigin, testConfig),
    'https://other.org/out',
  );

  const rewrittenCookie = rewriteSetCookieHeader(
    'sid=abc123; Domain=.origin.example.com; Path=/; SameSite=Strict; HttpOnly',
  );
  assert.equal(rewrittenCookie.includes('Domain='), false);
  assert.equal(rewrittenCookie.includes('SameSite=None'), true);
  assert.equal(rewrittenCookie.includes('Secure'), true);
  assert.equal(rewrittenCookie.includes('Partitioned'), true);
  assert.equal(rewrittenCookie.includes('HttpOnly'), true);

  const extCookie = rewriteSetCookieHeader('cdn=1; Path=/assets', '/cdn.example.net');
  assert.equal(extCookie.includes('Path=/cdn.example.net/assets'), true);

  assert.equal(
    rewriteSrcset('https://cdn.example.net/a.webp 1x, https://origin.example.com/b.webp 2x', targetOrigin, testConfig),
    '/cdn.example.net/a.webp 1x, /b.webp 2x',
  );

  assert.equal(
    rewriteCss(
      `@import "https://fonts.example.org/css2?family=Inter"; body{background:url('/bg.png')}`,
      extOrigin,
      testConfig,
    ),
    `@import "/fonts.example.org/css2?family=Inter"; body{background:url('/cdn.example.net/bg.png')}`,
  );

  const jsInput = 'const a="https://origin.example.com/api";const b="https:\\/\\/cdn.example.net\\/x";const c="https://foo-origin.example.com/keep";const d="https://origin.example.com.evil.com/keep";';
  const jsOut = rewriteAbsoluteUrlsInText(jsInput, testConfig);
  assert.equal(jsOut.includes('const a="/api"'), true);
  assert.equal(jsOut.includes('const b="\\/cdn.example.net\\/x"'), true);
  assert.equal(jsOut.includes('const c="https://foo-origin.example.com/keep"'), true);
  assert.equal(jsOut.includes('const d="https://origin.example.com.evil.com/keep"'), true);
});

test('rewriteHtml strips frame-blocking meta tags, rewrites links/assets/meta, drops SRI, and injects shim', () => {
  const input = `<!doctype html><html><head><meta http-equiv="X-Frame-Options" content="SAMEORIGIN"><meta http-equiv="Content-Security-Policy" content="frame-ancestors 'self'"><meta property="og:url" content="https://origin.example.com"><link rel="stylesheet" href="https://assets.example.org/ajax/libs/x.css" integrity="sha384-abc" crossorigin="anonymous"></head><body><a href="https://origin.example.com/posts">Posts</a><img src="https://cdn.example.net/pic.jpg"><script>var api="https://origin.example.com/api/v1";</script></body></html>`;
  const out = rewriteHtml(input, new URL('https://origin.example.com/'), testConfig);

  assert.equal(out.includes('X-Frame-Options'), false);
  assert.equal(out.includes('Content-Security-Policy'), false);
  assert.equal(out.includes('property="og:url" content="/"'), true);
  assert.equal(out.includes('href="/assets.example.org/ajax/libs/x.css"'), true);
  assert.equal(out.includes('integrity='), false);
  assert.equal(out.includes('crossorigin='), false);
  assert.equal(out.includes('href="/posts"'), true);
  assert.equal(out.includes('src="/cdn.example.net/pic.jpg"'), true);
  assert.equal(out.includes('var api="/api/v1"'), true);
  assert.equal(out.includes('data-proxy-shim="1"'), true);
});

test('auth state supports first-run claim, env override, signed tokens, cookie stripping, and rate limit', () => {
  const prevEnv = process.env.PROXY_PASSWORD;
  try {
    delete process.env.PROXY_PASSWORD;
    const state = createAuthState('unit-test-secret-value-12345');

    assert.equal(claimInitialPassword('ab', state).ok, false);
    assert.equal(claimInitialPassword('secret123', state).ok, true);
    assert.equal(claimInitialPassword('other123', state).ok, false);
    assert.equal(verifyPassword('secret123', state), true);
    assert.equal(verifyPassword('wrong', state), false);

    const token = createSessionToken(state, 1_000_000);
    assert.equal(verifySessionToken(token, state, 1_000_500), true);
    assert.equal(verifySessionToken(`${token}x`, state, 1_000_500), false);
    assert.equal(verifySessionToken(token, state, 1_000_000 + 8 * 24 * 60 * 60 * 1000), false);

    process.env.PROXY_PASSWORD = 'env-override-password';
    assert.equal(verifyPassword('secret123', state), false);
    assert.equal(verifyPassword('env-override-password', state), true);
    assert.equal(verifySessionToken(token, state, 1_000_500), false);

    assert.equal(
      stripSessionCookieFromHeader('a=1; __proxy_session=xyz; b=2'),
      'a=1; b=2',
    );
    assert.equal(stripSessionCookieFromHeader('__proxy_session=xyz'), undefined);

    assert.equal(sanitizeNextPath('/post/1?x=2'), '/post/1?x=2');
    assert.equal(sanitizeNextPath('//evil.com'), '/');
    assert.equal(sanitizeNextPath('https://evil.com'), '/');
    assert.equal(sanitizeNextPath('/__proxy_auth/logout'), '/');

    for (let i = 0; i < 15; i++) {
      assert.equal(checkRateLimit('1.2.3.4', state, 1000), true);
    }
    assert.equal(checkRateLimit('1.2.3.4', state, 1000), false);
  } finally {
    if (prevEnv === undefined) {
      delete process.env.PROXY_PASSWORD;
    } else {
      process.env.PROXY_PASSWORD = prevEnv;
    }
  }
});
