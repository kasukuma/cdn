import type { ProxyConfig } from './config.ts';
import { isHostAllowed, normalizeHostname } from './hostPolicy.ts';

const SKIP_SCHEME_RE = /^(?:data:|blob:|javascript:|mailto:|tel:|about:|#)/i;

function isTargetOrAllowedHost(hostname: string, config: ProxyConfig): 'target' | 'external' | null {
  const host = normalizeHostname(hostname);
  if (!host) return null;
  if (host === normalizeHostname(config.targetUrl.hostname)) return 'target';
  if (isHostAllowed(host, config.allowedHosts)) return 'external';
  return null;
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Rewrites a single URL string so references to `target` map to `/...` and
 * references to allowlisted external hosts map to `/<host>/...`.
 * For root-relative URLs inside an external host response, prefixes `/<currentHost>`.
 */
export function rewriteUrlValue(
  rawValue: string,
  currentUpstreamUrl: URL,
  config: ProxyConfig,
): string {
  const trimmed = rawValue.trim();
  if (!trimmed || SKIP_SCHEME_RE.test(trimmed)) return rawValue;

  const targetHost = normalizeHostname(config.targetUrl.hostname);
  const currentHost = normalizeHostname(currentUpstreamUrl.hostname);
  const isCurrentExternal = currentHost !== targetHost;

  // Protocol-relative URL: //example.com/path
  if (trimmed.startsWith('//')) {
    try {
      const parsed = new URL(`https:${trimmed}`);
      const kind = isTargetOrAllowedHost(parsed.hostname, config);
      if (kind === 'target') {
        return `${parsed.pathname}${parsed.search}${parsed.hash}`;
      }
      if (kind === 'external') {
        return `/${normalizeHostname(parsed.hostname)}${parsed.pathname}${parsed.search}${parsed.hash}`;
      }
      return rawValue;
    } catch {
      return rawValue;
    }
  }

  // Absolute http(s) URL
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const kind = isTargetOrAllowedHost(parsed.hostname, config);
      if (kind === 'target') {
        return `${parsed.pathname}${parsed.search}${parsed.hash}`;
      }
      if (kind === 'external') {
        return `/${normalizeHostname(parsed.hostname)}${parsed.pathname}${parsed.search}${parsed.hash}`;
      }
      return rawValue;
    } catch {
      return rawValue;
    }
  }

  // Root-relative URL inside an external host response (e.g. /css/app.css on cdn.example.com)
  if (trimmed.startsWith('/') && isCurrentExternal) {
    const prefix = `/${currentHost}`;
    if (trimmed === prefix || trimmed.startsWith(`${prefix}/`)) {
      return rawValue;
    }
    return `${prefix}${trimmed}`;
  }

  return rawValue;
}

/**
 * Rewrites HTTP `Location` redirect headers to stay inside the proxy.
 */
export function rewriteLocationHeader(
  location: string,
  currentUpstreamUrl: URL,
  config: ProxyConfig,
): string {
  const trimmed = location.trim();
  if (!trimmed) return location;

  try {
    const resolved = new URL(trimmed, currentUpstreamUrl);
    const kind = isTargetOrAllowedHost(resolved.hostname, config);
    if (kind === 'target') {
      return `${resolved.pathname}${resolved.search}${resolved.hash}`;
    }
    if (kind === 'external') {
      return `/${normalizeHostname(resolved.hostname)}${resolved.pathname}${resolved.search}${resolved.hash}`;
    }
    return location;
  } catch {
    return location;
  }
}

/**
 * Rewrites upstream `Set-Cookie` headers so cookies remain scoped to the proxy
 * origin and work inside cross-origin iframe previews (`SameSite=None; Secure; Partitioned`).
 */
export function rewriteSetCookieHeader(rawCookie: string, hostPrefix = ''): string {
  const parts = rawCookie.split(';').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return rawCookie;

  const nameValue = parts[0];
  const attrs: string[] = [];
  let hasPath = false;
  let hasSameSite = false;
  let hasSecure = false;
  let hasPartitioned = false;

  for (let i = 1; i < parts.length; i++) {
    const part = parts[i];
    const eqIdx = part.indexOf('=');
    const key = (eqIdx === -1 ? part : part.slice(0, eqIdx)).trim().toLowerCase();
    const val = eqIdx === -1 ? '' : part.slice(eqIdx + 1).trim();

    if (key === 'domain') {
      // Strip upstream Domain so browser binds the cookie to the proxy host
      continue;
    }
    if (key === 'path') {
      hasPath = true;
      const scopedPath = hostPrefix
        ? val.startsWith(hostPrefix) ? val : `${hostPrefix}${val.startsWith('/') ? val : `/${val}`}`
        : val || '/';
      attrs.push(`Path=${scopedPath}`);
      continue;
    }
    if (key === 'samesite') {
      hasSameSite = true;
      attrs.push('SameSite=None');
      continue;
    }
    if (key === 'secure') {
      hasSecure = true;
      attrs.push('Secure');
      continue;
    }
    if (key === 'partitioned') {
      hasPartitioned = true;
      attrs.push('Partitioned');
      continue;
    }
    attrs.push(part);
  }

  if (!hasPath) {
    attrs.push(`Path=${hostPrefix || '/'}`);
  }
  if (!hasSameSite) {
    attrs.push('SameSite=None');
  }
  if (!hasSecure) {
    attrs.push('Secure');
  }
  if (!hasPartitioned) {
    attrs.push('Partitioned');
  }

  return [nameValue, ...attrs].join('; ');
}

/**
 * Rewrites comma-separated URL candidates in an HTML `srcset` or `data-srcset` attribute.
 */
export function rewriteSrcset(
  srcset: string,
  currentUpstreamUrl: URL,
  config: ProxyConfig,
): string {
  // Split carefully on commas followed by whitespace and a new URL candidate
  const entries = srcset.split(/,(?=\s*(?:https?:|\/\/|\/|\.\/|\.\.\/|[^,\s]+))/);
  return entries
    .map((entry) => {
      const leading = entry.match(/^\s*/)?.[0] ?? '';
      const trimmed = entry.trim();
      if (!trimmed) return entry;
      const spaceIdx = trimmed.search(/\s/);
      if (spaceIdx === -1) {
        return `${leading}${rewriteUrlValue(trimmed, currentUpstreamUrl, config)}`;
      }
      const urlPart = trimmed.slice(0, spaceIdx);
      const descriptor = trimmed.slice(spaceIdx);
      return `${leading}${rewriteUrlValue(urlPart, currentUpstreamUrl, config)}${descriptor}`;
    })
    .join(',');
}

/**
 * Rewrites `url(...)` and `@import "..."` references in CSS text.
 */
export function rewriteCss(
  css: string,
  currentUpstreamUrl: URL,
  config: ProxyConfig,
): string {
  let out = css.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (full, quote: string, urlPart: string) => {
    const rewritten = rewriteUrlValue(urlPart, currentUpstreamUrl, config);
    if (rewritten === urlPart) return full;
    return `url(${quote}${rewritten}${quote})`;
  });

  out = out.replace(/@import\s+(['"])([^'"]+)\1/gi, (full, quote: string, urlPart: string) => {
    const rewritten = rewriteUrlValue(urlPart, currentUpstreamUrl, config);
    if (rewritten === urlPart) return full;
    return `@import ${quote}${rewritten}${quote}`;
  });

  return out;
}

/**
 * Rewrites absolute URLs (normal and JSON-escaped `\/`) inside JS/JSON/XML/SVG bodies
 * that point to the target host or any allowlisted host pattern.
 */
export function rewriteAbsoluteUrlsInText(
  text: string,
  config: ProxyConfig,
): string {
  const targetHost = normalizeHostname(config.targetUrl.hostname);
  const exactHosts = config.allowedHosts
    .map((h) => normalizeHostname(h))
    .filter((h) => h && !h.startsWith('*.'));
  const wildcardSuffixes = config.allowedHosts
    .map((h) => normalizeHostname(h))
    .filter((h) => h.startsWith('*.'))
    .map((h) => h.slice(2)); // strip "*."

  const hostParts: string[] = [];
  for (const h of new Set([targetHost, ...exactHosts])) {
    hostParts.push(escapeRegex(h));
  }
  for (const suffix of new Set(wildcardSuffixes)) {
    hostParts.push(`(?:[a-z0-9-]+\\.)+${escapeRegex(suffix)}`);
  }
  if (hostParts.length === 0) return text;

  const hostAlt = hostParts.join('|');
  // Match standard URLs: https://host or http://host or protocol-relative //host
  const stdRe = new RegExp(`(?<![a-z0-9.\\-:/\\\\])(?:https?:)?//(${hostAlt})(?=[/"'\`\\\\?#\\s),;]|$)`, 'gi');
  let out = text.replace(stdRe, (_full, matchedHost: string) => {
    const lower = normalizeHostname(matchedHost);
    return lower === targetHost ? '' : `/${lower}`;
  });

  // Match JSON-escaped URLs: https:\/\/host
  const escRe = new RegExp(`(?<![a-z0-9.\\-])https?:\\\\/\\\\/(${hostAlt})(?=[\\\\/"'\`?#\\s),;]|$)`, 'gi');
  out = out.replace(escRe, (_full, matchedHost: string) => {
    const lower = normalizeHostname(matchedHost);
    return lower === targetHost ? '' : `\\/${lower}`;
  });

  return out;
}

/**
 * Generates a compact, invisible client-side shim injected at the start of `<head>`
 * so runtime `fetch`, `XMLHttpRequest`, `EventSource`, and `sendBeacon` calls targeting
 * the upstream origin or allowlisted hosts stay routed through the reverse proxy.
 */
export function buildClientShimScript(config: ProxyConfig): string {
  const payload = JSON.stringify({
    targetHost: normalizeHostname(config.targetUrl.hostname),
    allowedHosts: config.allowedHosts.map((h) => normalizeHostname(h)),
  }).replace(/</g, '\\u003c');

  return `<script data-proxy-shim="1">(function(){try{var C=${payload};function ok(h){h=(h||'').toLowerCase();if(h===C.targetHost)return'target';for(var i=0;i<C.allowedHosts.length;i++){var p=C.allowedHosts[i];if(p===h)return'ext';if(p.slice(0,2)==='*.'&&h.endsWith(p.slice(1))&&h.length>p.length-1)return'ext';}return null;}function rw(u){if(typeof u!=='string')return u;var s=u.trim();if(!s||/^(data:|blob:|javascript:|mailto:|tel:|#)/i.test(s))return u;try{if(s.slice(0,2)==='//'||/^https?:\\/\\//i.test(s)){var p=new URL(s,location.href);var k=ok(p.hostname);if(k==='target')return p.pathname+p.search+p.hash;if(k==='ext')return'/'+p.hostname.toLowerCase()+p.pathname+p.search+p.hash;}}catch(e){}return u;}if(window.fetch){var _f=window.fetch;window.fetch=function(input,init){try{if(typeof input==='string')input=rw(input);else if(input instanceof URL)input=rw(input.href);else if(input&&typeof input==='object'&&typeof input.url==='string'){var nu=rw(input.url);if(nu!==input.url)input=new Request(nu,input);}}catch(e){}return _f.call(this,input,init);};}if(window.XMLHttpRequest){var _o=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){try{if(typeof u==='string')arguments[1]=rw(u);else if(u instanceof URL)arguments[1]=rw(u.href);}catch(e){}return _o.apply(this,arguments);};}if(navigator.sendBeacon){var _b=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(u,d){try{u=rw(typeof u==='string'?u:String(u));}catch(e){}return _b(u,d);};}if(window.EventSource){var _ES=window.EventSource;window.EventSource=function(u,c){try{u=rw(typeof u==='string'?u:String(u));}catch(e){}return new _ES(u,c);};window.EventSource.prototype=_ES.prototype;}}catch(e){}})();</script>`;
}

/**
 * Rewrites HTML documents so links, assets, forms, inline styles, inline scripts,
 * and iframe-blocking meta headers work transparently through the proxy.
 */
export function rewriteHtml(
  html: string,
  currentUpstreamUrl: URL,
  config: ProxyConfig,
): string {
  // Remove frame-blocking / CSP meta tags
  let out = html.replace(
    /<meta\b[^>]*\bhttp-equiv\s*=\s*(['"]?)(?:content-security-policy|content-security-policy-report-only|x-frame-options)\1[^>]*>/gi,
    '',
  );

  // Rewrite <base href="...">
  out = out.replace(
    /(<base\b[^>]*?\bhref\s*=\s*)(['"])([^'"]*)\2/gi,
    (_full, prefix: string, quote: string, val: string) =>
      `${prefix}${quote}${rewriteUrlValue(val, currentUpstreamUrl, config)}${quote}`,
  );

  // Rewrite common URL attributes while tracking if rewritten so we can drop SRI integrity
  const urlAttrRe =
    /\b(href|src|action|poster|formaction|data-src|data-href|data-url|data-bg)\s*=\s*(?:(["'])([^"']*)\2|([^\s>"']+))/gi;

  out = out.replace(/<([a-z][a-z0-9-]*)\b([^>]*)>/gi, (fullTag, tagName: string, attrs: string) => {
    const lowerTag = tagName.toLowerCase();
    // Skip closing/comment handled by regex, rewrite attributes inside opening tags
    let modifiedUrl = false;
    let newAttrs = attrs.replace(
      urlAttrRe,
      (attrMatch: string, attrName: string, quote: string | undefined, quotedVal: string | undefined, bareVal: string | undefined) => {
        const val = quotedVal ?? bareVal ?? '';
        const rewritten = rewriteUrlValue(val, currentUpstreamUrl, config);
        if (rewritten === val) return attrMatch;
        modifiedUrl = true;
        const q = quote ?? '"';
        return `${attrName}=${q}${rewritten}${q}`;
      },
    );

    // Rewrite srcset / data-srcset
    newAttrs = newAttrs.replace(
      /\b(srcset|data-srcset)\s*=\s*(["'])([^"']*)\2/gi,
      (attrMatch: string, attrName: string, quote: string, val: string) => {
        const rewritten = rewriteSrcset(val, currentUpstreamUrl, config);
        if (rewritten === val) return attrMatch;
        modifiedUrl = true;
        return `${attrName}=${quote}${rewritten}${quote}`;
      },
    );

    // Rewrite inline style="...url(...)..."
    newAttrs = newAttrs.replace(
      /\bstyle\s*=\s*(["'])([^"']*)\1/gi,
      (attrMatch: string, quote: string, styleVal: string) => {
        const rewritten = rewriteCss(styleVal, currentUpstreamUrl, config);
        if (rewritten === styleVal) return attrMatch;
        return `style=${quote}${rewritten}${quote}`;
      },
    );

    // Rewrite <meta http-equiv="refresh" content="0;url=..."> and URL meta tags
    if (lowerTag === 'meta') {
      if (/\bhttp-equiv\s*=\s*['"]?refresh['"]?/i.test(newAttrs)) {
        newAttrs = newAttrs.replace(
          /\bcontent\s*=\s*(["'])(\d+\s*;\s*url=)([^"']+)\1/gi,
          (_m: string, q: string, head: string, urlPart: string) =>
            `content=${q}${head}${rewriteUrlValue(urlPart, currentUpstreamUrl, config)}${q}`,
        );
      } else if (/\b(?:property|name)\s*=\s*['"]?(?:og:url|og:image(?::secure_url)?|twitter:image|twitter:url|twitter:site|twitter:card|canonical)['"]?/i.test(newAttrs)) {
        newAttrs = newAttrs.replace(
          /\bcontent\s*=\s*(["'])([^"']+)\1/gi,
          (m: string, q: string, urlPart: string) => {
            const rewritten = rewriteUrlValue(urlPart, currentUpstreamUrl, config);
            return rewritten === urlPart ? m : `content=${q}${rewritten}${q}`;
          },
        );
      }
    }

    // If a <script> or <link> URL was rewritten through the proxy, drop integrity to avoid SRI mismatch
    if (modifiedUrl && (lowerTag === 'script' || lowerTag === 'link')) {
      newAttrs = newAttrs.replace(/\s+\bintegrity\s*=\s*(?:(["'])[^"']*\1|[^\s>"']+)/gi, '');
      newAttrs = newAttrs.replace(/\s+\bcrossorigin(?:\s*=\s*(?:(["'])[^"']*\1|[^\s>"']+))?/gi, '');
    }

    if (newAttrs === attrs) return fullTag;
    return `<${tagName}${newAttrs}>`;
  });

  // Rewrite inline <style> blocks
  out = out.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_full, open: string, body: string, close: string) =>
      `${open}${rewriteCss(body, currentUpstreamUrl, config)}${close}`,
  );

  // Rewrite absolute allowed/target URLs inside inline <script> blocks
  out = out.replace(
    /(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi,
    (_full, open: string, body: string, close: string) => {
      if (!body.trim()) return _full;
      return `${open}${rewriteAbsoluteUrlsInText(body, config)}${close}`;
    },
  );

  // Inject invisible client-side fetch/XHR/EventSource/sendBeacon rewrite shim
  const shim = buildClientShimScript(config);
  if (/<head\b[^>]*>/i.test(out)) {
    out = out.replace(/(<head\b[^>]*>)/i, `$1${shim}`);
  } else if (/<html\b[^>]*>/i.test(out)) {
    out = out.replace(/(<html\b[^>]*>)/i, `$1<head>${shim}</head>`);
  } else {
    out = `${shim}${out}`;
  }

  return out;
}

export function shouldRewriteContentType(
  contentTypeHeader: string | null,
  config: ProxyConfig,
): 'html' | 'css' | 'text' | null {
  if (!contentTypeHeader) return null;
  const mime = contentTypeHeader.split(';')[0].trim().toLowerCase();
  if (!config.rewriteContentTypes.includes(mime)) return null;
  if (mime === 'text/html' || mime === 'application/xhtml+xml') return 'html';
  if (mime === 'text/css') return 'css';
  return 'text';
}
