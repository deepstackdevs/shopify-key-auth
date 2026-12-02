import { createPublicKey, KeyObject, randomUUID } from 'node:crypto';
import type { PublicKeyJwk, ShopifyRestPageInfo } from './types.js';

/**
 * Trims surrounding whitespace and strips matching wrapping single or double quotes.
 */
export function stripWrappingQuotes(value: string): string {
  let cleaned = value.trim();
  if (
    cleaned.length >= 2 &&
    ((cleaned.startsWith('"') && cleaned.endsWith('"')) ||
      (cleaned.startsWith("'") && cleaned.endsWith("'")))
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned;
}

/**
 * Normalizes store domain string to a clean `myshopify.com` hostname.
 * Examples:
 * - 'https://my-store.myshopify.com/' -> 'my-store.myshopify.com'
 * - 'https://admin.shopify.com/store/my-store' -> 'my-store.myshopify.com'
 * - 'my-store' -> 'my-store.myshopify.com'
 * - 'my-store.myshopify.com' -> 'my-store.myshopify.com'
 */
export function normalizeShop(shop: string): string {
  if (!shop || typeof shop !== 'string') {
    throw new TypeError('Shop domain must be a non-empty string');
  }

  let cleaned = stripWrappingQuotes(shop).toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//i, '');

  // Support modern admin.shopify.com/store/<handle> URLs
  const adminUrlMatch = cleaned.match(/^admin\.shopify\.com\/store\/([a-z0-9-]+)/i);
  if (adminUrlMatch) {
    return `${adminUrlMatch[1].toLowerCase()}.myshopify.com`;
  }

  cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0].trim();

  if (!cleaned) {
    throw new TypeError('Shop domain must be a non-empty string');
  }

  if (!cleaned.includes('.')) {
    cleaned = `${cleaned}.myshopify.com`;
  }

  return cleaned;
}

/**
 * Validates whether a shop domain matches Shopify's canonical `*.myshopify.com` hostname pattern.
 * Useful for validating incoming OAuth callback `shop` query parameters.
 */
export function isValidShopDomain(shop: string): boolean {
  if (!shop || typeof shop !== 'string') {
    return false;
  }
  const cleaned = stripWrappingQuotes(shop)
    .toLowerCase()
    .replace(/^https?:\/\//i, '')
    .replace(/\/+$/, '');
  return /^[a-z0-9][a-z0-9-]*\.myshopify\.com$/.test(cleaned);
}

/**
 * Normalizes Shopify Admin API version strings (e.g. '"2026-10"', 'v2026-10', '/2026-10/').
 * Defaults to '2026-10' when omitted or empty.
 */
export function normalizeApiVersion(version?: string): string {
  if (!version || typeof version !== 'string') {
    return '2026-10';
  }

  let cleaned = stripWrappingQuotes(version).replace(/^\/+|\/+$/g, '').trim();
  cleaned = cleaned.replace(/^v(?=\d{4}-\d{2}$)/i, '');

  return cleaned || '2026-10';
}

/**
 * Converts an RSA or EC (P-256) public key (PEM string, raw Base64, or KeyObject)
 * to a JWK object required by the Shopify Dev Dashboard.
 */
export function publicKeyToJwk(
  publicKey: string | KeyObject,
  options?: { kid?: string; alg?: string; use?: string }
): PublicKeyJwk {
  let keyObj: KeyObject;

  if (typeof publicKey === 'string') {
    let pem = stripWrappingQuotes(publicKey);
    if (!pem.includes('-----BEGIN')) {
      pem = `-----BEGIN PUBLIC KEY-----\n${pem}\n-----END PUBLIC KEY-----`;
    }
    keyObj = createPublicKey(pem);
  } else {
    keyObj = publicKey;
  }

  const exported = keyObj.export({ format: 'jwk' });
  const kid = options?.kid || `key-${randomUUID().slice(0, 8)}`;

  if (exported.kty === 'RSA' && exported.n && exported.e) {
    return {
      kty: 'RSA',
      n: exported.n,
      e: exported.e,
      alg: (options?.alg as 'RS256' | 'ES256') || 'RS256',
      use: (options?.use as 'sig') || 'sig',
      kid,
    };
  }

  if (exported.kty === 'EC' && exported.crv === 'P-256' && exported.x && exported.y) {
    return {
      kty: 'EC',
      crv: exported.crv,
      x: exported.x,
      y: exported.y,
      alg: (options?.alg as 'RS256' | 'ES256') || 'ES256',
      use: (options?.use as 'sig') || 'sig',
      kid,
    };
  }

  throw new Error('Provided key is not a valid RSA or EC P-256 public key');
}

/**
 * Normalizes a PEM private key string:
 * - Trims whitespace and strips wrapping quotes
 * - Unescapes literal `\n` and `\r` into true newlines
 * - Repairs space-collapsed single-line PEM bodies
 */
export function normalizePrivateKey(key: string): string {
  if (!key || typeof key !== 'string') {
    throw new TypeError('Private key must be a non-empty string');
  }

  let normalized = stripWrappingQuotes(key);
  normalized = normalized.replace(/\\r\\n/g, '\n').replace(/\\r/g, '').replace(/\\n/g, '\n');

  if (!normalized.includes('-----BEGIN') || !normalized.includes('PRIVATE KEY-----')) {
    throw new Error('Invalid RSA private key: missing PEM header or footer');
  }

  const pemMatch = normalized.match(
    /^(-----BEGIN [A-Z0-9 ]+-----)([\s\S]+?)(-----END [A-Z0-9 ]+-----)$/
  );
  if (pemMatch) {
    const [, header, body, footer] = pemMatch;
    if (!/Proc-Type:|DEK-Info:/i.test(body)) {
      const cleanBody = body.replace(/\s+/g, '');
      const wrappedBody = cleanBody.match(/.{1,64}/g)?.join('\n') || cleanBody;
      normalized = `${header}\n${wrappedBody}\n${footer}\n`;
    }
  }

  return normalized;
}

/**
 * Base64URL-encodes a string or Buffer without padding.
 */
export function base64UrlEncode(data: string | Buffer): string {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return buf.toString('base64url');
}

/**
 * Decodes a Base64URL-encoded string into UTF-8.
 */
export function base64UrlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

/**
 * Extracts `nextPageInfo` and `prevPageInfo` cursors from Shopify's REST `Link` response header.
 */
export function parseLinkHeader(linkHeader: string | null | undefined): ShopifyRestPageInfo | undefined {
  if (!linkHeader || typeof linkHeader !== 'string') {
    return undefined;
  }

  const pageInfo: ShopifyRestPageInfo = {};
  const parts = linkHeader.split(',');

  for (const part of parts) {
    const urlMatch = part.match(/<([^>]+)>/);
    const relMatch = part.match(/rel=["']?(next|previous)["']?/i);
    if (!urlMatch || !relMatch) {
      continue;
    }

    try {
      const parsedUrl = new URL(urlMatch[1]);
      const cursor = parsedUrl.searchParams.get('page_info');
      if (!cursor) {
        continue;
      }
      if (relMatch[1].toLowerCase() === 'next') {
        pageInfo.nextPageInfo = cursor;
      } else if (relMatch[1].toLowerCase() === 'previous') {
        pageInfo.prevPageInfo = cursor;
      }
    } catch {
      // Ignore malformed Link URLs
    }
  }

  return pageInfo.nextPageInfo || pageInfo.prevPageInfo ? pageInfo : undefined;
}

/**
 * Parses HTTP `Retry-After` header into milliseconds.
 */
export function parseRetryAfterMs(retryAfter: string | null | undefined, maxDelayMs: number): number | undefined {
  if (!retryAfter) {
    return undefined;
  }

  const numericSeconds = Number(retryAfter);
  if (Number.isFinite(numericSeconds) && numericSeconds >= 0) {
    return Math.min(Math.ceil(numericSeconds * 1000), maxDelayMs);
  }

  const targetTime = Date.parse(retryAfter);
  if (!Number.isNaN(targetTime)) {
    const delta = Math.max(0, targetTime - Date.now());
    return Math.min(delta, maxDelayMs);
  }

  return undefined;
}

/**
 * Promise-based delay helper.
 */
export function sleep(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
  });
}

/**
 * Combines an optional caller AbortSignal with an optional timeout duration (Node >= 18 compatible).
 */
export function createCombinedSignal(
  userSignal?: AbortSignal | null,
  timeoutMs?: number
): { signal?: AbortSignal; cleanup: () => void } {
  const hasTimeout = typeof timeoutMs === 'number' && timeoutMs > 0 && Number.isFinite(timeoutMs);

  if (!userSignal && !hasTimeout) {
    return { signal: undefined, cleanup: () => {} };
  }
  if (userSignal && !hasTimeout) {
    return { signal: userSignal, cleanup: () => {} };
  }
  if (!userSignal && hasTimeout) {
    return { signal: AbortSignal.timeout(timeoutMs), cleanup: () => {} };
  }

  const controller = new AbortController();
  const onUserAbort = () => controller.abort(userSignal!.reason);

  if (userSignal!.aborted) {
    controller.abort(userSignal!.reason);
    return { signal: controller.signal, cleanup: () => {} };
  }

  userSignal!.addEventListener('abort', onUserAbort, { once: true });
  const timer = setTimeout(() => {
    controller.abort(new DOMException(`Request timed out after ${timeoutMs}ms`, 'TimeoutError'));
  }, timeoutMs);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      userSignal!.removeEventListener('abort', onUserAbort);
    },
  };
}
