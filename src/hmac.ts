import { createHmac, timingSafeEqual } from 'node:crypto';

export type OAuthCallbackQuery =
  | string
  | URLSearchParams
  | Record<string, string | string[] | undefined>;

/**
 * Verifies Shopify's OAuth callback `hmac` query parameter using timing-safe HMAC-SHA256 comparison.
 * Handles URLs, query strings, `URLSearchParams`, and parsed query objects (including array params like `ids[]`).
 */
export function verifyOAuthHmac(
  query: OAuthCallbackQuery,
  clientSecret: string,
  options?: { maxAgeSeconds?: number }
): boolean {
  if (!query || !clientSecret || typeof clientSecret !== 'string') {
    return false;
  }

  const entries: Array<[string, string]> = [];
  let providedHmac = '';
  let timestampRaw = '';

  if (typeof query === 'string') {
    const trimmed = query.trim();
    const search = trimmed.startsWith('http://') || trimmed.startsWith('https://')
      ? new URL(trimmed).searchParams
      : new URLSearchParams(trimmed.startsWith('?') ? trimmed.slice(1) : trimmed);
    return verifyOAuthHmac(search, clientSecret, options);
  }

  if (query instanceof URLSearchParams) {
    const grouped = new Map<string, string[]>();
    for (const [key, value] of query.entries()) {
      const existing = grouped.get(key) || [];
      existing.push(value);
      grouped.set(key, existing);
    }
    for (const [key, values] of grouped.entries()) {
      if (key === 'hmac') {
        providedHmac = values[0] ?? '';
        continue;
      }
      if (key === 'signature') {
        continue;
      }
      if (key === 'timestamp') {
        timestampRaw = values[0] ?? '';
      }
      const formattedVal =
        values.length > 1 ? `[${values.map((v) => `"${v}"`).join(', ')}]` : values[0] ?? '';
      entries.push([key, formattedVal]);
    }
  } else {
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined) {
        continue;
      }
      if (key === 'hmac') {
        providedHmac = Array.isArray(value) ? value[0] ?? '' : value;
        continue;
      }
      if (key === 'signature') {
        continue;
      }
      if (key === 'timestamp') {
        timestampRaw = Array.isArray(value) ? value[0] ?? '' : value;
      }
      const formattedVal = Array.isArray(value)
        ? `[${value.map((v) => `"${v}"`).join(', ')}]`
        : String(value);
      entries.push([key, formattedVal]);
    }
  }

  if (!/^[0-9a-f]{64}$/i.test(providedHmac)) {
    return false;
  }

  if (typeof options?.maxAgeSeconds === 'number' && options.maxAgeSeconds > 0) {
    const ts = Number(timestampRaw);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(ts) || Math.abs(now - ts) > options.maxAgeSeconds) {
      return false;
    }
  }

  const message = entries
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => {
      const safeKey = k.replace(/%/g, '%25').replace(/&/g, '%26').replace(/=/g, '%3D');
      const safeVal = v.replace(/%/g, '%25').replace(/&/g, '%26');
      return `${safeKey}=${safeVal}`;
    })
    .join('&');

  const computedDigest = createHmac('sha256', clientSecret).update(message).digest();
  const providedDigest = Buffer.from(providedHmac, 'hex');

  return (
    computedDigest.length === providedDigest.length &&
    timingSafeEqual(computedDigest, providedDigest)
  );
}

/**
 * Verifies Shopify's `X-Shopify-Hmac-Sha256` webhook header against the raw, unparsed request body.
 */
export function verifyWebhookHmac(
  rawBody: string | Buffer | Uint8Array,
  hmacHeader: string,
  clientSecret: string
): boolean {
  if (
    rawBody === undefined ||
    rawBody === null ||
    !hmacHeader ||
    typeof hmacHeader !== 'string' ||
    !clientSecret ||
    typeof clientSecret !== 'string'
  ) {
    return false;
  }

  const computedBase64 = createHmac('sha256', clientSecret).update(rawBody).digest('base64');
  const computedBuf = Buffer.from(computedBase64, 'utf8');
  const headerBuf = Buffer.from(hmacHeader.trim(), 'utf8');

  return computedBuf.length === headerBuf.length && timingSafeEqual(computedBuf, headerBuf);
}
