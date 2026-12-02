import { ShopifyAuth, ShopifyKeyAuth } from './client.js';
import { ShopifyKeyValidationError } from './errors.js';
import { createShopifyAuthManager, ShopifyAuthManager } from './manager.js';
import type {
  ShopifyAuthManagerConfig,
  ShopifyAuthMethod,
  ShopifyKeyAuthConfig,
  ShopifyKeyAuthEnvOptions,
} from './types.js';
import { normalizeApiVersion, stripWrappingQuotes } from './utils.js';

const ENV_KEY_HINTS = [
  'SHOPIFY_SHOP',
  'SHOPIFY_SHOP_DOMAIN',
  'SHOPIFY_STORE_DOMAIN',
  'SHOPIFY_STORE',
  'SHOPIFY_DOMAIN',
  'SHOPIFY_CLIENT_ID',
  'SHOPIFY_API_KEY',
  'SHOPIFY_CLIENT_SECRET',
  'SHOPIFY_API_SECRET',
  'SHOPIFY_SECRET',
  'SHOPIFY_KEY_ID',
  'SHOPIFY_KID',
  'SHOPIFY_PUBLIC_KEY_ID',
  'SHOPIFY_PRIVATE_KEY',
  'SHOPIFY_APP_PRIVATE_KEY',
  'SHOPIFY_ACCESS_TOKEN',
  'SHOPIFY_ADMIN_ACCESS_TOKEN',
  'SHOPIFY_REFRESH_TOKEN',
  'SHOPIFY_API_VERSION',
  'SHOPIFY_ADMIN_API_VERSION',
];

function pickEnvValue(
  envSource: Record<string, string | undefined>,
  keys: readonly string[]
): string {
  for (const key of keys) {
    const val = envSource[key];
    if (typeof val === 'string' && stripWrappingQuotes(val).length > 0) {
      return val;
    }
  }
  return '';
}

function isPlainEnvMap(
  input: unknown
): input is Record<string, string | undefined> {
  if (!input || typeof input !== 'object' || 'env' in input) {
    return false;
  }
  return ENV_KEY_HINTS.some((key) => key in input);
}

function resolveEnvSource(
  overrides?: ShopifyKeyAuthEnvOptions | Record<string, string | undefined>
): Record<string, string | undefined> {
  const runtimeEnv: Record<string, string | undefined> =
    typeof process !== 'undefined' && process.env ? process.env : {};

  const opts = overrides as ShopifyKeyAuthEnvOptions | undefined;
  if (opts?.env && typeof opts.env === 'object') {
    return opts.env;
  }
  if (isPlainEnvMap(overrides)) {
    return overrides;
  }
  return runtimeEnv;
}

function resolveCommonEnvFields(
  envSource: Record<string, string | undefined>,
  opts?: ShopifyKeyAuthEnvOptions
) {
  const clientId =
    (typeof opts?.clientId === 'string' && stripWrappingQuotes(opts.clientId)) ||
    pickEnvValue(envSource, ['SHOPIFY_CLIENT_ID', 'SHOPIFY_API_KEY']);

  const clientSecret =
    (typeof opts?.clientSecret === 'string' && stripWrappingQuotes(opts.clientSecret)) ||
    pickEnvValue(envSource, ['SHOPIFY_CLIENT_SECRET', 'SHOPIFY_API_SECRET', 'SHOPIFY_SECRET']);

  const keyId =
    (typeof opts?.keyId === 'string' && stripWrappingQuotes(opts.keyId)) ||
    pickEnvValue(envSource, ['SHOPIFY_KEY_ID', 'SHOPIFY_KID', 'SHOPIFY_PUBLIC_KEY_ID']);

  const privateKey =
    (typeof opts?.privateKey === 'string' && stripWrappingQuotes(opts.privateKey)) ||
    pickEnvValue(envSource, ['SHOPIFY_PRIVATE_KEY', 'SHOPIFY_APP_PRIVATE_KEY']);

  const apiVersionRaw =
    (typeof opts?.apiVersion === 'string' && stripWrappingQuotes(opts.apiVersion)) ||
    pickEnvValue(envSource, ['SHOPIFY_API_VERSION', 'SHOPIFY_ADMIN_API_VERSION']);

  const envBufferRaw = pickEnvValue(envSource, ['SHOPIFY_REFRESH_BUFFER_SECONDS']);
  const parsedEnvBuffer = envBufferRaw
    ? parseInt(stripWrappingQuotes(envBufferRaw), 10)
    : NaN;

  const refreshBufferSeconds =
    typeof opts?.refreshBufferSeconds === 'number' && opts.refreshBufferSeconds >= 0
      ? opts.refreshBufferSeconds
      : !isNaN(parsedEnvBuffer) && parsedEnvBuffer >= 0
      ? parsedEnvBuffer
      : 300;

  const envTimeoutRaw = pickEnvValue(envSource, ['SHOPIFY_TIMEOUT_MS']);
  const parsedEnvTimeout = envTimeoutRaw
    ? parseInt(stripWrappingQuotes(envTimeoutRaw), 10)
    : NaN;

  const timeoutMs =
    typeof opts?.timeoutMs === 'number' && opts.timeoutMs >= 0
      ? opts.timeoutMs
      : !isNaN(parsedEnvTimeout) && parsedEnvTimeout >= 0
      ? parsedEnvTimeout
      : undefined;

  const envAuthMethod = stripWrappingQuotes(
    pickEnvValue(envSource, ['SHOPIFY_AUTH_METHOD'])
  ) as ShopifyAuthMethod;
  const authMethod = opts?.authMethod ?? (envAuthMethod || undefined);

  return {
    clientId,
    clientSecret,
    keyId,
    privateKey,
    apiVersion: normalizeApiVersion(apiVersionRaw),
    refreshBufferSeconds,
    timeoutMs,
    authMethod,
  };
}

/**
 * Factory helper to instantiate ShopifyKeyAuth.
 */
export function createShopifyKeyAuth(config: ShopifyKeyAuthConfig): ShopifyKeyAuth {
  return new ShopifyKeyAuth(config);
}

/**
 * Alias for `createShopifyKeyAuth`.
 */
export const createShopifyAuth = createShopifyKeyAuth;

/**
 * Convenience helper to instantiate ShopifyKeyAuth from environment variables (or an explicit `env` map).
 *
 * Simplest setup (Client Secret mode):
 * - `SHOPIFY_SHOP` (aliases: `SHOPIFY_SHOP_DOMAIN`, `SHOPIFY_STORE_DOMAIN`, `SHOPIFY_STORE`, `SHOPIFY_DOMAIN`)
 * - `SHOPIFY_CLIENT_ID` (alias: `SHOPIFY_API_KEY`)
 * - `SHOPIFY_CLIENT_SECRET` (aliases: `SHOPIFY_API_SECRET`, `SHOPIFY_SECRET`)
 *
 * Optional / Advanced modes:
 * - `SHOPIFY_KEY_ID`, `SHOPIFY_PRIVATE_KEY` (RS256/ES256 JWT `client_assertion`)
 * - `SHOPIFY_REFRESH_TOKEN`, `SHOPIFY_ACCESS_TOKEN` (cross-org OAuth tokens)
 * - `SHOPIFY_API_VERSION` (default: `'2026-10'`), `SHOPIFY_REFRESH_BUFFER_SECONDS` (default: `300`)
 */
export function createShopifyKeyAuthFromEnv(
  overrides?: ShopifyKeyAuthEnvOptions | Record<string, string | undefined>
): ShopifyKeyAuth {
  const envSource = resolveEnvSource(overrides);
  const opts = isPlainEnvMap(overrides)
    ? undefined
    : (overrides as ShopifyKeyAuthEnvOptions | undefined);

  const shop =
    (typeof opts?.shop === 'string' && stripWrappingQuotes(opts.shop)) ||
    pickEnvValue(envSource, [
      'SHOPIFY_SHOP',
      'SHOPIFY_SHOP_DOMAIN',
      'SHOPIFY_STORE_DOMAIN',
      'SHOPIFY_STORE',
      'SHOPIFY_DOMAIN',
    ]);

  const common = resolveCommonEnvFields(envSource, opts);

  const accessToken =
    (typeof opts?.accessToken === 'string' && stripWrappingQuotes(opts.accessToken)) ||
    pickEnvValue(envSource, ['SHOPIFY_ACCESS_TOKEN', 'SHOPIFY_ADMIN_ACCESS_TOKEN']) ||
    undefined;

  const refreshToken =
    (typeof opts?.refreshToken === 'string' && stripWrappingQuotes(opts.refreshToken)) ||
    pickEnvValue(envSource, ['SHOPIFY_REFRESH_TOKEN']) ||
    undefined;

  if (!shop) {
    throw new ShopifyKeyValidationError(
      'Missing SHOPIFY_SHOP environment variable (or config.shop override)'
    );
  }

  const hasTokenStorage = Boolean(opts?.tokenStorage);
  if (!common.clientId && !accessToken && !hasTokenStorage) {
    throw new ShopifyKeyValidationError(
      'Missing SHOPIFY_CLIENT_ID environment variable (or config.clientId override)'
    );
  }

  if (
    !common.clientSecret &&
    !(common.keyId && common.privateKey) &&
    !accessToken &&
    !hasTokenStorage
  ) {
    if (common.privateKey && !common.keyId) {
      throw new ShopifyKeyValidationError(
        'Missing SHOPIFY_KEY_ID environment variable (or config.keyId override)'
      );
    }
    if (common.keyId && !common.privateKey) {
      throw new ShopifyKeyValidationError(
        'Missing SHOPIFY_PRIVATE_KEY environment variable (or config.privateKey override)'
      );
    }
    throw new ShopifyKeyValidationError(
      'Missing SHOPIFY_CLIENT_SECRET environment variable (or SHOPIFY_KEY_ID + SHOPIFY_PRIVATE_KEY, or SHOPIFY_ACCESS_TOKEN)'
    );
  }

  return new ShopifyKeyAuth({
    shop,
    clientId: common.clientId || undefined,
    clientSecret: common.clientSecret || undefined,
    keyId: common.keyId || undefined,
    privateKey: common.privateKey || undefined,
    jwtAlgorithm: opts?.jwtAlgorithm,
    accessToken,
    refreshToken,
    expiresAt: opts?.expiresAt,
    refreshTokenExpiresAt: opts?.refreshTokenExpiresAt,
    authMethod: common.authMethod,
    apiVersion: common.apiVersion,
    refreshBufferSeconds: common.refreshBufferSeconds,
    timeoutMs: common.timeoutMs,
    retry: opts?.retry,
    tokenStorage: opts?.tokenStorage,
    onTokenRefresh: opts?.onTokenRefresh,
    fetch: typeof opts?.fetch === 'function' ? opts.fetch : undefined,
  });
}

/**
 * Alias for `createShopifyKeyAuthFromEnv`.
 */
export const createShopifyAuthFromEnv = createShopifyKeyAuthFromEnv;

/**
 * Convenience helper to instantiate a multi-store `ShopifyAuthManager` from environment variables.
 */
export function createShopifyAuthManagerFromEnv(
  overrides?: Partial<ShopifyAuthManagerConfig> & {
    env?: Record<string, string | undefined>;
  }
): ShopifyAuthManager {
  const envSource = resolveEnvSource(overrides as ShopifyKeyAuthEnvOptions | undefined);
  const opts = isPlainEnvMap(overrides)
    ? undefined
    : (overrides as ShopifyKeyAuthEnvOptions | undefined);
  const common = resolveCommonEnvFields(envSource, opts);

  return createShopifyAuthManager({
    clientId: common.clientId || undefined,
    clientSecret: common.clientSecret || undefined,
    keyId: common.keyId || undefined,
    privateKey: common.privateKey || undefined,
    jwtAlgorithm: overrides?.jwtAlgorithm,
    authMethod: common.authMethod,
    apiVersion: common.apiVersion,
    refreshBufferSeconds: common.refreshBufferSeconds,
    timeoutMs: common.timeoutMs,
    retry: overrides?.retry,
    tokenStorage: overrides?.tokenStorage,
    onTokenRefresh: overrides?.onTokenRefresh,
    fetch: typeof overrides?.fetch === 'function' ? overrides.fetch : undefined,
  });
}

export * from './types.js';
export {
  ShopifyAuthError,
  ShopifyKeyValidationError,
  ShopifyApiError,
  ShopifyGraphQLError,
} from './errors.js';
export { ShopifyKeyAuth, ShopifyAuth } from './client.js';
export { ShopifyAuthManager, createShopifyAuthManager } from './manager.js';
export { MemoryTokenStorage } from './storage.js';
export {
  buildAuthorizationUrl,
  exchangeCodeForToken,
  refreshAccessToken,
  exchangeSessionToken,
  tokenResponseToRecord,
} from './oauth.js';
export {
  verifyOAuthHmac,
  verifyWebhookHmac,
  type OAuthCallbackQuery,
} from './hmac.js';
export {
  createClientAssertionJwt,
  createRs256Jwt,
  verifyClientAssertionJwt,
  verifyRs256Jwt,
  verifySessionToken,
  detectKeyAlgorithm,
} from './jwt.js';
export {
  normalizeShop,
  isValidShopDomain,
  normalizeApiVersion,
  normalizePrivateKey,
  stripWrappingQuotes,
  base64UrlEncode,
  base64UrlDecode,
  publicKeyToJwk,
  parseLinkHeader,
} from './utils.js';
