/**
 * Supported authentication methods for acquiring or managing Shopify Admin API tokens.
 * - `auto`: Automatically chooses based on provided credentials (`refresh_token` -> `client_secret` -> `client_assertion` -> `access_token`).
 * - `client_secret`: OAuth Client Credentials grant using `clientId` + `clientSecret` (same Shopify organization).
 * - `client_assertion`: OAuth Client Credentials grant using `clientId` + `keyId` + `privateKey` (RS256/ES256 JWT assertion).
 * - `refresh_token`: Exchanges a stored OAuth `refreshToken` using `clientId` + `clientSecret` (supports cross-org / external stores).
 * - `access_token`: Uses a static or pre-fetched offline access token directly (with optional `tokenStorage`).
 */
export type ShopifyAuthMethod =
  | 'auto'
  | 'client_secret'
  | 'client_assertion'
  | 'refresh_token'
  | 'access_token';

/**
 * Supported asymmetric signing algorithms for Shopify JWT client assertions.
 */
export type JwtSigningAlgorithm = 'RS256' | 'ES256';

/**
 * Retry policy configuration for rate limits (429) and transient gateway failures (502/503/504).
 */
export interface RetryConfig {
  /** Maximum number of retry attempts after the initial request (default: 2). */
  maxRetries?: number;
  /** Base delay in milliseconds for exponential backoff (default: 500). */
  baseDelayMs?: number;
  /** Maximum delay cap in milliseconds when honoring Retry-After or backoff (default: 10000). */
  maxDelayMs?: number;
  /** Retry on HTTP 429 Too Many Requests respecting Retry-After header (default: true). */
  retryOn429?: boolean;
  /** Retry on transient 502/503/504 errors for idempotent requests & GraphQL (default: true). */
  retryOn5xx?: boolean;
}

/**
 * Persisted token record stored in memory or a custom TokenStorage backend.
 */
export interface StoredTokenRecord {
  accessToken: string;
  /** Epoch timestamp in milliseconds when `accessToken` expires (undefined for non-expiring offline tokens). */
  expiresAt?: number;
  refreshToken?: string;
  /** Epoch timestamp in milliseconds when `refreshToken` expires. */
  refreshTokenExpiresAt?: number;
  scope?: string;
  associatedUserScope?: string | null;
  associatedUser?: Record<string, unknown> | null;
  updatedAt?: number;
}

/**
 * Pluggable token storage interface for multi-store and cross-organization apps (Redis, Postgres, Prisma, etc.).
 */
export interface TokenStorage {
  get(shop: string): StoredTokenRecord | null | undefined | Promise<StoredTokenRecord | null | undefined>;
  set(shop: string, token: StoredTokenRecord): void | Promise<void>;
  delete?(shop: string): void | Promise<void>;
}

/**
 * Configuration options for initializing ShopifyKeyAuth / ShopifyAuth.
 */
export interface ShopifyKeyAuthConfig {
  /**
   * Shopify store domain (e.g., 'store.myshopify.com', 'store', or 'https://store.myshopify.com/').
   */
  shop: string;

  /**
   * Shopify App Client ID / API Key from the Dev Dashboard.
   */
  clientId?: string;

  /**
   * Shopify App Client Secret from the Dev Dashboard.
   * Sufficient for same-organization `client_credentials` and cross-organization OAuth flows (Authorization Code, Refresh Token, Token Exchange).
   */
  clientSecret?: string;

  /**
   * Key ID (`kid`) corresponding to the Public JWK registered in the Shopify Dev Dashboard (for `client_assertion` mode).
   */
  keyId?: string;

  /**
   * RSA or EC P-256 Private Key in PEM format (for `client_assertion` mode).
   * Single-line escaped keys (with literal `\n`) and space-collapsed PEM bodies are automatically normalized.
   */
  privateKey?: string;

  /**
   * JWT signing algorithm for `client_assertion` mode (`'RS256'`, `'ES256'`, or `'auto'` to detect from private key).
   * Default: `'auto'`.
   */
  jwtAlgorithm?: JwtSigningAlgorithm | 'auto';

  /**
   * Pre-obtained Shopify Admin API access token (e.g., offline token from cross-org OAuth install).
   */
  accessToken?: string;

  /**
   * OAuth refresh token for expiring offline tokens (`expiring=1`), enabling automatic token rotation on cross-org stores.
   */
  refreshToken?: string;

  /**
   * Epoch timestamp in milliseconds when the initial `accessToken` expires.
   */
  expiresAt?: number;

  /**
   * Epoch timestamp in milliseconds when the initial `refreshToken` expires.
   */
  refreshTokenExpiresAt?: number;

  /**
   * Explicit authentication mode override. Defaults to `'auto'`.
   */
  authMethod?: ShopifyAuthMethod;

  /**
   * Refresh window buffer in seconds before token expiration (default: 300 seconds / 5 minutes).
   */
  refreshBufferSeconds?: number;

  /**
   * Shopify Admin API version (default: '2026-10').
   */
  apiVersion?: string;

  /**
   * Request timeout in milliseconds using AbortSignal (default: 30000 ms; pass `0` to disable).
   */
  timeoutMs?: number;

  /**
   * Automatic retry settings for 429 / transient 5xx responses, or `false` to disable retries.
   */
  retry?: RetryConfig | false;

  /**
   * Optional pluggable storage backend for caching/persisting tokens across serverless invocations or workers.
   */
  tokenStorage?: TokenStorage;

  /**
   * Callback invoked whenever a token is fetched or refreshed (ideal for persisting rotated refresh tokens).
   */
  onTokenRefresh?: (token: StoredTokenRecord, shop: string) => void | Promise<void>;

  /**
   * Optional custom fetch implementation (defaults to globalThis.fetch).
   */
  fetch?: typeof fetch;
}

/**
 * Alias for `ShopifyKeyAuthConfig` for users using Client ID + Client Secret without asymmetric keys.
 */
export type ShopifyAuthConfig = ShopifyKeyAuthConfig;

/**
 * Options for initializing ShopifyKeyAuth from environment variables.
 */
export interface ShopifyKeyAuthEnvOptions extends Partial<ShopifyKeyAuthConfig> {
  /**
   * Optional custom environment variable map (defaults to `process.env`).
   * Useful in runtimes without global `process.env` (e.g., Cloudflare Workers).
   */
  env?: Record<string, string | undefined>;
}

/**
 * Options for creating a multi-store `ShopifyAuthManager`.
 */
export interface ShopifyAuthManagerConfig
  extends Omit<ShopifyKeyAuthConfig, 'shop' | 'accessToken' | 'refreshToken' | 'expiresAt' | 'refreshTokenExpiresAt'> {
  /** Optional custom token storage (defaults to in-memory `MemoryTokenStorage`). */
  tokenStorage?: TokenStorage;
}

/**
 * Shopify OAuth token exchange response body.
 */
export interface ShopifyTokenResponse {
  access_token: string;
  expires_in?: number;
  refresh_token?: string;
  refresh_token_expires_in?: number;
  scope?: string;
  associated_user_scope?: string | null;
  associated_user?: Record<string, unknown> | null;
  [key: string]: unknown;
}

/**
 * In-memory cached token record.
 */
export interface CachedToken extends StoredTokenRecord {}

/**
 * JWT header for client assertion.
 */
export interface JwtHeader {
  alg: JwtSigningAlgorithm;
  typ: 'JWT';
  kid: string;
}

/**
 * Public Key in JSON Web Key (JWK) format required by Shopify Dev Dashboard.
 */
export interface PublicKeyJwk {
  kty: 'RSA' | 'EC';
  alg: JwtSigningAlgorithm;
  use: 'sig';
  kid?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
}

/**
 * Backwards-compatible alias for `PublicKeyJwk`.
 */
export type RsaPublicKeyJwk = PublicKeyJwk;

/**
 * JWT claims payload for Shopify Application-Only client credentials grant.
 */
export interface JwtPayload {
  iss: string;
  sub: string;
  aud: string;
  iat: number;
  exp: number;
  jti?: string;
  [key: string]: unknown;
}

/**
 * Decoded Shopify App Bridge session / ID token claims.
 */
export interface ShopifySessionTokenPayload {
  iss: string;
  dest: string;
  aud: string;
  sub: string;
  exp: number;
  nbf: number;
  iat: number;
  jti: string;
  sid?: string;
  [key: string]: unknown;
}

/**
 * Parameters for building a Shopify OAuth authorization install URL (for cross-org / external stores).
 */
export interface AuthorizationUrlOptions {
  shop: string;
  clientId: string;
  redirectUri: string;
  scopes: string | string[];
  state?: string;
  /** Request an online per-user access token (`grant_options[]=per-user`). Default: false (offline token). */
  perUser?: boolean;
}

/**
 * Parameters for exchanging an OAuth authorization code for an access token.
 */
export interface ExchangeCodeOptions {
  shop: string;
  clientId: string;
  clientSecret: string;
  code: string;
  /** Request a 1-hour expiring offline token with a 90-day rotating `refresh_token` (`expiring=1`). Default: true. */
  expiring?: boolean;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

/**
 * Parameters for refreshing an expiring offline access token via `refresh_token`.
 */
export interface RefreshTokenOptions {
  shop: string;
  clientId: string;
  clientSecret: string;
  refreshToken: string;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

/**
 * Parameters for exchanging an App Bridge session token via RFC 8693 Token Exchange.
 */
export interface SessionTokenExchangeOptions {
  shop: string;
  clientId: string;
  clientSecret: string;
  sessionToken: string;
  /** `'offline'` (default) or `'online'`. */
  tokenType?: 'offline' | 'online';
  /** Request an expiring offline token + `refresh_token` (`expiring=1`). Default: false. */
  expiring?: boolean;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

/**
 * GraphQL query cost and rate limit telemetry returned by Shopify Admin GraphQL API.
 */
export interface ShopifyThrottleStatus {
  maximumAvailable: number;
  currentlyAvailable: number;
  restoreRate: number;
}

/**
 * GraphQL `extensions` block returned by Shopify Admin GraphQL API.
 */
export interface ShopifyGraphQLExtensions {
  cost?: {
    requestedQueryCost?: number;
    actualQueryCost?: number | null;
    throttleStatus?: ShopifyThrottleStatus;
  };
  [key: string]: unknown;
}

/**
 * GraphQL error entry returned by Shopify Admin GraphQL API.
 */
export interface ShopifyGraphQLErrorItem {
  message: string;
  locations?: Array<{ line: number; column: number }>;
  path?: Array<string | number>;
  extensions?: {
    code?: string;
    [key: string]: unknown;
  };
}

/**
 * Options for `auth.graphql()`.
 */
export interface GraphQLRequestOptions {
  variables?: Record<string, unknown>;
  operationName?: string;
  headers?: HeadersInit;
  signal?: AbortSignal;
  /** Throw `ShopifyGraphQLError` when response contains top-level GraphQL `errors`. Default: true. */
  throwOnGraphQLErrors?: boolean;
  /** Automatically wait and retry when Shopify GraphQL returns `THROTTLED` using `throttleStatus`. Default: true. */
  retryOnThrottled?: boolean;
  /** Maximum retries when GraphQL returns `THROTTLED`. Default: 2. */
  maxThrottleRetries?: number;
}

/**
 * Result returned by `auth.graphql()`.
 */
export interface GraphQLResponse<TData = Record<string, unknown>> {
  data: TData;
  errors?: ShopifyGraphQLErrorItem[];
  extensions?: ShopifyGraphQLExtensions;
  headers: Headers;
  status: number;
}

/**
 * Options for `auth.rest()`.
 */
export interface RestRequestOptions {
  method?: string;
  query?: Record<string, string | number | boolean | null | undefined>;
  body?: unknown;
  headers?: HeadersInit;
  signal?: AbortSignal;
}

/**
 * Pagination cursors extracted from Shopify REST `Link` headers.
 */
export interface ShopifyRestPageInfo {
  nextPageInfo?: string;
  prevPageInfo?: string;
}

/**
 * Result returned by `auth.rest()`.
 */
export interface RestResponse<TData = unknown> {
  data: TData;
  status: number;
  headers: Headers;
  pageInfo?: ShopifyRestPageInfo;
}
