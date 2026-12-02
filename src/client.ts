import { randomUUID } from 'node:crypto';
import {
  ShopifyApiError,
  ShopifyAuthError,
  ShopifyGraphQLError,
  ShopifyKeyValidationError,
} from './errors.js';
import { createClientAssertionJwt, detectKeyAlgorithm } from './jwt.js';
import {
  buildAuthorizationUrl,
  exchangeCodeForToken,
  exchangeSessionToken as exchangeSessionTokenRequest,
  postOAuthTokenRequest,
  refreshAccessToken,
} from './oauth.js';
import type {
  CachedToken,
  GraphQLRequestOptions,
  GraphQLResponse,
  JwtSigningAlgorithm,
  RestRequestOptions,
  RestResponse,
  RetryConfig,
  ShopifyAuthMethod,
  ShopifyGraphQLErrorItem,
  ShopifyGraphQLExtensions,
  ShopifyKeyAuthConfig,
  StoredTokenRecord,
  TokenStorage,
} from './types.js';
import {
  createCombinedSignal,
  normalizeApiVersion,
  normalizePrivateKey,
  normalizeShop,
  parseLinkHeader,
  parseRetryAfterMs,
  sleep,
  stripWrappingQuotes,
} from './utils.js';

const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE']);
const TRANSIENT_5XX_STATUSES = new Set([502, 503, 504]);

/**
 * Production Shopify Admin API client supporting:
 * - Client Credentials with Client ID + Client Secret (same-org)
 * - OAuth Authorization Code + Expiring Offline Refresh Token rotation (cross-org / external stores)
 * - Embedded App Token Exchange (RFC 8693)
 * - Asymmetric RS256 / ES256 JWT Client Assertions
 * - Static Offline Access Tokens
 * - Thread-safe in-memory / pluggable TokenStorage caching, GraphQL throttling backoff, and REST pagination helpers
 */
export class ShopifyKeyAuth {
  public readonly shop: string;
  public readonly clientId: string;
  public readonly keyId: string;
  public readonly authMethod: Exclude<ShopifyAuthMethod, 'auto'>;
  public readonly jwtAlgorithm: JwtSigningAlgorithm;
  public readonly refreshBufferSeconds: number;
  public readonly apiVersion: string;
  public readonly timeoutMs: number;

  private readonly clientSecret: string;
  private readonly privateKey: string;
  private readonly explicitAuthMethod: ShopifyAuthMethod;
  private readonly initialAccessToken?: string;
  private refreshToken?: string;
  private readonly tokenStorage?: TokenStorage;
  private readonly onTokenRefresh?: (
    token: StoredTokenRecord,
    shop: string
  ) => void | Promise<void>;
  private readonly retryConfig: Required<RetryConfig> | null;
  private readonly customFetch: typeof fetch;
  private cachedToken: CachedToken | null = null;
  private inflightPromise: Promise<string> | null = null;

  constructor(config: ShopifyKeyAuthConfig) {
    if (!config) {
      throw new ShopifyKeyValidationError('Configuration object is required');
    }

    this.shop = normalizeShop(config.shop);
    this.clientId =
      typeof config.clientId === 'string' ? stripWrappingQuotes(config.clientId) : '';
    this.clientSecret =
      typeof config.clientSecret === 'string' ? stripWrappingQuotes(config.clientSecret) : '';
    this.keyId = typeof config.keyId === 'string' ? stripWrappingQuotes(config.keyId) : '';
    this.initialAccessToken =
      typeof config.accessToken === 'string' && stripWrappingQuotes(config.accessToken)
        ? stripWrappingQuotes(config.accessToken)
        : undefined;
    this.refreshToken =
      typeof config.refreshToken === 'string' && stripWrappingQuotes(config.refreshToken)
        ? stripWrappingQuotes(config.refreshToken)
        : undefined;
    this.tokenStorage = config.tokenStorage;
    this.onTokenRefresh = config.onTokenRefresh;

    const rawPrivateKey =
      typeof config.privateKey === 'string' ? stripWrappingQuotes(config.privateKey) : '';
    const hasKeyAssertionInput =
      config.privateKey !== undefined || config.keyId !== undefined;

    const requestedMethod: ShopifyAuthMethod = config.authMethod ?? 'auto';
    this.explicitAuthMethod = requestedMethod;
    let resolvedMethod: Exclude<ShopifyAuthMethod, 'auto'>;

    if (requestedMethod !== 'auto') {
      resolvedMethod = requestedMethod;
    } else if (this.refreshToken) {
      resolvedMethod = 'refresh_token';
    } else if (this.clientSecret && !rawPrivateKey && !this.keyId) {
      resolvedMethod = 'client_secret';
    } else if (
      hasKeyAssertionInput &&
      (!this.clientSecret || (rawPrivateKey.length > 0 && this.keyId.length > 0))
    ) {
      resolvedMethod = 'client_assertion';
    } else if (this.clientSecret) {
      resolvedMethod = 'client_secret';
    } else if (this.initialAccessToken) {
      resolvedMethod = 'access_token';
    } else if (this.tokenStorage) {
      resolvedMethod = this.clientId && this.clientSecret ? 'refresh_token' : 'access_token';
    } else {
      if (!this.clientId) {
        throw new ShopifyKeyValidationError('clientId is required and must be a string');
      }
      throw new ShopifyKeyValidationError(
        'Authentication credentials required: provide clientSecret, keyId + privateKey, refreshToken, or accessToken'
      );
    }

    // Validate credentials required for resolved method
    let normalizedPem = '';
    let resolvedJwtAlg: JwtSigningAlgorithm = 'RS256';

    if (resolvedMethod === 'client_assertion') {
      if (!this.clientId) {
        throw new ShopifyKeyValidationError('clientId is required and must be a string');
      }
      if (!this.keyId) {
        throw new ShopifyKeyValidationError('keyId is required and must be a string');
      }
      if (!rawPrivateKey) {
        throw new ShopifyKeyValidationError('privateKey is required and must be a string');
      }
      normalizedPem = normalizePrivateKey(rawPrivateKey);
      const requestedAlg = config.jwtAlgorithm ?? 'auto';
      resolvedJwtAlg =
        requestedAlg === 'auto' ? detectKeyAlgorithm(normalizedPem) : requestedAlg;
    } else if (resolvedMethod === 'client_secret') {
      if (!this.clientId) {
        throw new ShopifyKeyValidationError('clientId is required and must be a string');
      }
      if (!this.clientSecret) {
        throw new ShopifyKeyValidationError(
          'clientSecret is required for client_secret authentication'
        );
      }
    } else if (resolvedMethod === 'refresh_token') {
      if (!this.clientId) {
        throw new ShopifyKeyValidationError('clientId is required for refresh_token authentication');
      }
      if (!this.clientSecret) {
        throw new ShopifyKeyValidationError(
          'clientSecret is required for refresh_token authentication'
        );
      }
      if (!this.refreshToken && !this.tokenStorage) {
        throw new ShopifyKeyValidationError(
          'refreshToken or tokenStorage is required for refresh_token authentication'
        );
      }
    } else if (resolvedMethod === 'access_token') {
      if (!this.initialAccessToken && !this.tokenStorage) {
        throw new ShopifyKeyValidationError(
          'accessToken or tokenStorage is required for access_token authentication'
        );
      }
    }

    this.authMethod = resolvedMethod;
    this.privateKey = normalizedPem;
    this.jwtAlgorithm = resolvedJwtAlg;

    // Pre-hydrate memory cache if initial accessToken was provided
    if (this.initialAccessToken) {
      this.cachedToken = {
        accessToken: this.initialAccessToken,
        expiresAt: config.expiresAt,
        refreshToken: this.refreshToken,
        refreshTokenExpiresAt: config.refreshTokenExpiresAt,
      };
    }

    const runtimeEnv = typeof process !== 'undefined' && process.env ? process.env : undefined;
    const envBufferRaw = runtimeEnv?.SHOPIFY_REFRESH_BUFFER_SECONDS
      ? stripWrappingQuotes(runtimeEnv.SHOPIFY_REFRESH_BUFFER_SECONDS)
      : undefined;
    const envBuffer = envBufferRaw ? parseInt(envBufferRaw, 10) : undefined;

    this.refreshBufferSeconds =
      typeof config.refreshBufferSeconds === 'number' && config.refreshBufferSeconds >= 0
        ? config.refreshBufferSeconds
        : typeof envBuffer === 'number' && !isNaN(envBuffer) && envBuffer >= 0
        ? envBuffer
        : 300;

    const envApiVersion =
      runtimeEnv?.SHOPIFY_API_VERSION || runtimeEnv?.SHOPIFY_ADMIN_API_VERSION;

    this.apiVersion = normalizeApiVersion(config.apiVersion || envApiVersion);

    const envTimeoutRaw = runtimeEnv?.SHOPIFY_TIMEOUT_MS
      ? parseInt(stripWrappingQuotes(runtimeEnv.SHOPIFY_TIMEOUT_MS), 10)
      : NaN;
    this.timeoutMs =
      typeof config.timeoutMs === 'number' && config.timeoutMs >= 0
        ? config.timeoutMs
        : !isNaN(envTimeoutRaw) && envTimeoutRaw >= 0
        ? envTimeoutRaw
        : 30000;

    if (config.retry === false) {
      this.retryConfig = null;
    } else {
      this.retryConfig = {
        maxRetries: config.retry?.maxRetries ?? 2,
        baseDelayMs: config.retry?.baseDelayMs ?? 500,
        maxDelayMs: config.retry?.maxDelayMs ?? 10000,
        retryOn429: config.retry?.retryOn429 ?? true,
        retryOn5xx: config.retry?.retryOn5xx ?? true,
      };
    }

    this.customFetch = config.fetch || globalThis.fetch;

    if (typeof this.customFetch !== 'function') {
      throw new ShopifyKeyValidationError(
        'A valid fetch implementation must be available globally or passed in config'
      );
    }
  }

  /**
   * Generates a signed RS256 or ES256 JWT client assertion for this store.
   * Validity duration is fixed at 60 seconds according to Shopify OAuth specifications.
   */
  public createJwtAssertion(): string {
    if (!this.privateKey || !this.keyId) {
      throw new ShopifyKeyValidationError(
        'Cannot create JWT assertion without privateKey and keyId'
      );
    }

    const now = Math.floor(Date.now() / 1000);
    const payload = {
      iss: this.clientId,
      sub: this.clientId,
      aud: `https://${this.shop}/admin/oauth/access_token`,
      iat: now,
      exp: now + 60,
      jti: randomUUID(),
    };

    return createClientAssertionJwt(payload, this.privateKey, this.keyId, this.jwtAlgorithm);
  }

  /**
   * Checks whether the currently cached token is missing, expired, or within the refresh buffer window.
   * Returns `false` for non-expiring offline tokens (`expiresAt === undefined`).
   */
  public isTokenExpired(): boolean {
    if (!this.cachedToken) {
      return true;
    }
    if (this.cachedToken.expiresAt === undefined) {
      return false;
    }
    const now = Date.now();
    const bufferMs = this.refreshBufferSeconds * 1000;
    return now >= this.cachedToken.expiresAt - bufferMs;
  }

  /**
   * Builds the Shopify OAuth authorization install URL for this store
   * (used for cross-organization / external merchant installs).
   */
  public getAuthorizationUrl(options: {
    redirectUri: string;
    scopes: string | string[];
    state?: string;
    perUser?: boolean;
  }): string {
    return buildAuthorizationUrl({
      shop: this.shop,
      clientId: this.clientId,
      ...options,
    });
  }

  /**
   * Exchanges an OAuth authorization `code` from the install callback for an access token
   * (and rotating `refresh_token` when `expiring !== false`), caching and persisting the result.
   */
  public async exchangeCode(
    code: string,
    options?: { expiring?: boolean }
  ): Promise<StoredTokenRecord> {
    const record = await exchangeCodeForToken({
      shop: this.shop,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      code,
      expiring: options?.expiring,
      timeoutMs: this.timeoutMs,
      fetch: this.customFetch,
    });
    await this.storeTokenRecord(record);
    return { ...record };
  }

  /**
   * Exchanges an App Bridge session token (ID token) for an Admin API access token
   * via Shopify's Token Exchange grant, caching and persisting the result.
   */
  public async exchangeSessionToken(
    sessionToken: string,
    options?: { tokenType?: 'offline' | 'online'; expiring?: boolean }
  ): Promise<StoredTokenRecord> {
    const record = await exchangeSessionTokenRequest({
      shop: this.shop,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      sessionToken,
      tokenType: options?.tokenType,
      expiring: options?.expiring,
      timeoutMs: this.timeoutMs,
      fetch: this.customFetch,
    });
    await this.storeTokenRecord(record);
    return { ...record };
  }

  /**
   * Explicitly refreshes the stored token using a `refresh_token` grant and persists the rotated token pair.
   */
  public async refreshWithToken(refreshTokenOverride?: string): Promise<StoredTokenRecord> {
    const rt =
      refreshTokenOverride ||
      this.cachedToken?.refreshToken ||
      this.refreshToken ||
      (await this.tokenStorage?.get(this.shop))?.refreshToken;

    if (!rt) {
      throw new ShopifyAuthError(
        `No refresh_token available for "${this.shop}". Complete OAuth installation via exchangeCode() or exchangeSessionToken() first.`,
        { code: 'missing_refresh_token' }
      );
    }

    const record = await refreshAccessToken({
      shop: this.shop,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      refreshToken: rt,
      timeoutMs: this.timeoutMs,
      fetch: this.customFetch,
    });
    await this.storeTokenRecord(record);
    return { ...record };
  }

  /**
   * Retrieves an active Shopify Admin API access token.
   * Reuses in-memory cache or `tokenStorage` when valid, automatically refreshes before expiry,
   * and deduplicates concurrent refreshes via an inflight promise lock.
   */
  public async getToken(forceRefresh = false): Promise<string> {
    if (!forceRefresh && !this.isTokenExpired() && this.cachedToken) {
      return this.cachedToken.accessToken;
    }

    if (!forceRefresh && !this.cachedToken && this.tokenStorage) {
      const stored = await this.tokenStorage.get(this.shop);
      if (stored && stored.accessToken) {
        this.cachedToken = { ...stored };
        if (stored.refreshToken) {
          this.refreshToken = stored.refreshToken;
        }
        if (!this.isTokenExpired()) {
          return stored.accessToken;
        }
      }
    }

    const activeRefreshToken = this.cachedToken?.refreshToken || this.refreshToken;

    if (forceRefresh) {
      this.cachedToken = null;
    }

    if (this.inflightPromise) {
      return this.inflightPromise;
    }

    this.inflightPromise = this.requestAndPersistToken(forceRefresh, activeRefreshToken)
      .then((record) => record.accessToken)
      .finally(() => {
        this.inflightPromise = null;
      });

    return this.inflightPromise;
  }

  private async storeTokenRecord(record: StoredTokenRecord): Promise<void> {
    this.cachedToken = { ...record };
    if (record.refreshToken) {
      this.refreshToken = record.refreshToken;
    }
    if (this.tokenStorage) {
      await this.tokenStorage.set(this.shop, { ...record });
    }
    if (this.onTokenRefresh) {
      await this.onTokenRefresh({ ...record }, this.shop);
    }
  }

  private async requestAndPersistToken(
    forceRefresh: boolean,
    knownRefreshToken?: string
  ): Promise<StoredTokenRecord> {
    if (this.authMethod === 'access_token') {
      let rt = knownRefreshToken || this.refreshToken;
      if (!rt && this.tokenStorage) {
        const stored = await this.tokenStorage.get(this.shop);
        if (stored) {
          if (!forceRefresh && stored.accessToken) {
            this.cachedToken = { ...stored };
            if (!this.isTokenExpired()) {
              return stored;
            }
          }
          rt = stored.refreshToken;
        }
      }

      if (rt && this.clientId && this.clientSecret) {
        const refreshed = await refreshAccessToken({
          shop: this.shop,
          clientId: this.clientId,
          clientSecret: this.clientSecret,
          refreshToken: rt,
          timeoutMs: this.timeoutMs,
          fetch: this.customFetch,
        });
        await this.storeTokenRecord(refreshed);
        return refreshed;
      }

      if (!forceRefresh && this.initialAccessToken) {
        const record: StoredTokenRecord = { accessToken: this.initialAccessToken };
        this.cachedToken = record;
        return record;
      }

      throw new ShopifyAuthError(
        `Access token for "${this.shop}" cannot be refreshed without refreshToken, clientSecret, or privateKey`,
        { status: 401, code: 'token_not_refreshable' }
      );
    }

    let record: StoredTokenRecord;
    let rt = knownRefreshToken || this.refreshToken;

    if (!rt && this.tokenStorage) {
      const stored = await this.tokenStorage.get(this.shop);
      if (stored?.refreshToken) {
        rt = stored.refreshToken;
      }
      if (!forceRefresh && stored?.accessToken) {
        this.cachedToken = { ...stored };
        if (!this.isTokenExpired()) {
          return stored;
        }
      }
    }

    const useRefreshTokenFlow =
      this.authMethod === 'refresh_token' ||
      (this.explicitAuthMethod === 'auto' && Boolean(rt && this.clientId && this.clientSecret));

    if (useRefreshTokenFlow) {
      if (!rt) {
        throw new ShopifyAuthError(
          `No refresh_token available for "${this.shop}". Complete OAuth installation via exchangeCode() or exchangeSessionToken() first.`,
          { code: 'missing_refresh_token' }
        );
      }

      record = await refreshAccessToken({
        shop: this.shop,
        clientId: this.clientId,
        clientSecret: this.clientSecret,
        refreshToken: rt,
        timeoutMs: this.timeoutMs,
        fetch: this.customFetch,
      });
    } else if (this.authMethod === 'client_secret') {
      record = await postOAuthTokenRequest({
        shop: this.shop,
        params: {
          grant_type: 'client_credentials',
          client_id: this.clientId,
          client_secret: this.clientSecret,
        },
        fetchFn: this.customFetch,
        timeoutMs: this.timeoutMs,
        authModeLabel: 'client_secret',
      });
    } else {
      const jwtAssertion = this.createJwtAssertion();
      record = await postOAuthTokenRequest({
        shop: this.shop,
        params: {
          grant_type: 'client_credentials',
          client_id: this.clientId,
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: jwtAssertion,
        },
        fetchFn: this.customFetch,
        timeoutMs: this.timeoutMs,
        authModeLabel: 'client_assertion',
      });
    }

    await this.storeTokenRecord(record);
    return record;
  }

  /**
   * Resolves a relative or absolute path into a full Shopify Admin API endpoint URL.
   */
  public resolveAdminUrl(path: string): string {
    const trimmedPath = path.trim();

    if (trimmedPath.startsWith('http://') || trimmedPath.startsWith('https://')) {
      return trimmedPath;
    }

    if (trimmedPath.startsWith('/admin/') || trimmedPath.startsWith('admin/')) {
      const cleanPath = trimmedPath.replace(/^\/+/, '');
      return `https://${this.shop}/${cleanPath}`;
    }

    const cleanRelativePath = trimmedPath.replace(/^\/+/, '');
    return `https://${this.shop}/admin/api/${this.apiVersion}/${cleanRelativePath}`;
  }

  private canRefreshOnUnauthorized(): boolean {
    if (this.authMethod !== 'access_token') {
      return true;
    }
    return Boolean((this.cachedToken?.refreshToken || this.refreshToken) && this.clientId && this.clientSecret);
  }

  /**
   * Sends an authenticated request to the Shopify Admin API.
   * - Automatically injects `X-Shopify-Access-Token` and applies request timeouts.
   * - On HTTP 401 Unauthorized, refreshes the token with `forceRefresh = true` and retries once.
   * - Automatically retries HTTP 429 (`Retry-After`) and transient 502/503/504 failures when configured.
   */
  public async adminFetch(path: string, init?: RequestInit): Promise<Response> {
    const url = this.resolveAdminUrl(path);
    const method = (init?.method || 'GET').toUpperCase();
    const isGraphQLEndpoint = url.endsWith('/graphql.json') || url.includes('/graphql.json?');
    const allow5xxRetry = IDEMPOTENT_METHODS.has(method) || isGraphQLEndpoint;

    const fetchFn = this.customFetch;
    let token = await this.getToken();
    let hasRetried401 = false;
    let transientAttempt = 0;

    while (true) {
      const headers = new Headers(init?.headers);
      headers.set('X-Shopify-Access-Token', token);

      const { signal, cleanup } = createCombinedSignal(init?.signal, this.timeoutMs);
      let response: Response;
      try {
        response = await fetchFn(url, {
          ...init,
          headers,
          signal,
        });
      } finally {
        cleanup();
      }

      if (response.status === 401 && !hasRetried401 && this.canRefreshOnUnauthorized()) {
        hasRetried401 = true;
        token = await this.getToken(true);
        continue;
      }

      if (this.retryConfig && transientAttempt < this.retryConfig.maxRetries) {
        const shouldRetry429 = response.status === 429 && this.retryConfig.retryOn429;
        const shouldRetry5xx =
          TRANSIENT_5XX_STATUSES.has(response.status) &&
          this.retryConfig.retryOn5xx &&
          allow5xxRetry;

        if (shouldRetry429 || shouldRetry5xx) {
          const retryAfterMs = shouldRetry429
            ? parseRetryAfterMs(response.headers.get('Retry-After'), this.retryConfig.maxDelayMs)
            : undefined;
          const exponentialMs = Math.min(
            this.retryConfig.baseDelayMs * Math.pow(2, transientAttempt) +
              Math.floor(Math.random() * 100),
            this.retryConfig.maxDelayMs
          );
          transientAttempt++;
          await sleep(retryAfterMs ?? exponentialMs);
          continue;
        }
      }

      return response;
    }
  }

  /**
   * Executes a typed Shopify Admin GraphQL API query or mutation with automatic:
   * - `X-Shopify-Access-Token` injection & 401 refresh retry
   * - GraphQL `THROTTLED` cost-bucket wait & retry using `extensions.cost.throttleStatus`
   * - Structured `ShopifyApiError` (HTTP error) and `ShopifyGraphQLError` (GraphQL error) reporting
   */
  public async graphql<TData = Record<string, unknown>>(
    query: string,
    options?: GraphQLRequestOptions
  ): Promise<GraphQLResponse<TData>> {
    if (!query || typeof query !== 'string') {
      throw new ShopifyKeyValidationError('GraphQL query must be a non-empty string');
    }

    const payload: Record<string, unknown> = { query };
    if (options?.variables !== undefined) {
      payload.variables = options.variables;
    }
    if (options?.operationName !== undefined) {
      payload.operationName = options.operationName;
    }

    const headers = new Headers(options?.headers);
    if (!headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json');
    }

    const body = JSON.stringify(payload);
    const retryOnThrottled = options?.retryOnThrottled ?? true;
    const maxThrottleRetries = options?.maxThrottleRetries ?? 2;
    let throttleAttempt = 0;

    while (true) {
      const response = await this.adminFetch('/graphql.json', {
        method: 'POST',
        headers,
        body,
        signal: options?.signal,
      });

      const responseText = await response.text();
      let parsed: {
        data?: TData;
        errors?: ShopifyGraphQLErrorItem[];
        extensions?: ShopifyGraphQLExtensions;
      };

      try {
        parsed = responseText ? JSON.parse(responseText) : {};
      } catch {
        if (!response.ok) {
          throw new ShopifyApiError(
            `Shopify GraphQL request failed with status ${response.status} (${response.statusText})`,
            {
              status: response.status,
              statusText: response.statusText,
              responseBody: responseText,
              headers: response.headers,
            }
          );
        }
        throw new ShopifyApiError('Shopify GraphQL response was not valid JSON', {
          status: response.status,
          statusText: response.statusText,
          responseBody: responseText,
          headers: response.headers,
        });
      }

      if (!response.ok) {
        throw new ShopifyApiError(
          `Shopify GraphQL request failed with status ${response.status} (${response.statusText})`,
          {
            status: response.status,
            statusText: response.statusText,
            responseBody: parsed,
            headers: response.headers,
          }
        );
      }

      const errors = Array.isArray(parsed.errors) ? parsed.errors : undefined;
      const isThrottled = Boolean(
        errors?.some((err) => err.extensions?.code === 'THROTTLED')
      );

      if (isThrottled && retryOnThrottled && throttleAttempt < maxThrottleRetries) {
        throttleAttempt++;
        const cost = parsed.extensions?.cost;
        const throttleStatus = cost?.throttleStatus;
        let waitMs = 1000;

        if (
          throttleStatus &&
          typeof throttleStatus.restoreRate === 'number' &&
          throttleStatus.restoreRate > 0 &&
          typeof throttleStatus.currentlyAvailable === 'number'
        ) {
          const requested = cost?.requestedQueryCost ?? throttleStatus.restoreRate;
          const deficit = Math.max(requested - throttleStatus.currentlyAvailable, 0);
          const computed = Math.ceil((deficit / throttleStatus.restoreRate) * 1000) + 50;
          const maxCap = this.retryConfig?.maxDelayMs ?? 10000;
          waitMs = Math.min(Math.max(computed, 100), maxCap);
        }

        await sleep(waitMs);
        continue;
      }

      if (errors && errors.length > 0 && options?.throwOnGraphQLErrors !== false) {
        const message = errors.map((e) => e.message).join('; ');
        throw new ShopifyGraphQLError(`Shopify GraphQL error: ${message}`, {
          errors,
          extensions: parsed.extensions,
          data: parsed.data,
          status: response.status,
        });
      }

      return {
        data: parsed.data as TData,
        errors,
        extensions: parsed.extensions,
        headers: response.headers,
        status: response.status,
      };
    }
  }

  /**
   * Executes a typed Shopify Admin REST API request with automatic JSON serialization/parsing,
   * query-string encoding, error throwing, and `Link` pagination cursor extraction.
   */
  public async rest<TData = unknown>(
    path: string,
    options?: RestRequestOptions
  ): Promise<RestResponse<TData>> {
    let targetPath = path.trim();

    if (options?.query) {
      const searchParams = new URLSearchParams();
      for (const [key, value] of Object.entries(options.query)) {
        if (value !== undefined && value !== null) {
          searchParams.set(key, String(value));
        }
      }
      const qs = searchParams.toString();
      if (qs) {
        targetPath += targetPath.includes('?') ? `&${qs}` : `?${qs}`;
      }
    }

    const headers = new Headers(options?.headers);
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json');
    }

    let body: BodyInit | undefined;
    if (options?.body !== undefined) {
      if (
        typeof options.body === 'string' ||
        options.body instanceof URLSearchParams ||
        options.body instanceof Uint8Array ||
        options.body instanceof ArrayBuffer
      ) {
        body = options.body as BodyInit;
      } else {
        body = JSON.stringify(options.body);
        if (!headers.has('Content-Type')) {
          headers.set('Content-Type', 'application/json');
        }
      }
    }

    const response = await this.adminFetch(targetPath, {
      method: (options?.method || 'GET').toUpperCase(),
      headers,
      body,
      signal: options?.signal,
    });

    const responseText = await response.text();
    let parsed: unknown = undefined;
    if (responseText) {
      try {
        parsed = JSON.parse(responseText);
      } catch {
        parsed = responseText;
      }
    }

    if (!response.ok) {
      throw new ShopifyApiError(
        `Shopify REST request failed with status ${response.status} (${response.statusText})`,
        {
          status: response.status,
          statusText: response.statusText,
          responseBody: parsed,
          headers: response.headers,
        }
      );
    }

    return {
      data: parsed as TData,
      status: response.status,
      headers: response.headers,
      pageInfo: parseLinkHeader(response.headers.get('link')),
    };
  }

  /**
   * Clears the in-memory cached token and resets any active inflight lock.
   */
  public clearCache(): void {
    this.cachedToken = null;
    this.inflightPromise = null;
  }

  /**
   * Returns current cached token details, or null if no token is cached.
   */
  public get cachedTokenInfo(): CachedToken | null {
    return this.cachedToken ? { ...this.cachedToken } : null;
  }
}

/**
 * Alias for `ShopifyKeyAuth` when using Client Secret / OAuth / Multi-Store flows without asymmetric keys.
 */
export const ShopifyAuth = ShopifyKeyAuth;
