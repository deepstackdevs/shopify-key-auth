import { ShopifyAuthError, ShopifyKeyValidationError } from './errors.js';
import type {
  AuthorizationUrlOptions,
  ExchangeCodeOptions,
  RefreshTokenOptions,
  SessionTokenExchangeOptions,
  ShopifyTokenResponse,
  StoredTokenRecord,
} from './types.js';
import { createCombinedSignal, normalizeShop, stripWrappingQuotes } from './utils.js';

/**
 * Converts a raw Shopify OAuth token response into a normalized `StoredTokenRecord`.
 */
export function tokenResponseToRecord(
  tokenResponse: ShopifyTokenResponse,
  fallbackRefreshToken?: string
): StoredTokenRecord {
  const now = Date.now();
  const expiresAt =
    typeof tokenResponse.expires_in === 'number' && tokenResponse.expires_in > 0
      ? now + tokenResponse.expires_in * 1000
      : undefined;

  const refreshToken =
    typeof tokenResponse.refresh_token === 'string' && tokenResponse.refresh_token.length > 0
      ? tokenResponse.refresh_token
      : fallbackRefreshToken;

  const refreshTokenExpiresAt =
    typeof tokenResponse.refresh_token_expires_in === 'number' &&
    tokenResponse.refresh_token_expires_in > 0
      ? now + tokenResponse.refresh_token_expires_in * 1000
      : undefined;

  return {
    accessToken: tokenResponse.access_token,
    expiresAt,
    refreshToken,
    refreshTokenExpiresAt,
    scope: tokenResponse.scope,
    associatedUserScope: tokenResponse.associated_user_scope,
    associatedUser: tokenResponse.associated_user,
    updatedAt: now,
  };
}

/**
 * Executes a form-urlencoded POST request to Shopify's `/admin/oauth/access_token` endpoint.
 */
export async function postOAuthTokenRequest(options: {
  shop: string;
  params: Record<string, string>;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  authModeLabel?: string;
}): Promise<StoredTokenRecord> {
  const normalizedShop = normalizeShop(options.shop);
  const tokenUrl = `https://${normalizedShop}/admin/oauth/access_token`;
  const fetchFn = options.fetchFn || globalThis.fetch;

  if (typeof fetchFn !== 'function') {
    throw new ShopifyKeyValidationError(
      'A valid fetch implementation must be available globally or passed in options'
    );
  }

  const bodyParams = new URLSearchParams(options.params);
  const { signal, cleanup } = createCombinedSignal(undefined, options.timeoutMs ?? 30000);

  let response: Response;
  try {
    response = await fetchFn(tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: bodyParams.toString(),
      signal,
    });
  } catch (err: unknown) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    throw new ShopifyAuthError(`Network error while requesting Shopify access token: ${errorMsg}`);
  } finally {
    cleanup();
  }

  let responseData: unknown = null;
  const responseText = await response.text();
  try {
    responseData = responseText ? JSON.parse(responseText) : {};
  } catch {
    responseData = responseText;
  }

  if (!response.ok) {
    const errorCode =
      responseData && typeof responseData === 'object' && 'error' in responseData
        ? String((responseData as Record<string, unknown>).error)
        : undefined;

    const errorDescription =
      responseData && typeof responseData === 'object' && 'error_description' in responseData
        ? String((responseData as Record<string, unknown>).error_description)
        : errorCode || responseText || response.statusText;

    if (errorCode === 'shop_not_permitted' && options.authModeLabel === 'client_secret') {
      throw new ShopifyAuthError(
        `Shopify rejected client_credentials (shop_not_permitted): "${normalizedShop}" belongs to a different Shopify organization or external store. For cross-organization installs, use the OAuth Authorization Code grant (buildAuthorizationUrl + exchangeCodeForToken with refresh_token), Token Exchange (exchangeSessionToken), or an asymmetric JWK client_assertion.`,
        {
          status: response.status,
          statusText: response.statusText,
          code: errorCode,
          responseBody: responseData,
        }
      );
    }

    throw new ShopifyAuthError(
      `Shopify token exchange failed with status ${response.status} (${response.statusText}): ${errorDescription}`,
      {
        status: response.status,
        statusText: response.statusText,
        code: errorCode,
        responseBody: responseData,
      }
    );
  }

  const tokenResponse = responseData as ShopifyTokenResponse;
  if (!tokenResponse || !tokenResponse.access_token) {
    throw new ShopifyAuthError('Shopify token exchange response missing access_token', {
      status: response.status,
      statusText: response.statusText,
      responseBody: responseData,
    });
  }

  return tokenResponseToRecord(tokenResponse, options.params.refresh_token);
}

/**
 * Builds the Shopify OAuth authorization URL (`https://{shop}/admin/oauth/authorize`)
 * for installing apps across external / other-organization stores.
 */
export function buildAuthorizationUrl(options: AuthorizationUrlOptions): string {
  const shop = normalizeShop(options.shop);
  const clientId = stripWrappingQuotes(options.clientId);
  if (!clientId) {
    throw new ShopifyKeyValidationError('clientId is required to build authorization URL');
  }
  if (!options.redirectUri || !options.redirectUri.trim()) {
    throw new ShopifyKeyValidationError('redirectUri is required to build authorization URL');
  }

  const scopeValue = Array.isArray(options.scopes)
    ? options.scopes.map((s) => s.trim()).filter(Boolean).join(',')
    : options.scopes.trim();

  const url = new URL(`https://${shop}/admin/oauth/authorize`);
  url.searchParams.set('client_id', clientId);
  if (scopeValue) {
    url.searchParams.set('scope', scopeValue);
  }
  url.searchParams.set('redirect_uri', options.redirectUri.trim());
  if (options.state) {
    url.searchParams.set('state', options.state);
  }
  if (options.perUser) {
    url.searchParams.append('grant_options[]', 'per-user');
  }

  return url.toString();
}

/**
 * Exchanges a Shopify OAuth authorization `code` for an access token (supports both static offline tokens
 * and `expiring=1` 1-hour offline tokens with 90-day rotating `refresh_token`).
 */
export async function exchangeCodeForToken(
  options: ExchangeCodeOptions
): Promise<StoredTokenRecord> {
  const clientId = stripWrappingQuotes(options.clientId);
  const clientSecret = stripWrappingQuotes(options.clientSecret);
  const code = options.code?.trim();

  if (!clientId) {
    throw new ShopifyKeyValidationError('clientId is required to exchange OAuth code');
  }
  if (!clientSecret) {
    throw new ShopifyKeyValidationError('clientSecret is required to exchange OAuth code');
  }
  if (!code) {
    throw new ShopifyKeyValidationError('Authorization code is required');
  }

  const params: Record<string, string> = {
    client_id: clientId,
    client_secret: clientSecret,
    code,
  };

  if (options.expiring !== false) {
    params.expiring = '1';
  }

  return postOAuthTokenRequest({
    shop: options.shop,
    params,
    fetchFn: options.fetch,
    timeoutMs: options.timeoutMs,
    authModeLabel: 'authorization_code',
  });
}

/**
 * Exchanges a Shopify `refresh_token` for a fresh access token and rotated `refresh_token`.
 */
export async function refreshAccessToken(
  options: RefreshTokenOptions
): Promise<StoredTokenRecord> {
  const clientId = stripWrappingQuotes(options.clientId);
  const clientSecret = stripWrappingQuotes(options.clientSecret);
  const refreshToken = stripWrappingQuotes(options.refreshToken);

  if (!clientId) {
    throw new ShopifyKeyValidationError('clientId is required to refresh access token');
  }
  if (!clientSecret) {
    throw new ShopifyKeyValidationError('clientSecret is required to refresh access token');
  }
  if (!refreshToken) {
    throw new ShopifyKeyValidationError('refreshToken is required to refresh access token');
  }

  return postOAuthTokenRequest({
    shop: options.shop,
    params: {
      grant_type: 'refresh_token',
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: refreshToken,
    },
    fetchFn: options.fetch,
    timeoutMs: options.timeoutMs,
    authModeLabel: 'refresh_token',
  });
}

/**
 * Exchanges an App Bridge session token (ID token) for an Admin API offline or online access token
 * using Shopify's RFC 8693 Token Exchange (`urn:ietf:params:oauth:grant-type:token-exchange`).
 */
export async function exchangeSessionToken(
  options: SessionTokenExchangeOptions
): Promise<StoredTokenRecord> {
  const clientId = stripWrappingQuotes(options.clientId);
  const clientSecret = stripWrappingQuotes(options.clientSecret);
  const sessionToken = options.sessionToken?.trim();

  if (!clientId) {
    throw new ShopifyKeyValidationError('clientId is required for token exchange');
  }
  if (!clientSecret) {
    throw new ShopifyKeyValidationError('clientSecret is required for token exchange');
  }
  if (!sessionToken) {
    throw new ShopifyKeyValidationError('sessionToken is required for token exchange');
  }

  const requestedTokenType =
    options.tokenType === 'online'
      ? 'urn:shopify:params:oauth:token-type:online-access-token'
      : 'urn:shopify:params:oauth:token-type:offline-access-token';

  const params: Record<string, string> = {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    client_id: clientId,
    client_secret: clientSecret,
    subject_token: sessionToken,
    subject_token_type: 'urn:ietf:params:oauth:token-type:id-token',
    requested_token_type: requestedTokenType,
  };

  if (options.expiring && options.tokenType !== 'online') {
    params.expiring = '1';
  }

  return postOAuthTokenRequest({
    shop: options.shop,
    params,
    fetchFn: options.fetch,
    timeoutMs: options.timeoutMs,
    authModeLabel: 'token_exchange',
  });
}
