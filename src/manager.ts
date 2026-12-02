import { ShopifyKeyAuth } from './client.js';
import { ShopifyKeyValidationError } from './errors.js';
import { verifyOAuthHmac } from './hmac.js';
import type { OAuthCallbackQuery } from './hmac.js';
import { MemoryTokenStorage } from './storage.js';
import type {
  AuthorizationUrlOptions,
  GraphQLRequestOptions,
  GraphQLResponse,
  RestRequestOptions,
  RestResponse,
  ShopifyAuthManagerConfig,
  ShopifyKeyAuthConfig,
  StoredTokenRecord,
  TokenStorage,
} from './types.js';
import { normalizeShop } from './utils.js';

/**
 * Multi-store Shopify auth manager for apps serving multiple stores or cross-organization installs.
 * Pools per-shop `ShopifyKeyAuth` instances backed by a shared `TokenStorage` (in-memory by default,
 * or pluggable Redis/Postgres storage).
 */
export class ShopifyAuthManager {
  public readonly tokenStorage: TokenStorage;

  private readonly baseConfig: Omit<ShopifyAuthManagerConfig, 'tokenStorage'>;
  private readonly clients = new Map<string, ShopifyKeyAuth>();

  constructor(config: ShopifyAuthManagerConfig) {
    if (!config) {
      throw new ShopifyKeyValidationError('Manager configuration object is required');
    }
    const { tokenStorage, ...rest } = config;
    this.baseConfig = rest;
    this.tokenStorage = tokenStorage ?? new MemoryTokenStorage();
  }

  /**
   * Returns a cached `ShopifyKeyAuth` client scoped to the specified store.
   */
  public forShop(
    shop: string,
    overrides?: Partial<ShopifyKeyAuthConfig>
  ): ShopifyKeyAuth {
    const normalized = normalizeShop(shop);
    if (!overrides) {
      const existing = this.clients.get(normalized);
      if (existing) {
        return existing;
      }
    }

    const client = new ShopifyKeyAuth({
      ...this.baseConfig,
      ...overrides,
      shop: normalized,
      tokenStorage: overrides?.tokenStorage ?? this.tokenStorage,
    });

    if (!overrides) {
      this.clients.set(normalized, client);
    }

    return client;
  }

  /**
   * Builds the OAuth installation URL for a store (including cross-organization installs).
   */
  public getAuthorizationUrl(
    shop: string,
    options: Omit<AuthorizationUrlOptions, 'shop' | 'clientId'>
  ): string {
    return this.forShop(shop).getAuthorizationUrl(options);
  }

  /**
   * Verifies optional OAuth callback HMAC and exchanges the authorization `code` for a stored token.
   */
  public async handleOAuthCallback(options: {
    shop: string;
    code: string;
    query?: OAuthCallbackQuery;
    expiring?: boolean;
    maxAgeSeconds?: number;
  }): Promise<StoredTokenRecord> {
    if (options.query) {
      if (!this.baseConfig.clientSecret) {
        throw new ShopifyKeyValidationError(
          'clientSecret is required on ShopifyAuthManager to verify OAuth HMAC'
        );
      }
      const valid = verifyOAuthHmac(options.query, this.baseConfig.clientSecret, {
        maxAgeSeconds: options.maxAgeSeconds,
      });
      if (!valid) {
        throw new ShopifyKeyValidationError('Shopify OAuth callback HMAC verification failed');
      }
    }

    return this.forShop(options.shop).exchangeCode(options.code, {
      expiring: options.expiring,
    });
  }

  /**
   * Exchanges an embedded App Bridge session token for a stored Admin API token for the given store.
   */
  public async exchangeSessionToken(
    shop: string,
    sessionToken: string,
    options?: { tokenType?: 'offline' | 'online'; expiring?: boolean }
  ): Promise<StoredTokenRecord> {
    return this.forShop(shop).exchangeSessionToken(sessionToken, options);
  }

  /**
   * Retrieves a valid access token for the specified store.
   */
  public getToken(shop: string, forceRefresh = false): Promise<string> {
    return this.forShop(shop).getToken(forceRefresh);
  }

  /**
   * Executes an authenticated `adminFetch` request for the specified store.
   */
  public adminFetch(shop: string, path: string, init?: RequestInit): Promise<Response> {
    return this.forShop(shop).adminFetch(path, init);
  }

  /**
   * Executes a typed GraphQL Admin API call for the specified store.
   */
  public graphql<TData = Record<string, unknown>>(
    shop: string,
    query: string,
    options?: GraphQLRequestOptions
  ): Promise<GraphQLResponse<TData>> {
    return this.forShop(shop).graphql<TData>(query, options);
  }

  /**
   * Executes a typed REST Admin API call for the specified store.
   */
  public rest<TData = unknown>(
    shop: string,
    path: string,
    options?: RestRequestOptions
  ): Promise<RestResponse<TData>> {
    return this.forShop(shop).rest<TData>(path, options);
  }

  /**
   * Removes cached client and stored token for a store (e.g., on `app/uninstalled` webhook).
   */
  public async removeShop(shop: string): Promise<void> {
    const normalized = normalizeShop(shop);
    const client = this.clients.get(normalized);
    if (client) {
      client.clearCache();
      this.clients.delete(normalized);
    }
    if (this.tokenStorage.delete) {
      await this.tokenStorage.delete(normalized);
    }
  }

  /**
   * Clears in-memory token caches for all pooled shop clients.
   */
  public clearAllCaches(): void {
    for (const client of this.clients.values()) {
      client.clearCache();
    }
  }
}

/**
 * Factory helper to create a multi-store `ShopifyAuthManager`.
 */
export function createShopifyAuthManager(config: ShopifyAuthManagerConfig): ShopifyAuthManager {
  return new ShopifyAuthManager(config);
}
