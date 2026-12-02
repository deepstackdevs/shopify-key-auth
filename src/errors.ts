import type { ShopifyGraphQLErrorItem, ShopifyGraphQLExtensions } from './types.js';

/**
 * Error thrown when Shopify OAuth authentication or token exchange fails.
 */
export class ShopifyAuthError extends Error {
  public readonly status?: number;
  public readonly statusText?: string;
  public readonly code?: string;
  public readonly responseBody?: unknown;

  constructor(
    message: string,
    options?: {
      status?: number;
      statusText?: string;
      code?: string;
      responseBody?: unknown;
    }
  ) {
    super(message);
    this.name = 'ShopifyAuthError';
    this.status = options?.status;
    this.statusText = options?.statusText;
    this.code = options?.code;
    this.responseBody = options?.responseBody;
    Object.setPrototypeOf(this, ShopifyAuthError.prototype);
  }
}

/**
 * Error thrown when configuration parameters are invalid or missing.
 */
export class ShopifyKeyValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ShopifyKeyValidationError';
    Object.setPrototypeOf(this, ShopifyKeyValidationError.prototype);
  }
}

/**
 * Error thrown when a Shopify REST or HTTP Admin API request fails with a non-OK status.
 */
export class ShopifyApiError extends Error {
  public readonly status: number;
  public readonly statusText: string;
  public readonly responseBody?: unknown;
  public readonly headers?: Headers;

  constructor(
    message: string,
    options: {
      status: number;
      statusText: string;
      responseBody?: unknown;
      headers?: Headers;
    }
  ) {
    super(message);
    this.name = 'ShopifyApiError';
    this.status = options.status;
    this.statusText = options.statusText;
    this.responseBody = options.responseBody;
    this.headers = options.headers;
    Object.setPrototypeOf(this, ShopifyApiError.prototype);
  }
}

/**
 * Error thrown when a Shopify GraphQL Admin API call returns top-level `errors`.
 */
export class ShopifyGraphQLError extends Error {
  public readonly errors: ShopifyGraphQLErrorItem[];
  public readonly extensions?: ShopifyGraphQLExtensions;
  public readonly data?: unknown;
  public readonly status: number;

  constructor(
    message: string,
    options: {
      errors: ShopifyGraphQLErrorItem[];
      extensions?: ShopifyGraphQLExtensions;
      data?: unknown;
      status?: number;
    }
  ) {
    super(message);
    this.name = 'ShopifyGraphQLError';
    this.errors = options.errors;
    this.extensions = options.extensions;
    this.data = options.data;
    this.status = options.status ?? 200;
    Object.setPrototypeOf(this, ShopifyGraphQLError.prototype);
  }
}
