# @deepstackdevs/shopify-key-auth

> **Zero-runtime-dependency** Shopify Admin API authentication & client toolkit for Node.js (`>= 18`). Supports **Client ID + Client Secret** (no key pair required), **Cross-Organization OAuth & Refresh Token Rotation**, **Token Exchange**, **RS256/ES256 JWT Client Assertions**, **Multi-Store Pooling**, **GraphQL/REST rate-limit retries**, and **HMAC/Session Token verification**.

[![npm version](https://img.shields.io/npm/v/@deepstackdevs/shopify-key-auth.svg)](https://www.npmjs.com/package/@deepstackdevs/shopify-key-auth)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](#features)

---

## Features

- **Zero Runtime Dependencies**: Uses only Node.js built-ins (`node:crypto`, `node:fs`, `node:path`) and native `fetch`.
- **Simple Client Secret Mode**: Set only `SHOPIFY_SHOP`, `SHOPIFY_CLIENT_ID`, and `SHOPIFY_CLIENT_SECRET` in `.env` — no public/private key pair needed for same-organization stores.
- **Cross-Organization Support** (App in Partner Org A installed on Partner Org B's store):
  - **OAuth Authorization Code Flow + Expiring Offline Refresh Tokens (`expiring=1`)**: Build install URLs, verify callback HMACs, exchange codes, and automatically rotate `refresh_token`s.
  - **Embedded App Token Exchange (`token-exchange`)**: Verify App Bridge HS256 session tokens and exchange them for offline/online Admin API tokens across any organization.
  - **Multi-Store `ShopifyAuthManager` & Pluggable `TokenStorage`**: Manage multiple stores with shared memory, Redis, or database token persistence.
- **Asymmetric JWT Assertions (`RS256` & `ES256`)**: Full Dev Dashboard JWK + private key support with automatic key-type detection and built-in CLI keygen.
- **Production GraphQL & REST Clients**:
  - `auth.graphql<T>()`: Typed GraphQL calls with automatic `THROTTLED` query-cost backoff (`extensions.cost.throttleStatus`).
  - `auth.rest<T>()`: Typed REST calls with query serialization, JSON parsing, and `Link` header `pageInfo` pagination extraction.
  - `adminFetch()`: Auto-injects `X-Shopify-Access-Token`, refreshes once on `401`, applies `AbortSignal` timeouts, and retries `429` (`Retry-After`) & transient `502/503/504`.
- **Webhook & OAuth Security**: Timing-safe `verifyOAuthHmac`, `verifyWebhookHmac`, and `verifySessionToken`.

---

## Installation

```bash
npm install @deepstackdevs/shopify-key-auth
```

---

## Choose Your Setup

| Scenario | Credentials Needed | Auth Mode |
|---|---|---|
| **Same-Org Store / Custom App** *(Simplest)* | `SHOPIFY_SHOP`, `SHOPIFY_CLIENT_ID`, `SHOPIFY_CLIENT_SECRET` | `client_secret` (`client_credentials`) |
| **Cross-Org App** *(App in Partner Org A, Store in Org B)* | `clientId`, `clientSecret` + OAuth install (`exchangeCode` / `refresh_token` or `exchangeSessionToken`) | `refresh_token` / `access_token` |
| **Asymmetric Public Key Auth** | `clientId`, `keyId`, `privateKey` (`RS256` / `ES256` JWK) | `client_assertion` (`jwt-bearer`) |

> **Why Shopify requires OAuth / Token Exchange across organizations:** Shopify restricts `grant_type=client_credentials` with `client_secret` to stores owned by the same organization as the app (calling it on another org's store returns `shop_not_permitted`). For apps created in one Partner Org and installed on another Partner Org's store (via Custom Distribution or Public App install), use the OAuth Authorization Code + Refresh Token flow or Embedded Token Exchange included below.

---

## 1. Quick Start — Client ID + Client Secret Only (No Private Key)

Add your **Client ID** and **Client Secret** from **Shopify Dev Dashboard -> App -> Settings -> Credentials** into `.env`:

```env
SHOPIFY_SHOP="your-store.myshopify.com"
SHOPIFY_CLIENT_ID="your_shopify_app_client_id"
SHOPIFY_CLIENT_SECRET="your_shopify_app_client_secret"
SHOPIFY_API_VERSION="2026-10"
```

Query Shopify GraphQL or REST immediately:

```typescript
import { createShopifyAuthFromEnv } from '@deepstackdevs/shopify-key-auth';

const auth = createShopifyAuthFromEnv();

const { data } = await auth.graphql<{ shop: { name: string; myshopifyDomain: string } }>(`
  query {
    shop {
      name
      myshopifyDomain
    }
  }
`);

console.log('Connected to:', data.shop.name);
```

*(Alias `createShopifyKeyAuthFromEnv()` and `createShopifyKeyAuth()` work identically and remain 100% backwards-compatible with v1.)*

---

## 2. Cross-Organization Partner Setup (App in Org A, Store in Org B)

When your app is created in **Partner Org A** and installed on a store in **Partner Org B**, complete the one-time OAuth install (or Token Exchange) using `clientId` + `clientSecret`, and let `ShopifyAuthManager` / `ShopifyKeyAuth` manage token caching and automatic `refresh_token` rotation.

### A. Standalone / Custom Distribution App (Authorization Code + Rotating Refresh Token)

```typescript
import {
  createShopifyAuthManager,
  verifyOAuthHmac,
  type TokenStorage,
  type StoredTokenRecord,
} from '@deepstackdevs/shopify-key-auth';

// Plug in Redis, Postgres, Prisma, etc. (or omit to use built-in MemoryTokenStorage)
const dbTokenStorage: TokenStorage = {
  async get(shop) {
    return await db.shopifyTokens.findUnique({ where: { shop } });
  },
  async set(shop, token: StoredTokenRecord) {
    await db.shopifyTokens.upsert({
      where: { shop },
      create: { shop, ...token },
      update: token,
    });
  },
  async delete(shop) {
    await db.shopifyTokens.delete({ where: { shop } });
  },
};

const shopify = createShopifyAuthManager({
  clientId: process.env.SHOPIFY_CLIENT_ID!,
  clientSecret: process.env.SHOPIFY_CLIENT_SECRET!,
  apiVersion: process.env.SHOPIFY_API_VERSION,
  tokenStorage: dbTokenStorage,
});

// 1. Redirect merchant on Partner Org B's store to install your app:
const installUrl = shopify.getAuthorizationUrl('partner-b-store.myshopify.com', {
  redirectUri: 'https://your-app.example.com/auth/callback',
  scopes: ['read_products', 'write_orders'],
  state: 'random-csrf-state',
});

// 2. In GET /auth/callback — verify HMAC, exchange code for 1h token + 90d refresh_token:
const tokenRecord = await shopify.handleOAuthCallback({
  shop: String(req.query.shop),
  code: String(req.query.code),
  query: req.query, // automatically verifies HMAC using clientSecret
  expiring: true,   // default: true (requests expiring=1 + rotating refresh_token)
});

// 3. In any later API route or background cron job:
// Automatically reads tokenStorage, rotates refresh_token before expiry or on 401, and persists!
const { data } = await shopify.graphql('partner-b-store.myshopify.com', `
  query {
    products(first: 10) {
      nodes { id title }
    }
  }
`);
```

### B. Single-Store Cross-Org Cron / Script with `SHOPIFY_REFRESH_TOKEN`

If you already obtained a `refresh_token` (or static offline `access_token`) during installation:

```env
SHOPIFY_SHOP="partner-b-store.myshopify.com"
SHOPIFY_CLIENT_ID="your_client_id"
SHOPIFY_CLIENT_SECRET="your_client_secret"
SHOPIFY_REFRESH_TOKEN="shprt_..."
```

```typescript
import { createShopifyAuthFromEnv } from '@deepstackdevs/shopify-key-auth';

const auth = createShopifyAuthFromEnv({
  onTokenRefresh: async (record) => {
    // Persist updated record.refreshToken if rotated
  },
});

const { data } = await auth.graphql('{ shop { name } }');
```

### C. Embedded App Token Exchange (App Bridge Session Token)

```typescript
import {
  createShopifyAuthManagerFromEnv,
  verifySessionToken,
} from '@deepstackdevs/shopify-key-auth';

const shopify = createShopifyAuthManagerFromEnv({ tokenStorage: dbTokenStorage });

// 1. Verify incoming Bearer session token from Shopify App Bridge
const payload = verifySessionToken(sessionToken, process.env.SHOPIFY_CLIENT_SECRET!, {
  clientId: process.env.SHOPIFY_CLIENT_ID!,
});

// 2. Exchange for an offline Admin API token (works across any Shopify organization)
await shopify.exchangeSessionToken(payload.dest, sessionToken, {
  tokenType: 'offline',
  expiring: true,
});
```

---

## 3. GraphQL, REST, and Raw `adminFetch`

### Typed GraphQL Queries (with Automatic `THROTTLED` Retry)

```typescript
const { data, extensions } = await auth.graphql<{
  orders: { nodes: Array<{ id: string; name: string }> };
}>(
  `
    query getOrders($first: Int!) {
      orders(first: $first) {
        nodes { id name }
      }
    }
  `,
  { variables: { first: 20 } }
);
```

### Typed REST Requests (with `Link` Pagination & `429` Retry)

```typescript
const firstPage = await auth.rest<{ products: Array<{ id: number; title: string }> }>(
  '/products.json',
  { query: { limit: 50, status: 'active' } }
);

if (firstPage.pageInfo?.nextPageInfo) {
  const nextPage = await auth.rest('/products.json', {
    query: { limit: 50, page_info: firstPage.pageInfo.nextPageInfo },
  });
}
```

### Low-level `adminFetch`

```typescript
const response = await auth.adminFetch('/products.json?limit=5');
const { products } = await response.json();
```

---

## 4. Webhook Verification & OAuth HMAC Helpers

```typescript
import { verifyWebhookHmac, verifyOAuthHmac } from '@deepstackdevs/shopify-key-auth';

// Verify webhook (pass raw unparsed request body Buffer/string)
const isValidWebhook = verifyWebhookHmac(
  rawBodyBuffer,
  req.headers['x-shopify-hmac-sha256'],
  process.env.SHOPIFY_CLIENT_SECRET!
);

// Verify OAuth callback query params
const isValidInstall = verifyOAuthHmac(req.query, process.env.SHOPIFY_CLIENT_SECRET!, {
  maxAgeSeconds: 300,
});
```

---

## 5. Optional: Asymmetric Key-Pair JWT Assertions (`RS256` & `ES256`)

If you prefer asymmetric JWT assertions over storing a `clientSecret`:

```bash
# Generate RSA (RS256) or EC P-256 (ES256) key pair & JWK
npx @deepstackdevs/shopify-key-auth keygen
npx @deepstackdevs/shopify-key-auth keygen --alg es256 --kid my-ec-key
```

```env
SHOPIFY_SHOP="your-store.myshopify.com"
SHOPIFY_CLIENT_ID="your_client_id"
SHOPIFY_KEY_ID="key-1234abcd"
SHOPIFY_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
```

```typescript
const auth = createShopifyKeyAuthFromEnv(); // Automatically detects RS256 or ES256
const token = await auth.getToken();
```

---

## CLI Reference

```bash
npx @deepstackdevs/shopify-key-auth <command> [options]
```

- `env`: Print `.env` setup templates for Client Secret, Cross-Org Refresh Token, and Key-Pair setups.
- `keygen [--alg rs256|es256] [--kid <id>] [--save]`: Generate a key pair formatted as Shopify JWK JSON, SPKI PEM, and single-line `.env` private key.
- `pem-to-jwk <file-or-string> [--kid <id>]`: Convert an existing RSA or EC P-256 public key PEM into Shopify JWK JSON.

---

## Configuration & Environment Variables

| Option | Env Variable (`Aliases`) | Default | Description |
|---|---|---|---|
| `shop` | `SHOPIFY_SHOP` (`SHOPIFY_SHOP_DOMAIN`, `SHOPIFY_STORE_DOMAIN`, `SHOPIFY_STORE`, `SHOPIFY_DOMAIN`) | — | Store domain, handle, or `admin.shopify.com/store/...` URL |
| `clientId` | `SHOPIFY_CLIENT_ID` (`SHOPIFY_API_KEY`) | — | App Client ID |
| `clientSecret` | `SHOPIFY_CLIENT_SECRET` (`SHOPIFY_API_SECRET`, `SHOPIFY_SECRET`) | — | App Client Secret |
| `keyId` | `SHOPIFY_KEY_ID` (`SHOPIFY_KID`, `SHOPIFY_PUBLIC_KEY_ID`) | — | Public JWK `kid` (for JWT assertion mode) |
| `privateKey` | `SHOPIFY_PRIVATE_KEY` (`SHOPIFY_APP_PRIVATE_KEY`) | — | RSA/EC PEM private key (for JWT assertion mode) |
| `refreshToken` | `SHOPIFY_REFRESH_TOKEN` | — | OAuth `refresh_token` (for cross-org expiring tokens) |
| `accessToken` | `SHOPIFY_ACCESS_TOKEN` (`SHOPIFY_ADMIN_ACCESS_TOKEN`) | — | Pre-obtained offline/admin token |
| `authMethod` | `SHOPIFY_AUTH_METHOD` | `'auto'` | `'auto' \| 'client_secret' \| 'client_assertion' \| 'refresh_token' \| 'access_token'` |
| `apiVersion` | `SHOPIFY_API_VERSION` (`SHOPIFY_ADMIN_API_VERSION`) | `'2026-10'` | Shopify Admin API version |
| `refreshBufferSeconds` | `SHOPIFY_REFRESH_BUFFER_SECONDS` | `300` | Refresh window before expiry (seconds) |
| `timeoutMs` | `SHOPIFY_TIMEOUT_MS` | `30000` | Request timeout in ms (`0` disables) |

---

## Testing

```bash
npm run typecheck
npm run build
npm test
```

---

## License

[MIT](LICENSE) © [DeepStack Devs](https://github.com/deepstackdevs)
