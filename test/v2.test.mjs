import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import {
  ShopifyAuth,
  ShopifyAuthError,
  ShopifyGraphQLError,
  ShopifyApiError,
  ShopifyAuthManager,
  MemoryTokenStorage,
  createShopifyAuth,
  createShopifyAuthFromEnv,
  createShopifyAuthManager,
  createShopifyAuthManagerFromEnv,
  buildAuthorizationUrl,
  verifyOAuthHmac,
  verifyWebhookHmac,
  verifySessionToken,
  verifyClientAssertionJwt,
  publicKeyToJwk,
  base64UrlEncode,
  normalizeShop,
} from '../dist/index.js';

function signHs256Jwt(payload, secret) {
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(JSON.stringify(payload));
  const sig = createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

describe('v2 Client Secret Mode (No Private Key Required)', () => {
  it('exchanges client_id + client_secret for access token and caches it', async () => {
    let tokenCalls = 0;
    let capturedParams = null;

    const mockFetch = async (url, init) => {
      if (String(url).includes('/oauth/access_token')) {
        tokenCalls++;
        capturedParams = new URLSearchParams(init.body);
        return new Response(
          JSON.stringify({
            access_token: 'shpca_secret_mode_token',
            expires_in: 86400,
            scope: 'read_products,write_orders',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      return new Response(
        JSON.stringify({ data: { shop: { name: 'Secret Store' } } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const auth = createShopifyAuth({
      shop: 'https://admin.shopify.com/store/secret-store',
      clientId: 'client_123',
      clientSecret: 'shpss_secret_456',
      fetch: mockFetch,
    });

    assert.equal(auth instanceof ShopifyAuth, true);
    assert.equal(auth.shop, 'secret-store.myshopify.com');
    assert.equal(auth.authMethod, 'client_secret');

    const token = await auth.getToken();
    assert.equal(token, 'shpca_secret_mode_token');
    assert.equal(tokenCalls, 1);
    assert.equal(capturedParams.get('grant_type'), 'client_credentials');
    assert.equal(capturedParams.get('client_id'), 'client_123');
    assert.equal(capturedParams.get('client_secret'), 'shpss_secret_456');
    assert.equal(capturedParams.get('client_assertion'), null);

    const { data } = await auth.graphql('{ shop { name } }');
    assert.equal(data.shop.name, 'Secret Store');
    assert.equal(tokenCalls, 1, 'Subsequent GraphQL query must reuse cached token');
  });

  it('supports createShopifyAuthFromEnv using only SHOPIFY_SHOP, SHOPIFY_CLIENT_ID, SHOPIFY_CLIENT_SECRET', async () => {
    const auth = createShopifyAuthFromEnv({
      env: {
        SHOPIFY_SHOP: 'org-store.myshopify.com',
        SHOPIFY_CLIENT_ID: 'env_cid',
        SHOPIFY_CLIENT_SECRET: 'env_csec',
        SHOPIFY_API_VERSION: '2026-10',
      },
      fetch: async () =>
        new Response(
          JSON.stringify({ access_token: 'shpca_env_token', expires_in: 86400 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        ),
    });

    assert.equal(auth.authMethod, 'client_secret');
    assert.equal(await auth.getToken(), 'shpca_env_token');
  });

  it('throws actionable error guidance when Shopify returns shop_not_permitted for cross-org store', async () => {
    const auth = createShopifyAuth({
      shop: 'external-org-store.myshopify.com',
      clientId: 'cid',
      clientSecret: 'csec',
      fetch: async () =>
        new Response(
          JSON.stringify({
            error: 'shop_not_permitted',
            error_description: 'Client credentials cannot be performed on this shop.',
          }),
          { status: 400, statusText: 'Bad Request', headers: { 'Content-Type': 'application/json' } }
        ),
    });

    await assert.rejects(
      () => auth.getToken(),
      (err) => {
        assert.ok(err instanceof ShopifyAuthError);
        assert.equal(err.code, 'shop_not_permitted');
        assert.match(err.message, /different Shopify organization/i);
        assert.match(err.message, /exchangeCodeForToken/);
        return true;
      }
    );
  });
});

describe('v2 Cross-Org OAuth, Refresh Token Rotation, Token Exchange & HMAC', () => {
  it('builds authorization URL and verifies OAuth callback HMAC safely', () => {
    const url = buildAuthorizationUrl({
      shop: 'other-org-store',
      clientId: 'app_cid_123',
      redirectUri: 'https://myapp.example.com/auth/callback',
      scopes: ['read_products', 'write_orders'],
      state: 'nonce-xyz',
    });

    const parsed = new URL(url);
    assert.equal(parsed.origin, 'https://other-org-store.myshopify.com');
    assert.equal(parsed.pathname, '/admin/oauth/authorize');
    assert.equal(parsed.searchParams.get('client_id'), 'app_cid_123');
    assert.equal(parsed.searchParams.get('scope'), 'read_products,write_orders');
    assert.equal(parsed.searchParams.get('redirect_uri'), 'https://myapp.example.com/auth/callback');
    assert.equal(parsed.searchParams.get('state'), 'nonce-xyz');

    const secret = 'shpss_my_app_secret';
    const nowSec = String(Math.floor(Date.now() / 1000));
    const params = {
      code: 'auth_code_999',
      shop: 'other-org-store.myshopify.com',
      state: 'nonce-xyz',
      timestamp: nowSec,
    };

    const canonical = Object.entries(params)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${k}=${v}`)
      .join('&');
    const hmac = createHmac('sha256', secret).update(canonical).digest('hex');

    assert.equal(verifyOAuthHmac({ ...params, hmac }, secret, { maxAgeSeconds: 60 }), true);
    assert.equal(
      verifyOAuthHmac({ ...params, shop: 'tampered.myshopify.com', hmac }, secret),
      false
    );
    assert.equal(verifyOAuthHmac({ ...params, hmac: 'invalid' }, secret), false);
    assert.equal(
      verifyOAuthHmac(
        { ...params, timestamp: String(Number(nowSec) - 3600), hmac },
        secret,
        { maxAgeSeconds: 60 }
      ),
      false
    );
  });

  it('verifies Shopify Webhook X-Shopify-Hmac-Sha256 header', () => {
    const secret = 'shpss_webhook_secret';
    const rawBody = Buffer.from(JSON.stringify({ id: 123, title: 'Test Order' }), 'utf8');
    const validHmac = createHmac('sha256', secret).update(rawBody).digest('base64');

    assert.equal(verifyWebhookHmac(rawBody, validHmac, secret), true);
    assert.equal(verifyWebhookHmac('{"id": 124}', validHmac, secret), false);
    assert.equal(verifyWebhookHmac(rawBody, 'wrong-hmac', secret), false);
  });

  it('exchanges OAuth code for expiring offline token + refresh_token and rotates refresh_token automatically', async () => {
    let exchangeCallCount = 0;
    let refreshCallCount = 0;
    const callbackRecords = [];
    const storage = new MemoryTokenStorage();

    const mockFetch = async (url, init) => {
      const urlStr = String(url);
      if (urlStr.includes('/oauth/access_token')) {
        const body = new URLSearchParams(init.body);
        if (body.get('grant_type') === 'refresh_token') {
          refreshCallCount++;
          assert.equal(body.get('refresh_token'), 'shprt_initial_refresh');
          return new Response(
            JSON.stringify({
              access_token: 'shpca_rotated_access',
              expires_in: 3600,
              refresh_token: 'shprt_rotated_refresh_2',
              refresh_token_expires_in: 7776000,
              scope: 'read_products',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        exchangeCallCount++;
        assert.equal(body.get('code'), 'oauth_code_1');
        assert.equal(body.get('expiring'), '1');
        return new Response(
          JSON.stringify({
            access_token: 'shpca_initial_access',
            expires_in: 1, // Already inside 300s refresh buffer!
            refresh_token: 'shprt_initial_refresh',
            refresh_token_expires_in: 7776000,
            scope: 'read_products',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      const authHeader = new Headers(init?.headers).get('X-Shopify-Access-Token');
      assert.equal(authHeader, 'shpca_rotated_access');
      return new Response(JSON.stringify({ data: { shop: { id: 'gid://shopify/Shop/1' } } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const manager = createShopifyAuthManager({
      clientId: 'cid_cross_org',
      clientSecret: 'csec_cross_org',
      refreshBufferSeconds: 300,
      tokenStorage: storage,
      onTokenRefresh: (record, shop) => {
        callbackRecords.push({ shop, record });
      },
      fetch: mockFetch,
    });

    const authParams = {
      code: 'oauth_code_1',
      shop: 'external-org.myshopify.com',
      timestamp: String(Math.floor(Date.now() / 1000)),
    };
    const hmac = createHmac('sha256', 'csec_cross_org')
      .update(`code=${authParams.code}&shop=${authParams.shop}&timestamp=${authParams.timestamp}`)
      .digest('hex');

    const installedRecord = await manager.handleOAuthCallback({
      shop: 'external-org.myshopify.com',
      code: 'oauth_code_1',
      query: { ...authParams, hmac },
    });

    assert.equal(exchangeCallCount, 1);
    assert.equal(installedRecord.accessToken, 'shpca_initial_access');
    assert.equal(installedRecord.refreshToken, 'shprt_initial_refresh');

    // Now run GraphQL query: since expires_in was 1s (< 300s buffer), it automatically refreshes!
    const { data } = await manager.graphql('external-org.myshopify.com', '{ shop { id } }');
    assert.equal(data.shop.id, 'gid://shopify/Shop/1');
    assert.equal(refreshCallCount, 1);
    assert.equal(callbackRecords.length, 2);

    const persisted = storage.get('external-org.myshopify.com');
    assert.equal(persisted.accessToken, 'shpca_rotated_access');
    assert.equal(persisted.refreshToken, 'shprt_rotated_refresh_2');

    await manager.removeShop('external-org.myshopify.com');
    assert.equal(storage.get('external-org.myshopify.com'), null);
  });

  it('verifies App Bridge HS256 session tokens and exchanges them via token-exchange grant', async () => {
    const clientId = 'cid_embedded';
    const clientSecret = 'shpss_embedded_secret';
    const shop = 'embedded-store.myshopify.com';
    const now = Math.floor(Date.now() / 1000);

    const sessionJwt = signHs256Jwt(
      {
        iss: `https://${shop}/admin`,
        dest: `https://${shop}`,
        aud: clientId,
        sub: '42',
        exp: now + 60,
        nbf: now - 5,
        iat: now,
        jti: 'sess-123',
      },
      clientSecret
    );

    const verified = verifySessionToken(sessionJwt, clientSecret, { clientId, shop });
    assert.equal(verified.sub, '42');
    assert.equal(normalizeShop(verified.dest), shop);

    assert.throws(
      () => verifySessionToken(sessionJwt, 'wrong_secret'),
      /signature verification failed/
    );
    assert.throws(
      () => verifySessionToken(sessionJwt, clientSecret, { clientId: 'other_cid' }),
      /audience mismatch/
    );

    let capturedBody = null;
    const auth = createShopifyAuth({
      shop,
      clientId,
      clientSecret,
      fetch: async (_url, init) => {
        capturedBody = new URLSearchParams(init.body);
        return new Response(
          JSON.stringify({
            access_token: 'shpca_exchanged_offline',
            expires_in: 3600,
            refresh_token: 'shprt_exchanged_refresh',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
    });

    const record = await auth.exchangeSessionToken(sessionJwt, { expiring: true });
    assert.equal(
      capturedBody.get('grant_type'),
      'urn:ietf:params:oauth:grant-type:token-exchange'
    );
    assert.equal(
      capturedBody.get('subject_token_type'),
      'urn:ietf:params:oauth:token-type:id-token'
    );
    assert.equal(
      capturedBody.get('requested_token_type'),
      'urn:shopify:params:oauth:token-type:offline-access-token'
    );
    assert.equal(capturedBody.get('expiring'), '1');
    assert.equal(record.accessToken, 'shpca_exchanged_offline');
  });

  it('supports createShopifyAuthManagerFromEnv', () => {
    const manager = createShopifyAuthManagerFromEnv({
      env: {
        SHOPIFY_CLIENT_ID: 'mgr_cid',
        SHOPIFY_CLIENT_SECRET: 'mgr_csec',
        SHOPIFY_API_VERSION: '2026-10',
      },
    });
    assert.ok(manager instanceof ShopifyAuthManager);
    const client = manager.forShop('alpha-store');
    assert.equal(client.shop, 'alpha-store.myshopify.com');
    assert.equal(client.authMethod, 'client_secret');
  });
});

describe('v2 ES256 Client Assertions, GraphQL Throttling & REST Pagination', () => {
  it('auto-detects EC P-256 keys, exports EC JWK, and verifies ES256 client assertion JWT', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const jwk = publicKeyToJwk(publicKey, { kid: 'ec-key-1' });
    assert.equal(jwk.kty, 'EC');
    assert.equal(jwk.crv, 'P-256');
    assert.equal(jwk.alg, 'ES256');
    assert.equal(jwk.kid, 'ec-key-1');

    const auth = createShopifyAuth({
      shop: 'ec-store.myshopify.com',
      clientId: 'ec_cid',
      keyId: 'ec-key-1',
      privateKey,
    });

    assert.equal(auth.jwtAlgorithm, 'ES256');
    const jwt = auth.createJwtAssertion();
    const { valid, header, payload } = verifyClientAssertionJwt(jwt, publicKey);
    assert.equal(valid, true);
    assert.equal(header.alg, 'ES256');
    assert.equal(payload.aud, 'https://ec-store.myshopify.com/admin/oauth/access_token');
  });

  it('graphql() automatically retries on THROTTLED cost errors and throws ShopifyGraphQLError on query errors', async () => {
    let gqlCalls = 0;

    const auth = createShopifyAuth({
      shop: 'gql-store.myshopify.com',
      accessToken: 'shpat_static_offline',
      fetch: async () => {
        gqlCalls++;
        if (gqlCalls === 1) {
          return new Response(
            JSON.stringify({
              errors: [{ message: 'Throttled', extensions: { code: 'THROTTLED' } }],
              extensions: {
                cost: {
                  requestedQueryCost: 55,
                  throttleStatus: {
                    maximumAvailable: 1000,
                    currentlyAvailable: 50,
                    restoreRate: 500, // 5 / 500 = 0.01s -> clamped to 100ms
                  },
                },
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }

        return new Response(
          JSON.stringify({
            data: { products: { edges: [] } },
            extensions: { cost: { actualQueryCost: 10 } },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
    });

    const result = await auth.graphql('{ products(first: 1) { edges { node { id } } } }');
    assert.equal(gqlCalls, 2);
    assert.deepEqual(result.data, { products: { edges: [] } });

    const errorAuth = createShopifyAuth({
      shop: 'gql-store.myshopify.com',
      accessToken: 'shpat_static_offline',
      fetch: async () =>
        new Response(
          JSON.stringify({ errors: [{ message: "Field 'nope' doesn't exist" }] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        ),
    });

    await assert.rejects(
      () => errorAuth.graphql('{ nope }'),
      (err) => {
        assert.ok(err instanceof ShopifyGraphQLError);
        assert.match(err.message, /Field 'nope' doesn't exist/);
        return true;
      }
    );
  });

  it('rest() retries 429 rate limits, encodes query params, parses JSON and Link pageInfo', async () => {
    let restCalls = 0;
    let capturedUrl = '';

    const auth = createShopifyAuth({
      shop: 'rest-store.myshopify.com',
      accessToken: 'shpat_static_offline',
      retry: { maxRetries: 2, baseDelayMs: 10, maxDelayMs: 50 },
      fetch: async (url) => {
        restCalls++;
        capturedUrl = String(url);
        if (restCalls === 1) {
          return new Response(JSON.stringify({ errors: 'Rate limited' }), {
            status: 429,
            headers: { 'Retry-After': '0.01', 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ products: [{ id: 1 }] }), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            Link: '<https://rest-store.myshopify.com/admin/api/2026-10/products.json?limit=1&page_info=next_cursor_abc>; rel="next", <https://rest-store.myshopify.com/admin/api/2026-10/products.json?limit=1&page_info=prev_cursor_xyz>; rel="previous"',
          },
        });
      },
    });

    const res = await auth.rest('/products.json', { query: { limit: 1, status: 'active' } });
    assert.equal(restCalls, 2);
    assert.equal(
      capturedUrl,
      'https://rest-store.myshopify.com/admin/api/2026-10/products.json?limit=1&status=active'
    );
    assert.deepEqual(res.data, { products: [{ id: 1 }] });
    assert.equal(res.pageInfo.nextPageInfo, 'next_cursor_abc');
    assert.equal(res.pageInfo.prevPageInfo, 'prev_cursor_xyz');

    const failAuth = createShopifyAuth({
      shop: 'rest-store.myshopify.com',
      accessToken: 'shpat_static_offline',
      retry: false,
      fetch: async () =>
        new Response(JSON.stringify({ errors: 'Not Found' }), {
          status: 404,
          statusText: 'Not Found',
          headers: { 'Content-Type': 'application/json' },
        }),
    });

    await assert.rejects(
      () => failAuth.rest('/missing.json'),
      (err) => {
        assert.ok(err instanceof ShopifyApiError);
        assert.equal(err.status, 404);
        return true;
      }
    );
  });
});
