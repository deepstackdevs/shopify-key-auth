import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import {
  ShopifyKeyAuth,
  createShopifyKeyAuth,
  createShopifyKeyAuthFromEnv,
  ShopifyAuthError,
  ShopifyKeyValidationError,
  normalizeShop,
  normalizeApiVersion,
  normalizePrivateKey,
  stripWrappingQuotes,
  publicKeyToJwk,
  verifyRs256Jwt,
} from '../dist/index.js';

describe('ShopifyKeyAuth Core & Authentication Flow', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const testConfig = {
    shop: 'https://test-store.myshopify.com/',
    clientId: 'test-client-id-987',
    keyId: 'test-key-id-abc',
    privateKey: privateKey.replace(/\n/g, '\\n'), // test unescaping of single-line secret
    refreshBufferSeconds: 300,
    apiVersion: '2026-10',
  };

  it('normalizes shop domain correctly', () => {
    assert.equal(normalizeShop('https://my-store.myshopify.com/'), 'my-store.myshopify.com');
    assert.equal(normalizeShop('http://my-store.myshopify.com'), 'my-store.myshopify.com');
    assert.equal(normalizeShop('my-store.myshopify.com/'), 'my-store.myshopify.com');
    assert.equal(normalizeShop('my-store'), 'my-store.myshopify.com');
    assert.equal(normalizeShop('  my-store.myshopify.com  '), 'my-store.myshopify.com');
  });

  it('normalizes single-line and quoted private keys', () => {
    const escaped = privateKey.replace(/\n/g, '\\n');
    const quoted = `"${escaped}"`;
    const normalized = normalizePrivateKey(quoted);
    assert.equal(normalized.trim(), privateKey.trim());

    // Space-collapsed PEM body should also be repaired into valid 64-char PEM lines
    const spaced = privateKey.replace(/\n/g, ' ').trim();
    const normalizedSpaced = normalizePrivateKey(spaced);
    assert.equal(normalizedSpaced.trim(), privateKey.trim());
  });

  it('normalizes shop domains and API versions with wrapping quotes or prefixes', () => {
    assert.equal(stripWrappingQuotes('  "hello"  '), 'hello');
    assert.equal(normalizeShop('"https://quoted-store.myshopify.com/"'), 'quoted-store.myshopify.com');
    assert.equal(normalizeApiVersion(undefined), '2026-10');
    assert.equal(normalizeApiVersion('  "2026-10"  '), '2026-10');
    assert.equal(normalizeApiVersion('v2025-10'), '2025-10');
    assert.equal(normalizeApiVersion('/2026-01/'), '2026-01');
  });

  it('converts public key PEM and raw base64 to JWK format for Shopify Dashboard', () => {
    const jwk = publicKeyToJwk(publicKey, { kid: 'custom-kid' });
    assert.equal(jwk.kty, 'RSA');
    assert.equal(typeof jwk.n, 'string');
    assert.equal(jwk.e, 'AQAB');
    assert.equal(jwk.alg, 'RS256');
    assert.equal(jwk.use, 'sig');
    assert.equal(jwk.kid, 'custom-kid');

    // Test raw base64 without PEM headers
    const rawB64 = publicKey
      .replace(/-----BEGIN PUBLIC KEY-----/g, '')
      .replace(/-----END PUBLIC KEY-----/g, '')
      .replace(/\s+/g, '');
    const jwkFromB64 = publicKeyToJwk(rawB64);
    assert.equal(jwkFromB64.kty, 'RSA');
    assert.equal(jwkFromB64.n, jwk.n);
    assert.equal(jwkFromB64.e, jwk.e);
  });

  it('picks up apiVersion from config or process.env.SHOPIFY_API_VERSION', () => {
    // Explicit in config
    const auth1 = new ShopifyKeyAuth({ ...testConfig, apiVersion: '2025-01' });
    assert.equal(auth1.apiVersion, '2025-01');

    // From environment variable
    const originalEnv = process.env.SHOPIFY_API_VERSION;
    try {
      process.env.SHOPIFY_API_VERSION = '2025-07';
      const auth2 = new ShopifyKeyAuth({
        shop: testConfig.shop,
        clientId: testConfig.clientId,
        keyId: testConfig.keyId,
        privateKey: testConfig.privateKey,
      });
      assert.equal(auth2.apiVersion, '2025-07');
    } finally {
      if (originalEnv !== undefined) {
        process.env.SHOPIFY_API_VERSION = originalEnv;
      } else {
        delete process.env.SHOPIFY_API_VERSION;
      }
    }
  });

  it('validates required configuration properties', () => {
    assert.throws(
      () => new ShopifyKeyAuth(null),
      /Configuration object is required/
    );
    assert.throws(
      () => new ShopifyKeyAuth({ ...testConfig, clientId: '' }),
      /clientId is required/
    );
    assert.throws(
      () => new ShopifyKeyAuth({ ...testConfig, keyId: '' }),
      /keyId is required/
    );
    assert.throws(
      () => new ShopifyKeyAuth({ ...testConfig, privateKey: '' }),
      /privateKey is required/
    );
    assert.throws(
      () => new ShopifyKeyAuth({ ...testConfig, privateKey: 'invalid-pem' }),
      /missing PEM header or footer/
    );
  });

  it('creates valid RS256 JWT assertion using class method', () => {
    const auth = new ShopifyKeyAuth(testConfig);
    const jwt = auth.createJwtAssertion();

    assert.equal(typeof jwt, 'string');
    const { valid, header, payload } = verifyRs256Jwt(jwt, publicKey);

    assert.equal(valid, true);
    assert.equal(header.kid, testConfig.keyId);
    assert.equal(payload.iss, testConfig.clientId);
    assert.equal(payload.sub, testConfig.clientId);
    assert.equal(payload.aud, 'https://test-store.myshopify.com/admin/oauth/access_token');
    assert.ok(payload.jti, 'JWT should contain a unique jti identifier');
    assert.equal(payload.exp - payload.iat, 60);
  });

  it('exchanges client assertion for access token and caches it', async () => {
    let fetchCount = 0;
    let requestUrl = '';
    let requestOptions = null;

    const mockFetch = async (url, options) => {
      fetchCount++;
      requestUrl = String(url);
      requestOptions = options;

      return new Response(
        JSON.stringify({
          access_token: 'shpat_initial_token_123',
          expires_in: 86400,
          scope: 'read_products,write_orders',
        }),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      fetch: mockFetch,
    });

    // First call: triggers OAuth token exchange
    const token1 = await auth.getToken();
    assert.equal(token1, 'shpat_initial_token_123');
    assert.equal(fetchCount, 1);
    assert.equal(requestUrl, 'https://test-store.myshopify.com/admin/oauth/access_token');
    assert.equal(requestOptions.method, 'POST');

    const params = new URLSearchParams(requestOptions.body);
    assert.equal(params.get('grant_type'), 'client_credentials');
    assert.equal(params.get('client_id'), testConfig.clientId);
    assert.equal(
      params.get('client_assertion_type'),
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    );
    assert.ok(params.get('client_assertion'));

    // Second call: should serve from cache without invoking fetch
    const token2 = await auth.getToken();
    assert.equal(token2, 'shpat_initial_token_123');
    assert.equal(fetchCount, 1, 'Subsequent call must use in-memory cached token');
  });

  it('refreshes token when forceRefresh is true or clearCache is invoked', async () => {
    let fetchCount = 0;

    const mockFetch = async () => {
      fetchCount++;
      return new Response(
        JSON.stringify({
          access_token: `shpat_token_run_${fetchCount}`,
          expires_in: 86400,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      fetch: mockFetch,
    });

    const token1 = await auth.getToken();
    assert.equal(token1, 'shpat_token_run_1');
    assert.equal(fetchCount, 1);

    // Force refresh bypasses cache
    const token2 = await auth.getToken(true);
    assert.equal(token2, 'shpat_token_run_2');
    assert.equal(fetchCount, 2);

    // clearCache clears cache
    auth.clearCache();
    const token3 = await auth.getToken();
    assert.equal(token3, 'shpat_token_run_3');
    assert.equal(fetchCount, 3);
  });

  it('automatically refreshes token when within refreshBufferSeconds', async () => {
    let fetchCount = 0;

    // Simulate token with short 10s lifetime, buffer is 300s -> immediately within buffer
    const mockFetch = async () => {
      fetchCount++;
      return new Response(
        JSON.stringify({
          access_token: `shpat_buffered_token_${fetchCount}`,
          expires_in: 10, // Expires in 10s, but buffer is 300s
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      refreshBufferSeconds: 300,
      fetch: mockFetch,
    });

    const token1 = await auth.getToken();
    assert.equal(token1, 'shpat_buffered_token_1');
    assert.equal(fetchCount, 1);

    // Since token expires in 10s and buffer is 300s, isTokenExpired() is true immediately
    assert.equal(auth.isTokenExpired(), true);

    const token2 = await auth.getToken();
    assert.equal(token2, 'shpat_buffered_token_2');
    assert.equal(fetchCount, 2, 'Token within refresh buffer must trigger automated refresh');
  });

  it('deduplicates concurrent getToken calls with inflightPromise lock', async () => {
    let fetchCount = 0;

    const mockFetch = async () => {
      fetchCount++;
      // Add small artificial delay to ensure parallel calls overlap
      await new Promise((r) => setTimeout(r, 25));
      return new Response(
        JSON.stringify({
          access_token: 'shpat_concurrent_deduped_token',
          expires_in: 86400,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      fetch: mockFetch,
    });

    // Launch 15 concurrent calls simultaneously
    const results = await Promise.all([
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
      auth.getToken(),
    ]);

    assert.equal(fetchCount, 1, 'Exactly one OAuth token exchange should happen despite concurrent calls');
    for (const res of results) {
      assert.equal(res, 'shpat_concurrent_deduped_token');
    }
  });

  it('adminFetch auto-injects X-Shopify-Access-Token and resolves endpoints', async () => {
    const requestedUrls = [];
    const requestedHeaders = [];

    const mockFetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes('/oauth/access_token')) {
        return new Response(
          JSON.stringify({ access_token: 'shpat_fetch_test_token', expires_in: 86400 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      requestedUrls.push(urlStr);
      requestedHeaders.push(options?.headers);
      return new Response(JSON.stringify({ shop: { id: 12345 } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      fetch: mockFetch,
    });

    // Test relative endpoint with leading slash
    const res1 = await auth.adminFetch('/products.json', {
      headers: { 'X-Custom-Header': 'HelloShopify' },
    });
    assert.equal(res1.status, 200);
    assert.equal(
      requestedUrls[0],
      'https://test-store.myshopify.com/admin/api/2026-10/products.json'
    );
    const headers1 = new Headers(requestedHeaders[0]);
    assert.equal(headers1.get('X-Shopify-Access-Token'), 'shpat_fetch_test_token');
    assert.equal(headers1.get('X-Custom-Header'), 'HelloShopify');

    // Test relative endpoint without leading slash
    await auth.adminFetch('graphql.json');
    assert.equal(
      requestedUrls[1],
      'https://test-store.myshopify.com/admin/api/2026-10/graphql.json'
    );

    // Test explicit admin path
    await auth.adminFetch('/admin/oauth/access_scopes.json');
    assert.equal(
      requestedUrls[2],
      'https://test-store.myshopify.com/admin/oauth/access_scopes.json'
    );

    // Test full URL
    await auth.adminFetch('https://test-store.myshopify.com/admin/api/2026-10/orders.json');
    assert.equal(
      requestedUrls[3],
      'https://test-store.myshopify.com/admin/api/2026-10/orders.json'
    );
  });

  it('adminFetch retries once on HTTP 401 with forceRefresh = true', async () => {
    let apiCallAttempts = 0;
    let tokenCallCount = 0;

    const mockFetch = async (url, options) => {
      const urlStr = String(url);
      if (urlStr.includes('/oauth/access_token')) {
        tokenCallCount++;
        return new Response(
          JSON.stringify({
            access_token: `shpat_token_v${tokenCallCount}`,
            expires_in: 86400,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      apiCallAttempts++;
      const headers = new Headers(options?.headers);
      const passedToken = headers.get('X-Shopify-Access-Token');

      if (apiCallAttempts === 1) {
        // First API attempt returns 401 Unauthorized
        assert.equal(passedToken, 'shpat_token_v1');
        return new Response(JSON.stringify({ errors: '[API] Invalid API key or access token' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      // Second API attempt should receive the fresh token
      assert.equal(passedToken, 'shpat_token_v2');
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      fetch: mockFetch,
    });

    const res = await auth.adminFetch('/shop.json');
    assert.equal(res.status, 200);
    assert.equal(apiCallAttempts, 2, 'API should have been called twice (initial 401 + retry)');
    assert.equal(tokenCallCount, 2, 'Token should have been refreshed for retry');

    const data = await res.json();
    assert.equal(data.success, true);
  });

  it('adminFetch does not infinite loop if retry also returns 401', async () => {
    let apiCallAttempts = 0;

    const mockFetch = async (url) => {
      const urlStr = String(url);
      if (urlStr.includes('/oauth/access_token')) {
        return new Response(
          JSON.stringify({ access_token: 'shpat_always_unauthorized', expires_in: 86400 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      apiCallAttempts++;
      return new Response(JSON.stringify({ errors: 'Permanent Unauthorized' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      fetch: mockFetch,
    });

    const res = await auth.adminFetch('/shop.json');
    assert.equal(res.status, 401);
    assert.equal(apiCallAttempts, 2, 'Must stop after exactly 1 retry');
  });

  it('throws ShopifyAuthError with status and response body on OAuth failure', async () => {
    const mockFetch = async () => {
      return new Response(
        JSON.stringify({
          error: 'invalid_grant',
          error_description: 'The client assertion signature is invalid or expired.',
        }),
        {
          status: 400,
          statusText: 'Bad Request',
          headers: { 'Content-Type': 'application/json' },
        }
      );
    };

    const auth = createShopifyKeyAuth({
      ...testConfig,
      fetch: mockFetch,
    });

    await assert.rejects(
      async () => {
        await auth.getToken();
      },
      (err) => {
        assert.ok(err instanceof ShopifyAuthError);
        assert.equal(err.status, 400);
        assert.match(err.message, /The client assertion signature is invalid or expired/);
        return true;
      }
    );
  });
});

describe('createShopifyKeyAuthFromEnv', () => {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const envKeys = [
    'SHOPIFY_SHOP',
    'SHOPIFY_CLIENT_ID',
    'SHOPIFY_CLIENT_SECRET',
    'SHOPIFY_KEY_ID',
    'SHOPIFY_PRIVATE_KEY',
    'SHOPIFY_ACCESS_TOKEN',
    'SHOPIFY_REFRESH_TOKEN',
    'SHOPIFY_API_VERSION',
    'SHOPIFY_REFRESH_BUFFER_SECONDS',
  ];

  function withEnv(vars, fn) {
    const backup = {};
    for (const key of envKeys) {
      backup[key] = process.env[key];
      delete process.env[key];
    }
    Object.assign(process.env, vars);
    return Promise.resolve()
      .then(fn)
      .finally(() => {
        for (const key of envKeys) {
          if (backup[key] !== undefined) {
            process.env[key] = backup[key];
          } else {
            delete process.env[key];
          }
        }
      });
  }

  it('creates working instance from process.env and runs GraphQL query via adminFetch', async () => {
    await withEnv(
      {
        SHOPIFY_SHOP: '"https://env-store.myshopify.com/"',
        SHOPIFY_CLIENT_ID: '"env-client-123"',
        SHOPIFY_KEY_ID: '"env-kid-456"',
        SHOPIFY_PRIVATE_KEY: `"${privateKey.replace(/\n/g, '\\n')}"`,
        SHOPIFY_API_VERSION: '"2026-10"',
        SHOPIFY_REFRESH_BUFFER_SECONDS: '120',
      },
      async () => {
        let graphqlUrl = '';
        let authHeader = '';

        const mockFetch = async (url, options) => {
          const urlStr = String(url);
          if (urlStr.includes('/oauth/access_token')) {
            return new Response(
              JSON.stringify({ access_token: 'shpat_from_env_token', expires_in: 86400 }),
              { status: 200, headers: { 'Content-Type': 'application/json' } }
            );
          }
          graphqlUrl = urlStr;
          authHeader = new Headers(options?.headers).get('X-Shopify-Access-Token') || '';
          return new Response(JSON.stringify({ data: { shop: { name: 'Env Store' } } }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        };

        const auth = createShopifyKeyAuthFromEnv({ fetch: mockFetch });
        assert.equal(auth.shop, 'env-store.myshopify.com');
        assert.equal(auth.clientId, 'env-client-123');
        assert.equal(auth.keyId, 'env-kid-456');
        assert.equal(auth.apiVersion, '2026-10');
        assert.equal(auth.refreshBufferSeconds, 120);

        const res = await auth.adminFetch('/graphql.json', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ query: '{ shop { name } }' }),
        });
        const json = await res.json();

        assert.equal(graphqlUrl, 'https://env-store.myshopify.com/admin/api/2026-10/graphql.json');
        assert.equal(authHeader, 'shpat_from_env_token');
        assert.equal(json.data.shop.name, 'Env Store');
      }
    );
  });

  it('does not clobber env values when overrides contain undefined fields', async () => {
    await withEnv(
      {
        SHOPIFY_SHOP: 'safe-store.myshopify.com',
        SHOPIFY_CLIENT_ID: 'safe-client',
        SHOPIFY_KEY_ID: 'safe-kid',
        SHOPIFY_PRIVATE_KEY: privateKey,
        SHOPIFY_API_VERSION: '2025-10',
      },
      async () => {
        const auth = createShopifyKeyAuthFromEnv({
          shop: undefined,
          clientId: undefined,
          keyId: undefined,
          privateKey: undefined,
          apiVersion: undefined,
          refreshBufferSeconds: undefined,
        });

        assert.equal(auth.shop, 'safe-store.myshopify.com');
        assert.equal(auth.clientId, 'safe-client');
        assert.equal(auth.keyId, 'safe-kid');
        assert.equal(auth.apiVersion, '2025-10');
        assert.equal(auth.refreshBufferSeconds, 300);
      }
    );
  });

  it('supports custom env objects (options.env and direct env map) using canonical env names only', async () => {
    const customEnv = {
      SHOPIFY_SHOP: 'custom-env-store',
      SHOPIFY_CLIENT_ID: 'custom-client-id',
      SHOPIFY_KEY_ID: 'custom-key-id',
      SHOPIFY_PRIVATE_KEY: privateKey.replace(/\n/g, ' '),
      SHOPIFY_API_VERSION: 'v2026-04',
    };

    const authFromOpt = createShopifyKeyAuthFromEnv({ env: customEnv });
    assert.equal(authFromOpt.shop, 'custom-env-store.myshopify.com');
    assert.equal(authFromOpt.clientId, 'custom-client-id');
    assert.equal(authFromOpt.keyId, 'custom-key-id');
    assert.equal(authFromOpt.apiVersion, '2026-04');

    const authFromDirectMap = createShopifyKeyAuthFromEnv(customEnv);
    assert.equal(authFromDirectMap.shop, 'custom-env-store.myshopify.com');
    assert.equal(authFromDirectMap.clientId, 'custom-client-id');

    assert.throws(
      () =>
        createShopifyKeyAuthFromEnv({
          env: {
            SHOPIFY_SHOP_DOMAIN: 'alias-store',
            SHOPIFY_API_KEY: 'alias-client-id',
            SHOPIFY_API_SECRET: 'alias-secret',
          },
        }),
      /Missing SHOPIFY_SHOP/
    );
  });

  it('throws clear ShopifyKeyValidationError naming the missing env var', async () => {
    await withEnv({}, async () => {
      assert.throws(() => createShopifyKeyAuthFromEnv(), /Missing SHOPIFY_SHOP/);
    });
    await withEnv({ SHOPIFY_SHOP: 'store.myshopify.com' }, async () => {
      assert.throws(() => createShopifyKeyAuthFromEnv(), /Missing SHOPIFY_CLIENT_ID/);
    });
    await withEnv(
      { SHOPIFY_SHOP: 'store.myshopify.com', SHOPIFY_CLIENT_ID: 'cid' },
      async () => {
        assert.throws(() => createShopifyKeyAuthFromEnv(), /Missing SHOPIFY_CLIENT_SECRET/);
      }
    );
    await withEnv(
      { SHOPIFY_SHOP: 'store.myshopify.com', SHOPIFY_CLIENT_ID: 'cid', SHOPIFY_PRIVATE_KEY: privateKey },
      async () => {
        assert.throws(() => createShopifyKeyAuthFromEnv(), /Missing SHOPIFY_KEY_ID/);
      }
    );
    await withEnv(
      { SHOPIFY_SHOP: 'store.myshopify.com', SHOPIFY_CLIENT_ID: 'cid', SHOPIFY_KEY_ID: 'kid' },
      async () => {
        assert.throws(() => createShopifyKeyAuthFromEnv(), /Missing SHOPIFY_PRIVATE_KEY/);
      }
    );
  });
});
