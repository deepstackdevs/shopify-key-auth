import {
  createHmac,
  createPrivateKey,
  createSign,
  createVerify,
  timingSafeEqual,
} from 'node:crypto';
import { ShopifyAuthError } from './errors.js';
import type {
  JwtHeader,
  JwtPayload,
  JwtSigningAlgorithm,
  ShopifySessionTokenPayload,
} from './types.js';
import { base64UrlDecode, base64UrlEncode, normalizeShop } from './utils.js';

/**
 * Detects whether a PEM private key is RSA (`RS256`) or EC (`ES256`).
 */
export function detectKeyAlgorithm(privateKey: string): JwtSigningAlgorithm {
  const keyObj = createPrivateKey(privateKey);
  if (keyObj.asymmetricKeyType === 'ec') {
    return 'ES256';
  }
  if (keyObj.asymmetricKeyType === 'rsa' || keyObj.asymmetricKeyType === 'rsa-pss') {
    return 'RS256';
  }
  throw new Error(
    `Unsupported private key type "${keyObj.asymmetricKeyType ?? 'unknown'}": expected RSA or EC P-256`
  );
}

/**
 * Signs a client assertion JWT using either `RS256` or `ES256` (auto-detected from the private key by default).
 */
export function createClientAssertionJwt(
  payload: JwtPayload,
  privateKey: string,
  keyId: string,
  algorithm: JwtSigningAlgorithm | 'auto' = 'auto'
): string {
  const alg: JwtSigningAlgorithm =
    algorithm === 'auto' ? detectKeyAlgorithm(privateKey) : algorithm;

  const header: JwtHeader = {
    alg,
    typ: 'JWT',
    kid: keyId,
  };

  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const signer = createSign(alg === 'ES256' ? 'SHA256' : 'RSA-SHA256');
  signer.update(signingInput);
  signer.end();

  const signature =
    alg === 'ES256'
      ? signer.sign({ key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')
      : signer.sign(privateKey).toString('base64url');

  return `${signingInput}.${signature}`;
}

/**
 * Creates an RS256-signed JWT assertion using Node's native crypto module.
 */
export function createRs256Jwt(
  payload: JwtPayload,
  privateKey: string,
  keyId: string
): string {
  return createClientAssertionJwt(payload, privateKey, keyId, 'RS256');
}

/**
 * Parses and verifies an RS256 or ES256 client assertion JWT using a public key.
 */
export function verifyClientAssertionJwt(
  jwt: string,
  publicKey: string
): { valid: boolean; header: JwtHeader; payload: JwtPayload } {
  const parts = jwt.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid JWT format: expected 3 parts');
  }

  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const header = JSON.parse(base64UrlDecode(encodedHeader)) as JwtHeader;
  const payload = JSON.parse(base64UrlDecode(encodedPayload)) as JwtPayload;

  if (header.alg !== 'RS256' && header.alg !== 'ES256') {
    throw new Error(`Unsupported JWT algorithm "${String(header.alg)}"`);
  }

  const verifier = createVerify(header.alg === 'ES256' ? 'SHA256' : 'RSA-SHA256');
  verifier.update(signingInput);
  verifier.end();

  const valid =
    header.alg === 'ES256'
      ? verifier.verify(
          { key: publicKey, dsaEncoding: 'ieee-p1363' },
          Buffer.from(encodedSignature, 'base64url')
        )
      : verifier.verify(publicKey, encodedSignature, 'base64url');

  return { valid, header, payload };
}

/**
 * Parses and verifies an RS256 JWT using a public key.
 */
export function verifyRs256Jwt(
  jwt: string,
  publicKey: string
): { valid: boolean; header: JwtHeader; payload: JwtPayload } {
  return verifyClientAssertionJwt(jwt, publicKey);
}

/**
 * Verifies a Shopify App Bridge HS256 session / ID token using your app's `clientSecret`.
 * Validates signature, expiration (`exp`), not-before (`nbf`), `aud` (optional `clientId`), and `dest` (optional `shop`).
 */
export function verifySessionToken(
  sessionToken: string,
  clientSecret: string,
  options?: {
    clientId?: string;
    shop?: string;
    clockToleranceSeconds?: number;
  }
): ShopifySessionTokenPayload {
  if (!sessionToken || typeof sessionToken !== 'string') {
    throw new ShopifyAuthError('Session token must be a non-empty string', {
      code: 'invalid_session_token',
    });
  }
  if (!clientSecret || typeof clientSecret !== 'string') {
    throw new ShopifyAuthError('clientSecret is required to verify session token', {
      code: 'invalid_client_secret',
    });
  }

  const parts = sessionToken.trim().split('.');
  if (parts.length !== 3) {
    throw new ShopifyAuthError('Invalid session token format: expected 3 JWT segments', {
      code: 'invalid_session_token',
    });
  }

  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  let header: { alg?: string; typ?: string };
  let payload: ShopifySessionTokenPayload;

  try {
    header = JSON.parse(base64UrlDecode(encodedHeader)) as { alg?: string; typ?: string };
    payload = JSON.parse(base64UrlDecode(encodedPayload)) as ShopifySessionTokenPayload;
  } catch {
    throw new ShopifyAuthError('Malformed session token JSON header or payload', {
      code: 'invalid_session_token',
    });
  }

  if (header.alg !== 'HS256') {
    throw new ShopifyAuthError(
      `Unexpected session token algorithm "${String(header.alg)}": expected HS256`,
      { code: 'invalid_session_token' }
    );
  }

  const expectedSig = createHmac('sha256', clientSecret)
    .update(`${encodedHeader}.${encodedPayload}`)
    .digest();
  const actualSig = Buffer.from(encodedSignature, 'base64url');

  if (expectedSig.length !== actualSig.length || !timingSafeEqual(expectedSig, actualSig)) {
    throw new ShopifyAuthError('Session token HMAC signature verification failed', {
      code: 'invalid_session_token',
    });
  }

  const now = Math.floor(Date.now() / 1000);
  const tolerance = options?.clockToleranceSeconds ?? 5;

  if (typeof payload.exp !== 'number' || now >= payload.exp + tolerance) {
    throw new ShopifyAuthError('Session token has expired', {
      code: 'session_token_expired',
    });
  }

  if (typeof payload.nbf === 'number' && now + tolerance < payload.nbf) {
    throw new ShopifyAuthError('Session token is not active yet (nbf check failed)', {
      code: 'session_token_not_active',
    });
  }

  if (options?.clientId && payload.aud !== options.clientId.trim()) {
    throw new ShopifyAuthError(
      `Session token audience mismatch: expected "${options.clientId}", got "${String(payload.aud)}"`,
      { code: 'invalid_session_token' }
    );
  }

  if (options?.shop) {
    const expectedShop = normalizeShop(options.shop);
    const destHost = typeof payload.dest === 'string' ? normalizeShop(payload.dest) : '';
    if (destHost !== expectedShop) {
      throw new ShopifyAuthError(
        `Session token destination mismatch: expected "${expectedShop}", got "${destHost}"`,
        { code: 'invalid_session_token' }
      );
    }
  }

  return payload;
}
