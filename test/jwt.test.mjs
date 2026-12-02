import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createVerify } from 'node:crypto';
import {
  createRs256Jwt,
  verifyRs256Jwt,
  base64UrlDecode,
  base64UrlEncode,
} from '../dist/index.js';

describe('RS256 JWT Assertion', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const keyId = 'test-kid-12345';
  const clientId = 'test-client-id-abcde';
  const shop = 'my-test-store.myshopify.com';

  it('generates a valid 3-part RS256 JWT', () => {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      iss: clientId,
      sub: clientId,
      aud: `https://${shop}/admin/oauth/access_token`,
      iat: now,
      exp: now + 60,
    };

    const token = createRs256Jwt(payload, privateKey, keyId);
    assert.equal(typeof token, 'string');

    const parts = token.split('.');
    assert.equal(parts.length, 3, 'JWT should contain header, payload, and signature');

    // Decode header
    const header = JSON.parse(base64UrlDecode(parts[0]));
    assert.equal(header.alg, 'RS256');
    assert.equal(header.typ, 'JWT');
    assert.equal(header.kid, keyId);

    // Decode payload
    const decodedPayload = JSON.parse(base64UrlDecode(parts[1]));
    assert.equal(decodedPayload.iss, clientId);
    assert.equal(decodedPayload.sub, clientId);
    assert.equal(decodedPayload.aud, `https://${shop}/admin/oauth/access_token`);
    assert.equal(decodedPayload.iat, now);
    assert.equal(decodedPayload.exp, now + 60);
    assert.equal(decodedPayload.exp - decodedPayload.iat, 60, 'Expiration must be exactly 60 seconds');
  });

  it('cryptographically verifies against the generated RSA public key', () => {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      iss: clientId,
      sub: clientId,
      aud: `https://${shop}/admin/oauth/access_token`,
      iat: now,
      exp: now + 60,
    };

    const token = createRs256Jwt(payload, privateKey, keyId);
    const { valid, header, payload: verifiedPayload } = verifyRs256Jwt(token, publicKey);

    assert.equal(valid, true, 'Signature must be cryptographically valid');
    assert.equal(header.kid, keyId);
    assert.equal(verifiedPayload.iss, clientId);
    assert.equal(verifiedPayload.sub, clientId);
    assert.equal(verifiedPayload.aud, `https://${shop}/admin/oauth/access_token`);

    // Verify using native crypto.createVerify directly as an independent check
    const [h, p, s] = token.split('.');
    const verifier = createVerify('RSA-SHA256');
    verifier.update(`${h}.${p}`);
    verifier.end();
    assert.equal(verifier.verify(publicKey, s, 'base64url'), true);
  });

  it('fails verification if header or payload has been tampered with', () => {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      iss: clientId,
      sub: clientId,
      aud: `https://${shop}/admin/oauth/access_token`,
      iat: now,
      exp: now + 60,
    };

    const token = createRs256Jwt(payload, privateKey, keyId);
    const [h, p, s] = token.split('.');

    // Tamper with payload
    const tamperedPayload = JSON.parse(base64UrlDecode(p));
    tamperedPayload.sub = 'evil-hacker';
    const tamperedP = base64UrlEncode(JSON.stringify(tamperedPayload));
    const tamperedToken = `${h}.${tamperedP}.${s}`;

    assert.throws(
      () => {
        const result = verifyRs256Jwt(tamperedToken, publicKey);
        if (!result.valid) throw new Error('Verification failed');
      },
      /Verification failed/
    );
  });

  it('fails verification if signed with a different private key', () => {
    const otherPair = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const now = Math.floor(Date.now() / 1000);
    const token = createRs256Jwt(
      {
        iss: clientId,
        sub: clientId,
        aud: `https://${shop}/admin/oauth/access_token`,
        iat: now,
        exp: now + 60,
      },
      otherPair.privateKey,
      keyId
    );

    const { valid } = verifyRs256Jwt(token, publicKey);
    assert.equal(valid, false, 'Signature with different private key must fail verification');
  });
});
