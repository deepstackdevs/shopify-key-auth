import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { existsSync, unlinkSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

describe('ShopifyKeyAuth CLI (dist/cli.js)', () => {
  const cliPath = resolve('dist/cli.js');
  const pkg = JSON.parse(readFileSync(resolve('package.json'), 'utf8'));

  it('prints help message with --help', () => {
    const output = execSync(`node ${cliPath} --help`, { encoding: 'utf8' });
    assert.match(output, /Usage:/);
    assert.match(output, /keygen/);
    assert.match(output, /--save/);
  });

  it('prints version with --version', () => {
    const output = execSync(`node ${cliPath} --version`, { encoding: 'utf8' }).trim();
    assert.equal(output, `v${pkg.version}`);
  });

  it('generates RSA key pair to stdout with keygen', () => {
    const output = execSync(`node ${cliPath} keygen`, { encoding: 'utf8' });

    assert.match(output, /Generating 2048-bit RSA \(RS256\) Key Pair/);
    assert.match(output, /SHOPIFY PUBLIC KEY \(JWK format/);
    assert.match(output, /"kty": "RSA"/);
    assert.match(output, /"alg": "RS256"/);
    assert.match(output, /"use": "sig"/);
    assert.match(output, /"kid": "key-/);
    assert.match(output, /-----BEGIN PUBLIC KEY-----/);
    assert.match(output, /-----END PUBLIC KEY-----/);
    assert.match(output, /SHOPIFY_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\n/);
    assert.match(output, /SHOPIFY_KEY_ID="key-/);
  });

  it('supports custom --kid option in keygen', () => {
    const output = execSync(`node ${cliPath} keygen --kid custom-app-key-1`, { encoding: 'utf8' });
    assert.match(output, /"kid": "custom-app-key-1"/);
    assert.match(output, /SHOPIFY_KEY_ID="custom-app-key-1"/);
  });

  it('generates and saves keys to disk with keygen --save', () => {
    const jwkPath = resolve('shopify_public.jwk.json');
    const pubPath = resolve('shopify_public.pem');
    const privPath = resolve('shopify_private.pem');

    // Clean up if existing
    if (existsSync(jwkPath)) unlinkSync(jwkPath);
    if (existsSync(pubPath)) unlinkSync(pubPath);
    if (existsSync(privPath)) unlinkSync(privPath);

    try {
      const output = execSync(`node ${cliPath} keygen --save`, { encoding: 'utf8' });

      assert.match(output, /Saved files to current directory/);
      assert.match(output, /SECURITY NOTICE/);

      assert.ok(existsSync(jwkPath), 'shopify_public.jwk.json must exist');
      assert.ok(existsSync(pubPath), 'shopify_public.pem must exist');
      assert.ok(existsSync(privPath), 'shopify_private.pem must exist');

      const jwkContent = JSON.parse(readFileSync(jwkPath, 'utf8'));
      assert.equal(jwkContent.kty, 'RSA');
      assert.equal(jwkContent.alg, 'RS256');

      const pubContent = readFileSync(pubPath, 'utf8');
      const privContent = readFileSync(privPath, 'utf8');

      assert.match(pubContent, /-----BEGIN PUBLIC KEY-----/);
      assert.match(privContent, /-----BEGIN PRIVATE KEY-----/);

      // Verify file permissions on POSIX systems (mode 0o600 -> 0o100600)
      if (process.platform !== 'win32') {
        const stats = statSync(privPath);
        const mode = stats.mode & 0o777;
        assert.equal(mode, 0o600, 'shopify_private.pem must have 0600 permissions');
      }
    } finally {
      // Clean up generated test keys
      if (existsSync(jwkPath)) unlinkSync(jwkPath);
      if (existsSync(pubPath)) unlinkSync(pubPath);
      if (existsSync(privPath)) unlinkSync(privPath);
    }
  });

  it('converts public key PEM to JWK using pem-to-jwk command', () => {
    const pubPath = resolve('shopify_public.pem');
    const privPath = resolve('shopify_private.pem');
    const jwkPath = resolve('shopify_public.jwk.json');

    try {
      execSync(`node ${cliPath} keygen --save`, { encoding: 'utf8' });
      const output = execSync(`node ${cliPath} pem-to-jwk ${pubPath}`, { encoding: 'utf8' });

      assert.match(output, /Converted Public Key to Shopify JWK format:/);
      assert.match(output, /"kty": "RSA"/);
      assert.match(output, /"alg": "RS256"/);
    } finally {
      if (existsSync(jwkPath)) unlinkSync(jwkPath);
      if (existsSync(pubPath)) unlinkSync(pubPath);
      if (existsSync(privPath)) unlinkSync(privPath);
    }
  });

  it('generates EC P-256 (ES256) key pair with --alg es256', () => {
    const output = execSync(`node ${cliPath} keygen --alg es256 --kid my-ec-key`, {
      encoding: 'utf8',
    });

    assert.match(output, /Generating EC P-256 \(ES256\) Key Pair/);
    assert.match(output, /"kty": "EC"/);
    assert.match(output, /"crv": "P-256"/);
    assert.match(output, /"alg": "ES256"/);
    assert.match(output, /"kid": "my-ec-key"/);
    assert.match(output, /SHOPIFY_KEY_ID="my-ec-key"/);
  });

  it('prints .env guide with env command', () => {
    const output = execSync(`node ${cliPath} env`, { encoding: 'utf8' });
    assert.match(output, /SHOPIFY_CLIENT_SECRET/);
    assert.match(output, /SHOPIFY_REFRESH_TOKEN/);
  });

  it('exits with error on unknown command', () => {
    assert.throws(() => {
      execSync(`node ${cliPath} invalid-cmd`, { encoding: 'utf8', stdio: 'pipe' });
    });
  });
});
