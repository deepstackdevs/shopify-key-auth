#!/usr/bin/env node

import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { writeFileSync, chmodSync, readFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import process from 'node:process';
import console from 'node:console';
import { publicKeyToJwk } from './utils.js';

declare const __PKG_VERSION__: string | undefined;

const VERSION =
  typeof __PKG_VERSION__ === 'string' && __PKG_VERSION__.length > 0
    ? __PKG_VERSION__
    : '0.0.0';

function printHelp(): void {
  console.log(`
@deepstackdevs/shopify-key-auth CLI (v${VERSION})

Usage:
  npx @deepstackdevs/shopify-key-auth <command> [options]

Commands:
  keygen              Generate an RSA (RS256) or EC P-256 (ES256) key pair with JWK & PEM formats
  pem-to-jwk <file>   Convert an existing public key PEM file or string to JWK
  env                 Print recommended .env templates (Client Secret & Cross-Org OAuth)

Options:
  --alg <rs256|es256> Key algorithm for keygen (default: rs256)
  --kid <id>          Set a custom Key ID (defaults to auto-generated key-<uuid>)
  --save, -s          Save keys to shopify_public.jwk.json, shopify_public.pem, & shopify_private.pem
  --help, -h          Display this help message
  --version, -v       Display package version

Examples:
  npx @deepstackdevs/shopify-key-auth env
  npx @deepstackdevs/shopify-key-auth keygen
  npx @deepstackdevs/shopify-key-auth keygen --alg es256 --kid my-ec-key
  npx @deepstackdevs/shopify-key-auth keygen --save
  npx @deepstackdevs/shopify-key-auth pem-to-jwk shopify_public.pem
`);
}

function runEnvGuide(): void {
  console.log(`
======================================================================
@deepstackdevs/shopify-key-auth (v${VERSION}) — .env Quick Setup
======================================================================

1) Simplest Setup (Client ID + Client Secret only — no key pair needed):
   SHOPIFY_SHOP="your-store.myshopify.com"
   SHOPIFY_CLIENT_ID="your-app-client-id"
   SHOPIFY_CLIENT_SECRET="your-app-client-secret"
   SHOPIFY_API_VERSION="2026-10"

2) Cross-Org / External Merchant Stores (Authorization Code + Refresh Token):
   Use clientId + clientSecret with getAuthorizationUrl() & exchangeCode()
   (or TokenStorage / ShopifyAuthManager), or pass:
   SHOPIFY_REFRESH_TOKEN="shprt_..."

3) Optional Asymmetric JWK Mode (RS256 / ES256 client_assertion):
   Run "npx @deepstackdevs/shopify-key-auth keygen" if you prefer JWT
   assertions instead of storing a Client Secret.
======================================================================
`);
}

function runKeygen(saveFiles: boolean, customKid?: string, algArg = 'rs256'): void {
  const alg = algArg.toLowerCase();
  if (alg !== 'rs256' && alg !== 'es256') {
    console.error(`Unsupported algorithm "${algArg}". Use "rs256" or "es256".`);
    process.exit(1);
  }

  const label = alg === 'es256' ? 'EC P-256 (ES256)' : '2048-bit RSA (RS256)';
  console.log(`\n🔐 Generating ${label} Key Pair for Shopify Application-Only Auth...\n`);

  const kid = customKid || `key-${randomUUID().slice(0, 8)}`;

  const { publicKey, privateKey } =
    alg === 'es256'
      ? generateKeyPairSync('ec', {
          namedCurve: 'P-256',
          publicKeyEncoding: { type: 'spki', format: 'pem' },
          privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        })
      : generateKeyPairSync('rsa', {
          modulusLength: 2048,
          publicKeyEncoding: { type: 'spki', format: 'pem' },
          privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        });

  const jwk = publicKeyToJwk(publicKey, { kid, alg: alg.toUpperCase() });
  const jwkString = JSON.stringify(jwk, null, 2);
  const singleLinePrivateKey = privateKey.replace(/\r?\n/g, '\\n');

  console.log('='.repeat(70));
  console.log('1️⃣  SHOPIFY PUBLIC KEY (JWK format with kid)');
  console.log('👉 PASTE THIS JSON INTO SHOPIFY DEV DASHBOARD ("Add public key" modal):');
  console.log('   Apps -> [Your App] -> Settings -> Public Keys');
  console.log('-'.repeat(70));
  console.log(jwkString);
  console.log('-'.repeat(70));

  console.log('\n2️⃣  SHOPIFY PUBLIC KEY (SPKI PEM format)');
  console.log('-'.repeat(70));
  console.log(publicKey.trim());
  console.log('-'.repeat(70));

  console.log('\n3️⃣  SHOPIFY PRIVATE KEY (Single-line .env format)');
  console.log('👉 Copy this line into your .env file:');
  console.log('-'.repeat(70));
  console.log(`SHOPIFY_PRIVATE_KEY="${singleLinePrivateKey}"`);
  console.log('-'.repeat(70));

  console.log('\n4️⃣  SHOPIFY KEY ID');
  console.log('👉 Matches the "kid" inside the JWK JSON:');
  console.log('-'.repeat(70));
  console.log(`SHOPIFY_KEY_ID="${kid}"`);
  console.log('='.repeat(70));

  if (saveFiles) {
    const jwkPath = resolve(process.cwd(), 'shopify_public.jwk.json');
    const pubPath = resolve(process.cwd(), 'shopify_public.pem');
    const privPath = resolve(process.cwd(), 'shopify_private.pem');

    writeFileSync(jwkPath, jwkString, 'utf8');
    writeFileSync(pubPath, publicKey, 'utf8');
    writeFileSync(privPath, privateKey, { encoding: 'utf8', mode: 0o600 });

    try {
      chmodSync(privPath, 0o600);
    } catch {
      // Ignore on filesystems that don't support POSIX chmod
    }

    console.log(`\n💾 Saved files to current directory:`);
    console.log(`   - Public Key (JWK):  ${jwkPath}`);
    console.log(`   - Public Key (PEM):  ${pubPath}`);
    console.log(`   - Private Key (PEM): ${privPath} (mode 0600)`);
    console.log('\n⚠️  SECURITY NOTICE:');
    console.log('   Add "shopify_private.pem" to your .gitignore immediately!');
    console.log('   Never commit private keys to version control.\n');
  } else {
    console.log('\n💡 Tip: Run with --save to also save keys to disk.\n');
  }
}

function runPemToJwk(target: string | undefined, customKid?: string): void {
  if (!target) {
    console.error('Error: Please provide a path to a PEM file or a PEM/Base64 string.\n');
    console.log('Usage: npx @deepstackdevs/shopify-key-auth pem-to-jwk <path-to-pem> [--kid <id>]');
    process.exit(1);
  }

  let content = target;
  if (existsSync(target)) {
    content = readFileSync(target, 'utf8');
  }

  try {
    const jwk = publicKeyToJwk(content, { kid: customKid });
    console.log('\n🔑 Converted Public Key to Shopify JWK format:');
    console.log('-'.repeat(70));
    console.log(JSON.stringify(jwk, null, 2));
    console.log('-'.repeat(70));
    console.log('👉 Copy and paste the JSON above into Shopify Dev Dashboard "Add public key" modal.\n');
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`Error converting key to JWK: ${msg}`);
    process.exit(1);
  }
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith('-')) {
    return args[idx + 1];
  }
  const prefix = `${flag}=`;
  const eqArg = args.find((arg) => arg.startsWith(prefix));
  return eqArg ? eqArg.slice(prefix.length) : undefined;
}

function main(): void {
  const args = process.argv.slice(2);

  if (args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }

  if (args.includes('--version') || args.includes('-v')) {
    console.log(`v${VERSION}`);
    process.exit(0);
  }

  const customKid = getFlagValue(args, '--kid');
  const algArg = getFlagValue(args, '--alg') || 'rs256';
  const saveFiles = args.includes('--save') || args.includes('-s');

  const skipValues = new Set<string>();
  if (customKid) skipValues.add(customKid);
  if (getFlagValue(args, '--alg')) skipValues.add(algArg);

  const positional = args.filter((arg: string) => !arg.startsWith('-') && !skipValues.has(arg));
  const command = positional[0];

  if (command === 'env') {
    runEnvGuide();
    process.exit(0);
  }

  if (command === 'pem-to-jwk') {
    runPemToJwk(positional[1], customKid);
    process.exit(0);
  }

  if (!command || command === 'keygen') {
    runKeygen(saveFiles, customKid, algArg);
    process.exit(0);
  }

  console.error(`Unknown command: "${command}"\n`);
  printHelp();
  process.exit(1);
}

main();
