#!/usr/bin/env node
// Generate a client signing key for private_key_jwt / signed request objects.
// The private JWK goes to stdout (pipe it into a secret store), the public JWK
// to stderr, so the private key never shows on screen:
//
//   node scripts/keygen.mjs | npx wrangler secret put EMDASH_OIDC_PRIVATE_KEY
//
// Optional argument: algorithm (ES256 default, or PS256 / RS256 / EdDSA).
import { exportJWK, generateKeyPair } from "jose";

const alg = process.argv[2] ?? "ES256";
const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true, modulusLength: 3072 });
const kid = `emdash-oidc-${new Date().toISOString().slice(0, 10)}`;
process.stdout.write(JSON.stringify({ ...(await exportJWK(privateKey)), kid, alg }));
process.stderr.write(`Public key (kid ${kid}):\n${JSON.stringify({ ...(await exportJWK(publicKey)), kid, alg, use: "sig" })}\n`);
