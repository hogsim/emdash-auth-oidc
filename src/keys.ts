/**
 * Client keys and sealed cookies.
 *
 * - The client's private key (a JWK, for private_key_jwt and signed
 *   request objects) comes from a runtime secret; its public half is
 *   published on the provider's JWKS route.
 * - The login state cookie is encrypted (JWE dir/A256GCM) with a key
 *   derived by HKDF from the client credential, so no extra secret is
 *   needed and nothing is written to the database before login.
 */

import { EncryptJWT, importJWK, jwtDecrypt, SignJWT, type JWK } from "jose";

import { ALLOWED_ALGORITHMS, type SigningAlgorithm } from "./options.js";

export interface ClientKey {
	alg: SigningAlgorithm;
	kid: string;
	privateKey: CryptoKey;
	publicJwk: JWK;
}

const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/** Parse a private JWK (JSON string). Requires `kid` and an asymmetric `alg`. */
export async function parseClientKey(json: string): Promise<ClientKey> {
	let jwk: JWK;
	try {
		jwk = JSON.parse(json) as JWK;
	} catch {
		throw new Error("Client private key is not a JSON JWK");
	}
	if (!jwk.d) throw new Error("Client private key JWK has no private part");
	if (!jwk.kid) throw new Error("Client private key JWK needs a kid");
	if (!jwk.alg || !(ALLOWED_ALGORITHMS as readonly string[]).includes(jwk.alg)) {
		throw new Error("Client private key JWK needs an asymmetric alg (e.g. ES256, PS256, RS256)");
	}
	const privateKey = (await importJWK(jwk, jwk.alg)) as CryptoKey;
	const publicJwk: JWK = Object.fromEntries(Object.entries(jwk).filter(([k]) => !PRIVATE_MEMBERS.includes(k)));
	publicJwk.use = "sig";
	return { alg: jwk.alg as SigningAlgorithm, kid: jwk.kid, privateKey, publicJwk };
}

/** RFC 7523 client assertion for private_key_jwt. */
export async function clientAssertion(key: ClientKey, clientId: string, audience: string): Promise<string> {
	return new SignJWT({ jti: crypto.randomUUID() })
		.setProtectedHeader({ alg: key.alg, kid: key.kid, typ: "JWT" })
		.setIssuer(clientId)
		.setSubject(clientId)
		.setAudience(audience)
		.setIssuedAt()
		.setExpirationTime("60s")
		.sign(key.privateKey);
}

/** RFC 9101 request object carrying the authorization request parameters. */
export async function requestObject(key: ClientKey, clientId: string, issuer: string, params: Record<string, string>): Promise<string> {
	return new SignJWT({ ...params, client_id: clientId })
		.setProtectedHeader({ alg: key.alg, kid: key.kid, typ: "oauth-authz-req+jwt" })
		.setIssuer(clientId)
		.setAudience(issuer)
		.setIssuedAt()
		.setNotBefore("0s")
		.setExpirationTime("5m")
		.setJti(crypto.randomUUID())
		.sign(key.privateKey);
}

async function deriveKey(secretMaterial: string, info: string): Promise<Uint8Array> {
	const ikm = await crypto.subtle.importKey("raw", new TextEncoder().encode(secretMaterial), "HKDF", false, ["deriveBits"]);
	const bits = await crypto.subtle.deriveBits(
		{ name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode("emdash-auth-oidc"), info: new TextEncoder().encode(info) },
		ikm,
		256,
	);
	return new Uint8Array(bits);
}

const COOKIE_INFO = "login-state-cookie-v1";

export async function seal(payload: Record<string, unknown>, secretMaterial: string, ttlSeconds: number): Promise<string> {
	const key = await deriveKey(secretMaterial, COOKIE_INFO);
	return new EncryptJWT(payload)
		.setProtectedHeader({ alg: "dir", enc: "A256GCM" })
		.setIssuedAt()
		.setExpirationTime(`${ttlSeconds}s`)
		.encrypt(key);
}

/** Decrypt a sealed cookie; null when it is tampered with, expired or sealed with another key. */
export async function unseal(token: string, secretMaterial: string): Promise<Record<string, unknown> | null> {
	try {
		const key = await deriveKey(secretMaterial, COOKIE_INFO);
		const { payload } = await jwtDecrypt(token, key, { keyManagementAlgorithms: ["dir"], contentEncryptionAlgorithms: ["A256GCM"] });
		return payload as Record<string, unknown>;
	} catch {
		return null;
	}
}
