/**
 * Token endpoint exchange, ID token verification, userinfo.
 */

import { errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";

import type { ProviderMetadata } from "./discovery.js";
import type { ClientCredentials } from "./env.js";
import { clientAssertion } from "./keys.js";
import type { ResolvedOptions } from "./options.js";

export interface TokenResponse {
	accessToken: string;
	idToken: string;
}

/** Thrown for any rejected token or provider response; `message` is safe to log, not to show. */
export class OidcTokenError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "OidcTokenError";
	}
}

/** RFC 6749 §2.3.1: client_secret_basic form-encodes id and secret before base64. */
function basicAuth(id: string, secret: string): string {
	const enc = (v: string) => encodeURIComponent(v).replace(/%20/g, "+");
	return `Basic ${btoa(`${enc(id)}:${enc(secret)}`)}`;
}

export async function exchangeCode(
	metadata: ProviderMetadata,
	options: Pick<ResolvedOptions, "tokenEndpointAuthMethod" | "clientAssertionAudience">,
	client: ClientCredentials,
	params: { code: string; redirectUri: string; codeVerifier: string },
	fetchImpl: typeof fetch = fetch,
): Promise<TokenResponse> {
	const body = new URLSearchParams({
		grant_type: "authorization_code",
		code: params.code,
		redirect_uri: params.redirectUri,
		code_verifier: params.codeVerifier,
	});
	const headers: Record<string, string> = {
		"Content-Type": "application/x-www-form-urlencoded",
		Accept: "application/json",
	};
	switch (options.tokenEndpointAuthMethod) {
		case "private_key_jwt": {
			if (!client.key) throw new OidcTokenError("private_key_jwt needs a client private key");
			const aud = options.clientAssertionAudience === "issuer" ? metadata.issuer : metadata.token_endpoint;
			body.set("client_id", client.clientId);
			body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
			body.set("client_assertion", await clientAssertion(client.key, client.clientId, aud));
			break;
		}
		case "client_secret_post":
			body.set("client_id", client.clientId);
			body.set("client_secret", client.clientSecret ?? "");
			break;
		default:
			headers.Authorization = basicAuth(client.clientId, client.clientSecret ?? "");
	}
	const res = await fetchImpl(metadata.token_endpoint, { method: "POST", headers, body, redirect: "manual" });
	if (!res.ok) {
		throw new OidcTokenError(`Token exchange failed: HTTP ${res.status}`);
	}
	const json = (await res.json()) as Record<string, unknown>;
	if (typeof json.access_token !== "string" || typeof json.id_token !== "string") {
		throw new OidcTokenError("Token response has no access_token or id_token");
	}
	if (typeof json.token_type === "string" && json.token_type.toLowerCase() !== "bearer") {
		throw new OidcTokenError(`Unsupported token_type ${json.token_type}`);
	}
	return { accessToken: json.access_token, idToken: json.id_token };
}

/**
 * Verify an ID token (OpenID Connect Core §3.1.3.7): signature with an
 * allowed asymmetric algorithm, issuer, audience, azp, expiry, nonce.
 */
export async function verifyIdToken(
	idToken: string,
	keys: JWTVerifyGetKey,
	expected: {
		issuer: string;
		clientId: string;
		nonce: string;
		algorithms: string[];
		clockToleranceSeconds: number;
		requiredAcr?: string[];
		maxAgeSeconds?: number;
	},
): Promise<JWTPayload & { sub: string }> {
	let payload: JWTPayload;
	try {
		({ payload } = await jwtVerify(idToken, keys, {
			issuer: expected.issuer,
			audience: expected.clientId,
			algorithms: expected.algorithms,
			clockTolerance: expected.clockToleranceSeconds,
			requiredClaims: ["sub", "exp", "iat"],
		}));
	} catch (error) {
		if (error instanceof errors.JOSEError) throw new OidcTokenError(`ID token rejected: ${error.code}`);
		throw error;
	}
	if (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== expected.clientId) {
		throw new OidcTokenError("ID token has several audiences and azp is not this client");
	}
	if (payload.azp !== undefined && payload.azp !== expected.clientId) {
		throw new OidcTokenError("ID token azp is not this client");
	}
	if (typeof payload.nonce !== "string" || payload.nonce !== expected.nonce) {
		throw new OidcTokenError("ID token nonce does not match");
	}
	if (typeof payload.sub !== "string" || payload.sub === "") {
		throw new OidcTokenError("ID token has no subject");
	}
	if (expected.requiredAcr?.length && !(typeof payload.acr === "string" && expected.requiredAcr.includes(payload.acr))) {
		throw new OidcTokenError("ID token acr is not an accepted authentication level");
	}
	if (expected.maxAgeSeconds !== undefined) {
		const authTime = payload.auth_time;
		const now = Math.floor(Date.now() / 1000);
		if (typeof authTime !== "number" || now - authTime > expected.maxAgeSeconds + expected.clockToleranceSeconds) {
			throw new OidcTokenError("ID token auth_time is missing or older than max_age");
		}
	}
	return payload as JWTPayload & { sub: string };
}

/** Fetch userinfo claims; `sub` must match the ID token (OpenID Connect Core §5.3.2). */
export async function fetchUserInfo(
	metadata: ProviderMetadata,
	accessToken: string,
	sub: string,
	fetchImpl: typeof fetch = fetch,
): Promise<Record<string, unknown>> {
	if (!metadata.userinfo_endpoint) return {};
	const res = await fetchImpl(metadata.userinfo_endpoint, {
		headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
		redirect: "manual",
	});
	if (!res.ok) throw new OidcTokenError(`Userinfo failed: HTTP ${res.status}`);
	const type = res.headers.get("content-type") ?? "";
	if (!type.includes("json")) {
		// A signed or encrypted userinfo (application/jwt) is not supported.
		throw new OidcTokenError(`Unsupported userinfo content type ${type}`);
	}
	const claims = (await res.json()) as Record<string, unknown>;
	if (claims.sub !== sub) throw new OidcTokenError("Userinfo sub does not match the ID token");
	return claims;
}
