/**
 * OpenID Provider metadata (discovery) and signing keys.
 */

import { createRemoteJWKSet, customFetch, type JWTVerifyGetKey } from "jose";

export interface ProviderMetadata {
	issuer: string;
	authorization_endpoint: string;
	token_endpoint: string;
	jwks_uri: string;
	userinfo_endpoint?: string;
	code_challenge_methods_supported?: string[];
	/** RFC 9207: the provider adds `iss` to authorization responses. */
	authorization_response_iss_parameter_supported?: boolean;
}

const CACHE_TTL_MS = 60 * 60 * 1000;
const CACHE_KEY = Symbol.for("emdash-auth-oidc:discovery");

interface CacheEntry {
	metadata: ProviderMetadata;
	keys: JWTVerifyGetKey;
	expiresAt: number;
}

function cache(): Map<string, CacheEntry> {
	const g = globalThis as Record<symbol, unknown>;
	let c = g[CACHE_KEY] as Map<string, CacheEntry> | undefined;
	if (!c) {
		c = new Map();
		g[CACHE_KEY] = c;
	}
	return c;
}

/** Drop cached metadata, e.g. between tests. */
export function clearDiscoveryCache(): void {
	cache().clear();
}

/** An endpoint URL, required to use the issuer's scheme (https outside loopback testing). */
function endpoint(issuer: URL, value: unknown, name: string, required: boolean): string | undefined {
	if (value === undefined && !required) return undefined;
	if (typeof value !== "string") throw new Error(`Discovery document has no ${name}`);
	const url = new URL(value);
	if (url.protocol !== issuer.protocol) {
		throw new Error(`Discovery ${name} does not use ${issuer.protocol}`);
	}
	return value;
}

/** Validate a discovery document against the configured issuer. */
export function parseMetadata(issuer: string, doc: unknown): ProviderMetadata {
	if (!doc || typeof doc !== "object") throw new Error("Discovery document is not an object");
	const d = doc as Record<string, unknown>;
	// OpenID Connect Discovery 1.0 §4.3: the issuer must match exactly.
	if (d.issuer !== issuer) {
		throw new Error(`Discovery issuer ${String(d.issuer)} does not match configured issuer ${issuer}`);
	}
	const base = new URL(issuer);
	const methods = d.code_challenge_methods_supported;
	return {
		issuer,
		authorization_endpoint: endpoint(base, d.authorization_endpoint, "authorization_endpoint", true)!,
		token_endpoint: endpoint(base, d.token_endpoint, "token_endpoint", true)!,
		jwks_uri: endpoint(base, d.jwks_uri, "jwks_uri", true)!,
		userinfo_endpoint: endpoint(base, d.userinfo_endpoint, "userinfo_endpoint", false),
		code_challenge_methods_supported: Array.isArray(methods) ? methods.filter((m): m is string => typeof m === "string") : undefined,
		authorization_response_iss_parameter_supported: d.authorization_response_iss_parameter_supported === true,
	};
}

export function discoveryUrl(issuer: string): string {
	return `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`;
}

/** Fetch (and cache for an hour) the provider metadata and its JWKS. */
export async function discover(issuer: string, fetchImpl: typeof fetch = fetch): Promise<{ metadata: ProviderMetadata; keys: JWTVerifyGetKey }> {
	const hit = cache().get(issuer);
	if (hit && hit.expiresAt > Date.now()) return hit;

	const res = await fetchImpl(discoveryUrl(issuer), { headers: { Accept: "application/json" }, redirect: "manual" });
	if (!res.ok) throw new Error(`Discovery failed: HTTP ${res.status}`);
	const metadata = parseMetadata(issuer, await res.json());
	if (metadata.code_challenge_methods_supported && !metadata.code_challenge_methods_supported.includes("S256")) {
		throw new Error("Provider does not support PKCE S256");
	}
	const keys = createRemoteJWKSet(new URL(metadata.jwks_uri), { [customFetch]: fetchImpl });
	const entry = { metadata, keys, expiresAt: Date.now() + CACHE_TTL_MS };
	cache().set(issuer, entry);
	return entry;
}
