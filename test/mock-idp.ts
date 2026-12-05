/**
 * In-process OpenID Provider for tests: discovery, JWKS, authorize (as a
 * function), token and userinfo endpoints behind a fake `fetch`. The token
 * endpoint behaves like a strict provider: single-use codes, PKCE S256
 * check, redirect_uri check, client authentication (secret or
 * private_key_jwt against the client's JWKS).
 */

import { createHash } from "node:crypto";

import { createLocalJWKSet, decodeJwt, exportJWK, generateKeyPair, jwtVerify, SignJWT, type JWK } from "jose";

export const ISSUER = "https://idp.test";
export const CLIENT_ID = "emdash-site";
export const CLIENT_SECRET = "s3cret value/with+symbols";

interface IssuedCode {
	challenge: string;
	redirectUri: string;
	nonce: string;
	used: boolean;
}

export interface MockIdp {
	fetch: typeof fetch;
	discovery: Record<string, unknown>;
	/** Sign an ID token; `alg: "none"` produces an unsigned token. */
	idToken(claims: Record<string, unknown>, opts?: { alg?: string; kid?: string; hmacSecret?: string }): Promise<string>;
	/**
	 * Play the authorization endpoint for a request URL built by the client:
	 * validate it, issue a code, prepare the token response with `claims`.
	 * Returns the callback query parameters.
	 */
	authorize(authUrl: URL, claims: Record<string, unknown>, opts?: { iss?: string | null }): Promise<URLSearchParams>;
	/** Claims the userinfo endpoint returns. */
	userinfo: Record<string, unknown>;
	/** Next token endpoint response body (set by authorize, or by hand). */
	tokenResponse: Record<string, unknown>;
	/** Requests the token endpoint received. */
	tokenRequests: Array<{ headers: Headers; body: URLSearchParams }>;
	/** Client auth the token endpoint requires. */
	clientAuth: "client_secret_basic" | "private_key_jwt";
	/** Client public keys, for private_key_jwt and request objects. */
	clientJwks: { keys: JWK[] };
	/** Last decoded request object, if any. */
	lastRequestObject?: Record<string, unknown>;
}

function b64url(s: string): string {
	return Buffer.from(s).toString("base64url");
}

function s256(v: string): string {
	return createHash("sha256").update(v).digest("base64url");
}

export async function createMockIdp(): Promise<MockIdp> {
	const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
	const jwk: JWK = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256", use: "sig" };
	const codes = new Map<string, IssuedCode>();

	const tokenEndpoint = async (headers: Headers, body: URLSearchParams): Promise<Response> => {
		const fail = (error: string) => new Response(JSON.stringify({ error }), { status: 400, headers: { "content-type": "application/json" } });
		if (idp.clientAuth === "private_key_jwt") {
			if (body.get("client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") return fail("invalid_client");
			try {
				const { payload } = await jwtVerify(body.get("client_assertion")!, createLocalJWKSet(idp.clientJwks), {
					issuer: CLIENT_ID,
					subject: CLIENT_ID,
					audience: `${ISSUER}/oauth2/token`,
				});
				if (!payload.jti || !payload.exp) return fail("invalid_client");
			} catch {
				return fail("invalid_client");
			}
		} else {
			const auth = headers.get("authorization") ?? "";
			const [id, secret] = Buffer.from(auth.slice(6), "base64").toString().split(":").map((p) => decodeURIComponent(p.replace(/\+/g, " ")));
			if (id !== CLIENT_ID || secret !== CLIENT_SECRET) return fail("invalid_client");
		}
		const issued = codes.get(body.get("code") ?? "");
		if (!issued || issued.used) return fail("invalid_grant");
		issued.used = true;
		if (body.get("redirect_uri") !== issued.redirectUri) return fail("invalid_grant");
		if (s256(body.get("code_verifier") ?? "") !== issued.challenge) return fail("invalid_grant");
		return new Response(JSON.stringify(idp.tokenResponse), { headers: { "content-type": "application/json" } });
	};

	const idp: MockIdp = {
		discovery: {
			issuer: ISSUER,
			authorization_endpoint: `${ISSUER}/oauth2/authorize`,
			token_endpoint: `${ISSUER}/oauth2/token`,
			userinfo_endpoint: `${ISSUER}/oauth2/userinfo`,
			jwks_uri: `${ISSUER}/oauth2/jwks`,
			code_challenge_methods_supported: ["plain", "S256"],
			id_token_signing_alg_values_supported: ["none", "HS256", "RS256"],
		},
		userinfo: {},
		tokenResponse: {},
		tokenRequests: [],
		clientAuth: "client_secret_basic",
		clientJwks: { keys: [] },
		async idToken(claims, opts = {}) {
			const now = Math.floor(Date.now() / 1000);
			const body = { iss: ISSUER, aud: CLIENT_ID, iat: now, exp: now + 300, ...claims };
			const alg = opts.alg ?? "RS256";
			if (alg === "none") {
				return `${b64url(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64url(JSON.stringify(body))}.`;
			}
			const jwt = new SignJWT(body).setProtectedHeader({ alg, kid: opts.kid ?? (alg === "RS256" ? "k1" : undefined) });
			if (alg.startsWith("HS")) return jwt.sign(new TextEncoder().encode(opts.hmacSecret ?? CLIENT_SECRET));
			return jwt.sign(privateKey);
		},
		async authorize(authUrl, claims, opts = {}) {
			let params: Record<string, unknown> = Object.fromEntries(authUrl.searchParams);
			const request = authUrl.searchParams.get("request");
			if (request) {
				const { payload } = await jwtVerify(request, createLocalJWKSet(idp.clientJwks), { issuer: CLIENT_ID, audience: ISSUER });
				idp.lastRequestObject = payload;
				params = payload;
			}
			if (params.code_challenge_method !== "S256" || typeof params.code_challenge !== "string") throw new Error("PKCE S256 required");
			const code = `code-${codes.size + 1}`;
			codes.set(code, {
				challenge: params.code_challenge,
				redirectUri: String(params.redirect_uri),
				nonce: String(params.nonce),
				used: false,
			});
			idp.tokenResponse = {
				access_token: "at",
				token_type: "Bearer",
				id_token: await idp.idToken({ sub: "u1", nonce: params.nonce, ...claims }),
			};
			const out = new URLSearchParams({ code, state: String(params.state) });
			const iss = opts.iss === undefined ? ISSUER : opts.iss;
			if (iss !== null) out.set("iss", iss);
			return out;
		},
		fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
			const json = (data: unknown) => new Response(JSON.stringify(data), { headers: { "content-type": "application/json" } });
			switch (url) {
				case `${ISSUER}/.well-known/openid-configuration`:
					return json(idp.discovery);
				case `${ISSUER}/oauth2/jwks`:
					return json({ keys: [jwk] });
				case `${ISSUER}/oauth2/token`: {
					const headers = new Headers(init?.headers);
					const body = new URLSearchParams(String(init?.body));
					idp.tokenRequests.push({ headers, body });
					return tokenEndpoint(headers, body);
				}
				case `${ISSUER}/oauth2/userinfo`:
					return json(idp.userinfo);
				default:
					return new Response("not found", { status: 404 });
			}
		}) as typeof fetch,
	};
	return idp;
}

export { decodeJwt };
