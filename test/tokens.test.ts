import { computeS256Challenge } from "@emdash-cms/auth";
import { beforeEach, describe, expect, it } from "vitest";

import { clearDiscoveryCache, discover, parseMetadata } from "../src/discovery.js";
import { exchangeCode, fetchUserInfo, OidcTokenError, verifyIdToken } from "../src/tokens.js";
import { CLIENT_ID, CLIENT_SECRET, createMockIdp, ISSUER, type MockIdp } from "./mock-idp.js";

const NONCE = "n".repeat(43);

let idp: MockIdp;
beforeEach(async () => {
	clearDiscoveryCache();
	idp = await createMockIdp();
});

async function verify(token: string, overrides: Partial<Parameters<typeof verifyIdToken>[2]> = {}) {
	const { keys } = await discover(ISSUER, idp.fetch);
	return verifyIdToken(token, keys, {
		issuer: ISSUER,
		clientId: CLIENT_ID,
		nonce: NONCE,
		algorithms: ["RS256"],
		clockToleranceSeconds: 60,
		...overrides,
	});
}

describe("verifyIdToken", () => {
	it("accepts a valid RS256 token", async () => {
		const claims = await verify(await idp.idToken({ sub: "u1", nonce: NONCE }));
		expect(claims.sub).toBe("u1");
	});

	it("rejects an unsigned (alg none) token even though discovery advertises none", async () => {
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE }, { alg: "none" }))).rejects.toThrow(OidcTokenError);
	});

	it("rejects an HS256 token signed with the client secret", async () => {
		const token = await idp.idToken({ sub: "u1", nonce: NONCE }, { alg: "HS256" });
		await expect(verify(token)).rejects.toThrow(OidcTokenError);
	});

	it("rejects RS256 when only ES256 is allowed", async () => {
		const token = await idp.idToken({ sub: "u1", nonce: NONCE });
		await expect(verify(token, { algorithms: ["ES256"] })).rejects.toThrow(OidcTokenError);
	});

	it("rejects a wrong nonce", async () => {
		await expect(verify(await idp.idToken({ sub: "u1", nonce: "x".repeat(43) }))).rejects.toThrow(/nonce/);
	});

	it("rejects a missing nonce", async () => {
		await expect(verify(await idp.idToken({ sub: "u1" }))).rejects.toThrow(/nonce/);
	});

	it("rejects another client's token", async () => {
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE, aud: "other" }))).rejects.toThrow(OidcTokenError);
	});

	it("rejects another issuer's token", async () => {
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE, iss: "https://evil.test" }))).rejects.toThrow(OidcTokenError);
	});

	it("rejects an expired token beyond the clock tolerance", async () => {
		const now = Math.floor(Date.now() / 1000);
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE, iat: now - 900, exp: now - 120 }))).rejects.toThrow(OidcTokenError);
	});

	it("rejects several audiences without azp for this client", async () => {
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE, aud: [CLIENT_ID, "other"] }))).rejects.toThrow(/azp/);
		const ok = await verify(await idp.idToken({ sub: "u1", nonce: NONCE, aud: [CLIENT_ID, "other"], azp: CLIENT_ID }));
		expect(ok.sub).toBe("u1");
	});

	it("enforces requiredAcr and max_age", async () => {
		const now = Math.floor(Date.now() / 1000);
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE, acr: "1" }), { requiredAcr: ["2fa"] })).rejects.toThrow(/acr/);
		expect((await verify(await idp.idToken({ sub: "u1", nonce: NONCE, acr: "2fa" }), { requiredAcr: ["2fa"] })).sub).toBe("u1");
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE }), { maxAgeSeconds: 600 })).rejects.toThrow(/auth_time/);
		await expect(verify(await idp.idToken({ sub: "u1", nonce: NONCE, auth_time: now - 3600 }), { maxAgeSeconds: 600 })).rejects.toThrow(/auth_time/);
		expect((await verify(await idp.idToken({ sub: "u1", nonce: NONCE, auth_time: now - 60 }), { maxAgeSeconds: 600 })).sub).toBe("u1");
	});

	it("rejects a token without sub", async () => {
		await expect(verify(await idp.idToken({ nonce: NONCE }))).rejects.toThrow(OidcTokenError);
	});
});

describe("discovery", () => {
	it("rejects a document whose issuer differs from the configured one", () => {
		expect(() => parseMetadata(ISSUER, { ...idp.discovery, issuer: "https://evil.test" })).toThrow(/does not match/);
	});

	it("rejects plain http endpoints for an https issuer", () => {
		expect(() => parseMetadata(ISSUER, { ...idp.discovery, token_endpoint: "http://idp.test/token" })).toThrow(/https/);
	});

	it("refuses a provider that cannot do PKCE S256", async () => {
		idp.discovery.code_challenge_methods_supported = ["plain"];
		await expect(discover(ISSUER, idp.fetch)).rejects.toThrow(/S256/);
	});

	it("never follows a redirect (redirect: manual, which Workers accept without a compatibility flag)", async () => {
		const seen: RequestInit[] = [];
		const redirecting: typeof fetch = async (_url, init) => {
			seen.push(init ?? {});
			return new Response(null, { status: 302, headers: { Location: "https://evil.test/.well-known/openid-configuration" } });
		};
		await expect(discover(ISSUER, redirecting)).rejects.toThrow(/HTTP 302/);
		expect(seen[0]?.redirect).toBe("manual");
	});
});

describe("exchangeCode", () => {
	it("sends the PKCE verifier and client_secret_basic credentials the provider accepts", async () => {
		const { metadata } = await discover(ISSUER, idp.fetch);
		const auth = new URL(metadata.authorization_endpoint);
		auth.searchParams.set("code_challenge_method", "S256");
		auth.searchParams.set("code_challenge", computeS256Challenge("v".repeat(43)));
		auth.searchParams.set("redirect_uri", "https://site.test/cb");
		const cb = await idp.authorize(auth, {});
		const out = await exchangeCode(
			metadata,
			{ tokenEndpointAuthMethod: "client_secret_basic", clientAssertionAudience: "token_endpoint" },
			{ clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, cookieSecret: "x" },
			{ code: cb.get("code")!, redirectUri: "https://site.test/cb", codeVerifier: "v".repeat(43) },
			idp.fetch,
		);
		expect(out.accessToken).toBe("at");
		expect(idp.tokenRequests[0]!.body.get("client_secret")).toBeNull();
	});

	it("rejects a response without id_token", async () => {
		const { metadata } = await discover(ISSUER, idp.fetch);
		const fakeFetch = (async () => Response.json({ access_token: "at", token_type: "Bearer" })) as unknown as typeof fetch;
		await expect(
			exchangeCode(
				metadata,
				{ tokenEndpointAuthMethod: "client_secret_post", clientAssertionAudience: "token_endpoint" },
				{ clientId: CLIENT_ID, clientSecret: "s", cookieSecret: "x" },
				{ code: "c", redirectUri: "r", codeVerifier: "v" },
				fakeFetch,
			),
		).rejects.toThrow(OidcTokenError);
	});
});

describe("fetchUserInfo", () => {
	it("rejects userinfo for another subject", async () => {
		idp.userinfo = { sub: "someone-else", email: "a@b.test" };
		const { metadata } = await discover(ISSUER, idp.fetch);
		await expect(fetchUserInfo(metadata, "at", "u1", idp.fetch)).rejects.toThrow(/sub/);
	});
});
