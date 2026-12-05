import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { exportJWK, generateKeyPair } from "jose";
import { sql, type Kysely } from "kysely";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { clearDiscoveryCache } from "../src/discovery.js";
import { oidc, type OidcOptions } from "../src/index.js";
import { GET as callback } from "../src/routes/callback.js";
import { GET as jwks } from "../src/routes/jwks.js";
import { GET as login } from "../src/routes/login.js";
import { STATE_COOKIE } from "../src/state.js";
import { freshDb } from "./db.js";
import { CLIENT_ID, CLIENT_SECRET, createMockIdp, ISSUER, type MockIdp } from "./mock-idp.js";

const SITE = "https://site.test";
const ADMIN_CLAIMS = { email: "admin@school.test", email_verified: true, name: "Ada", groups: ["admins"] };

let db: Kysely<any>;
let idp: MockIdp;
let locals: { emdash: { db: Kysely<any>; config: Record<string, unknown> } };

/** One browser's cookie jar, shared across its requests. */
function browser() {
	const jar = new Map<string, string>();
	return {
		jar,
		cookies: {
			get: (n: string) => (jar.has(n) ? { value: jar.get(n)! } : undefined),
			set: (n: string, v: string) => void jar.set(n, v),
			delete: (n: string) => void jar.delete(n),
		},
	};
}
type Browser = ReturnType<typeof browser>;

function fakeSession() {
	const data = new Map<string, unknown>();
	return { data, regenerated: 0, async regenerate() { this.regenerated++; }, set: (k: string, v: unknown) => void data.set(k, v) };
}

const call = (route: unknown, url: string, b: Browser, session = fakeSession()): Promise<Response> =>
	(route as (c: unknown) => Promise<Response>)({ request: new Request(url), locals, cookies: b.cookies, session });

function configure(extra: Partial<OidcOptions> = {}) {
	locals = { emdash: { db, config: { siteUrl: SITE, authProviders: [oidc({ issuer: ISSUER, roleMapping: { admins: 50 }, ...extra })] } } };
}

async function rowCounts() {
	const n = async (t: string) => Number((await sql<{ n: number }>`SELECT count(*) AS n FROM ${sql.ref(t)}`.execute(db)).rows[0]!.n);
	return { storage: await n("_plugin_storage"), challenges: await n("auth_challenges"), users: await n("users") };
}

/** Full round trip; returns the callback response. */
async function signIn(b: Browser, claims: Record<string, unknown>, opts?: { iss?: string | null; session?: ReturnType<typeof fakeSession> }) {
	const res = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, b);
	expect(res.status).toBe(302);
	const cb = await idp.authorize(new URL(res.headers.get("location")!), claims, { iss: opts?.iss });
	return call(callback, `${SITE}/_emdash/api/auth/oidc/callback?${cb}`, b, opts?.session);
}

beforeEach(async () => {
	clearDiscoveryCache();
	db = await freshDb();
	idp = await createMockIdp();
	vi.stubGlobal("fetch", idp.fetch);
	vi.stubEnv("EMDASH_OIDC_CLIENT_ID", CLIENT_ID);
	vi.stubEnv("EMDASH_OIDC_CLIENT_SECRET", CLIENT_SECRET);
	configure();
});
afterEach(async () => {
	vi.unstubAllGlobals();
	vi.unstubAllEnvs();
	await db.destroy();
});

describe("login", () => {
	it("redirects with PKCE S256, state and nonce, and writes nothing to the database", async () => {
		const before = await rowCounts();
		const b = browser();
		const res = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, b);
		const auth = new URL(res.headers.get("location")!);
		expect(auth.origin + auth.pathname).toBe(`${ISSUER}/oauth2/authorize`);
		expect(auth.searchParams.get("code_challenge_method")).toBe("S256");
		expect(auth.searchParams.get("redirect_uri")).toBe(`${SITE}/_emdash/api/auth/oidc/callback`);
		expect(auth.searchParams.get("state")).toMatch(/^[A-Za-z0-9_-]{43}$/);
		expect(auth.searchParams.get("nonce")).toMatch(/^[A-Za-z0-9_-]{43}$/);
		expect(res.headers.get("referrer-policy")).toBe("no-referrer");
		expect(b.jar.get(STATE_COOKIE)).toBeTruthy();
		// The cookie is encrypted: neither the verifier nor the nonce is readable.
		expect(b.jar.get(STATE_COOKIE)).not.toContain(auth.searchParams.get("nonce")!);
		expect(await rowCounts()).toEqual(before);
	});

	it("reports a missing client configuration", async () => {
		vi.stubEnv("EMDASH_OIDC_CLIENT_SECRET", "");
		const res = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, browser());
		expect(res.headers.get("location")).toContain("error=provider_not_configured");
	});
});

describe("callback", () => {
	it("signs in the first admin end to end, with claims from userinfo", async () => {
		idp.userinfo = { sub: "u1", ...ADMIN_CLAIMS, email: "Admin@School.test" };
		const session = fakeSession();
		const res = await signIn(browser(), {}, { session });
		expect(res.headers.get("location")).toBe("/_emdash/admin");
		const user = await createKyselyAdapter(db as never).getUserByEmail("admin@school.test");
		expect(user?.role).toBe(50);
		expect(session.data.get("user")).toEqual({ id: user!.id });
		expect(session.regenerated).toBe(1);
	});

	it("refuses a callback opened in another browser before contacting the provider", async () => {
		const res = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, browser());
		const cb = await idp.authorize(new URL(res.headers.get("location")!), ADMIN_CLAIMS);
		const out = await call(callback, `${SITE}/_emdash/api/auth/oidc/callback?${cb}`, browser());
		expect(out.headers.get("location")).toContain("error=invalid_state");
		expect(idp.tokenRequests).toHaveLength(0);
	});

	it("refuses a tampered login cookie", async () => {
		const b = browser();
		const res = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, b);
		const cb = await idp.authorize(new URL(res.headers.get("location")!), ADMIN_CLAIMS);
		const c = b.jar.get(STATE_COOKIE)!;
		b.jar.set(STATE_COOKIE, c.slice(0, -4) + (c.endsWith("AAAA") ? "BBBB" : "AAAA"));
		const out = await call(callback, `${SITE}/_emdash/api/auth/oidc/callback?${cb}`, b);
		expect(out.headers.get("location")).toContain("error=invalid_state");
	});

	it("refuses a replayed callback (the provider's codes are single use)", async () => {
		const b = browser();
		const res = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, b);
		const cb = await idp.authorize(new URL(res.headers.get("location")!), ADMIN_CLAIMS);
		const cookie = b.jar.get(STATE_COOKIE)!;
		expect((await call(callback, `${SITE}/_emdash/api/auth/oidc/callback?${cb}`, b)).headers.get("location")).toBe("/_emdash/admin");
		b.jar.set(STATE_COOKIE, cookie);
		const again = await call(callback, `${SITE}/_emdash/api/auth/oidc/callback?${cb}`, b);
		expect(again.headers.get("location")).toContain("error=oidc_token_invalid");
	});

	it("refuses an ID token minted for another login (nonce mismatch)", async () => {
		const b = browser();
		const res = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, b);
		const cb = await idp.authorize(new URL(res.headers.get("location")!), ADMIN_CLAIMS);
		idp.tokenResponse.id_token = await idp.idToken({ sub: "u1", nonce: "x".repeat(43), ...ADMIN_CLAIMS });
		const out = await call(callback, `${SITE}/_emdash/api/auth/oidc/callback?${cb}`, b);
		expect(out.headers.get("location")).toContain("error=oidc_token_invalid");
		expect((await rowCounts()).users).toBe(0);
	});

	it("refuses a response whose iss is another issuer (RFC 9207)", async () => {
		const res = await signIn(browser(), ADMIN_CLAIMS, { iss: "https://evil.test" });
		expect(res.headers.get("location")).toContain("error=invalid_issuer");
		expect(idp.tokenRequests).toHaveLength(0);
	});

	it("requires iss when the provider advertises it, and accepts its absence otherwise", async () => {
		expect((await signIn(browser(), ADMIN_CLAIMS, { iss: null })).headers.get("location")).toBe("/_emdash/admin");
		clearDiscoveryCache();
		idp.discovery.authorization_response_iss_parameter_supported = true;
		const res = await signIn(browser(), ADMIN_CLAIMS, { iss: null });
		expect(res.headers.get("location")).toContain("error=invalid_issuer");
	});

	it("does not show the provider's error_description", async () => {
		const res = await call(callback, `${SITE}/_emdash/api/auth/oidc/callback?error=access_denied&error_description=<script>`, browser());
		const loc = res.headers.get("location")!;
		expect(loc).toContain("error=oidc_denied");
		expect(loc).not.toContain("script");
	});
});

describe("private_key_jwt and signed request objects", () => {
	beforeEach(async () => {
		const { privateKey } = await generateKeyPair("ES256", { extractable: true });
		const jwk = { ...(await exportJWK(privateKey)), kid: "site-1", alg: "ES256" };
		vi.stubEnv("EMDASH_OIDC_CLIENT_SECRET", "");
		vi.stubEnv("EMDASH_OIDC_PRIVATE_KEY", JSON.stringify(jwk));
		configure({ tokenEndpointAuthMethod: "private_key_jwt", signedRequestObject: true, acrValues: ["2fa"] });
		idp.clientAuth = "private_key_jwt";
		const res = await call(jwks, `${SITE}/_emdash/api/auth/oidc/jwks`, browser());
		idp.clientJwks = (await res.json()) as { keys: never[] };
	});

	it("publishes only the public half of the client key", () => {
		expect(idp.clientJwks.keys).toHaveLength(1);
		const key = idp.clientJwks.keys[0] as Record<string, unknown>;
		expect(key).toMatchObject({ kid: "site-1", alg: "ES256", use: "sig", kty: "EC" });
		expect(key.d).toBeUndefined();
	});

	it("signs in with a signed request object and a client assertion, without any client secret", async () => {
		const res = await signIn(browser(), ADMIN_CLAIMS);
		expect(res.headers.get("location")).toBe("/_emdash/admin");
		expect(idp.lastRequestObject).toMatchObject({ client_id: CLIENT_ID, code_challenge_method: "S256", acr_values: "2fa" });
		const body = idp.tokenRequests[0]!.body;
		expect(body.get("client_assertion")).toBeTruthy();
		expect(body.get("client_secret")).toBeNull();
		expect(idp.tokenRequests[0]!.headers.get("authorization")).toBeNull();
	});

	it("is refused by the provider when the assertion is signed with another key", async () => {
		const { publicKey } = await generateKeyPair("ES256", { extractable: true });
		const b = browser();
		const start = await call(login, `${SITE}/_emdash/api/auth/oidc/login`, b);
		const cb = await idp.authorize(new URL(start.headers.get("location")!), ADMIN_CLAIMS);
		idp.clientJwks = { keys: [{ ...(await exportJWK(publicKey)), kid: "site-1", alg: "ES256" }] };
		const out = await call(callback, `${SITE}/_emdash/api/auth/oidc/callback?${cb}`, b);
		expect(out.headers.get("location")).toContain("error=oidc_token_invalid");
	});
});
