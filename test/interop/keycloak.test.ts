/**
 * Interop test against a real Keycloak (scripts/interop/keycloak-up.sh).
 * Skipped unless KC_URL is set:
 *
 *   set -a; . <out>/env; set +a; npx vitest run test/interop
 */

import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { exportJWK, generateKeyPair } from "jose";
import type { Kysely } from "kysely";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { clearDiscoveryCache } from "../../src/discovery.js";
import { oidc, type OidcOptions } from "../../src/index.js";
import { GET as callback } from "../../src/routes/callback.js";
import { GET as login } from "../../src/routes/login.js";
import { freshDb } from "../db.js";

const KC = process.env.KC_URL;
const REALM = `emdash-${Date.now()}`;
const SITE = "https://site.test";
const CALLBACK = `${SITE}/_emdash/api/auth/oidc/callback`;
const PASSWORD = `Pw-${crypto.randomUUID()}`;
const SECRET = crypto.randomUUID();

let admin = "";
async function kc(path: string, init: RequestInit = {}) {
	const res = await fetch(`${KC}/admin/realms${path}`, {
		...init,
		headers: { Authorization: `Bearer ${admin}`, "Content-Type": "application/json", ...(init.headers ?? {}) },
	});
	if (!res.ok) throw new Error(`Keycloak admin ${init.method ?? "GET"} ${path}: ${res.status} ${await res.text()}`);
	return res;
}

/** A browser's cookie jar for the Keycloak origin plus the site's cookies. */
function browser() {
	const idp = new Map<string, string>();
	const site = new Map<string, string>();
	return {
		site: {
			get: (n: string) => (site.has(n) ? { value: site.get(n)! } : undefined),
			set: (n: string, v: string) => void site.set(n, v),
			delete: (n: string) => void site.delete(n),
		},
		async idpFetch(url: string, init: RequestInit = {}) {
			const res = await fetch(url, { ...init, redirect: "manual", headers: { ...(init.headers ?? {}), Cookie: [...idp].map(([k, v]) => `${k}=${v}`).join("; ") } });
			for (const c of res.headers.getSetCookie()) {
				const [kv] = c.split(";");
				const i = kv!.indexOf("=");
				idp.set(kv!.slice(0, i), kv!.slice(i + 1));
			}
			return res;
		},
	};
}

let db: Kysely<any>;
const locals = () => ({ emdash: { db, config: { siteUrl: SITE, authProviders: [provider] } } });
let provider: ReturnType<typeof oidc>;

function configure(extra: Partial<OidcOptions>) {
	provider = oidc({ issuer: `${KC}/realms/${REALM}`, roleMapping: { admins: 50, editors: 40 }, ...extra });
}

/** Log in through Keycloak's real form; returns the site's callback response. */
async function signIn(username: string) {
	const b = browser();
	const session = { data: new Map<string, unknown>(), async regenerate() {}, set(k: string, v: unknown) { this.data.set(k, v); } };
	const start = await (login as any)({ request: new Request(`${SITE}/_emdash/api/auth/oidc/login`), locals: locals(), cookies: b.site });
	const authUrl = start.headers.get("location")!;
	expect(authUrl.startsWith(`${KC}/realms/${REALM}/`)).toBe(true);

	const page = await b.idpFetch(authUrl);
	const html = await page.text();
	const action = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(html)?.[1]?.replaceAll("&amp;", "&");
	if (!action) throw new Error(`No Keycloak login form (HTTP ${page.status}): ${html.slice(0, 300)}`);
	const posted = await b.idpFetch(action, {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded" },
		body: new URLSearchParams({ username, password: PASSWORD, credentialId: "" }),
	});
	const back = posted.headers.get("location");
	if (!back?.startsWith(CALLBACK)) throw new Error(`Keycloak did not redirect back (HTTP ${posted.status}): ${back ?? (await posted.text()).slice(0, 300)}`);
	const res: Response = await (callback as any)({ request: new Request(back), locals: locals(), cookies: b.site, session });
	return { res, back: new URL(back), session };
}

describe.skipIf(!KC)("Keycloak interop", () => {
	beforeAll(async () => {
		const tok = await fetch(`${KC}/realms/master/protocol/openid-connect/token`, {
			method: "POST",
			body: new URLSearchParams({ grant_type: "password", client_id: "admin-cli", username: "admin", password: process.env.KC_ADMIN_PASSWORD! }),
		});
		admin = ((await tok.json()) as { access_token: string }).access_token;

		await kc("", { method: "POST", body: JSON.stringify({ realm: REALM, enabled: true }) });

		const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
		const kid = "site-key-1";
		vi.stubEnv("EMDASH_OIDC_PRIVATE_KEY", JSON.stringify({ ...(await exportJWK(privateKey)), kid, alg: "ES256" }));
		const jwks = JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid, alg: "ES256", use: "sig" }] });

		const groupsMapper = {
			name: "groups",
			protocol: "openid-connect",
			protocolMapper: "oidc-group-membership-mapper",
			config: { "claim.name": "groups", "full.path": "false", "id.token.claim": "true", "userinfo.token.claim": "true", "access.token.claim": "false" },
		};
		const common = {
			protocol: "openid-connect",
			publicClient: false,
			standardFlowEnabled: true,
			implicitFlowEnabled: false,
			directAccessGrantsEnabled: false,
			redirectUris: [CALLBACK],
			protocolMappers: [groupsMapper],
		};
		await kc(`/${REALM}/clients`, {
			method: "POST",
			body: JSON.stringify({
				...common,
				clientId: "emdash-jwt",
				clientAuthenticatorType: "client-jwt",
				attributes: {
					"use.jwks.url": "false",
					"use.jwks.string": "true",
					"jwks.string": jwks,
					"token.endpoint.auth.signing.alg": "ES256",
					"pkce.code.challenge.method": "S256",
					"request.object.required": "request only",
					"request.object.signature.alg": "ES256",
				},
			}),
		});
		await kc(`/${REALM}/clients`, {
			method: "POST",
			body: JSON.stringify({ ...common, clientId: "emdash-secret", clientAuthenticatorType: "client-secret", secret: SECRET, attributes: { "pkce.code.challenge.method": "S256" } }),
		});

		for (const name of ["admins", "editors"]) await kc(`/${REALM}/groups`, { method: "POST", body: JSON.stringify({ name }) });
		const groups = (await (await kc(`/${REALM}/groups`)).json()) as Array<{ id: string; name: string }>;
		for (const [username, group] of [["ada", "admins"], ["eve", "editors"], ["mal", null]] as const) {
			await kc(`/${REALM}/users`, {
				method: "POST",
				body: JSON.stringify({
					username,
					email: `${username}@school.test`,
					emailVerified: true,
					firstName: username,
					lastName: "Test",
					enabled: true,
					credentials: [{ type: "password", value: PASSWORD, temporary: false }],
				}),
			});
			if (group) {
				const [u] = (await (await kc(`/${REALM}/users?username=${username}&exact=true`)).json()) as Array<{ id: string }>;
				await kc(`/${REALM}/users/${u!.id}/groups/${groups.find((g) => g.name === group)!.id}`, { method: "PUT" });
			}
		}
		db = await freshDb();
	}, 60_000);

	afterAll(async () => {
		vi.unstubAllEnvs();
		await db?.destroy();
		if (admin) await kc(`/${REALM}`, { method: "DELETE" }).catch(() => {});
	});

	it("private_key_jwt + signed request object + PKCE + iss: first admin from the admins group", async () => {
		clearDiscoveryCache();
		vi.stubEnv("EMDASH_OIDC_CLIENT_ID", "emdash-jwt");
		configure({ tokenEndpointAuthMethod: "private_key_jwt", signedRequestObject: true, algorithms: ["RS256"] });
		const { res, back, session } = await signIn("ada");
		expect(back.searchParams.get("iss")).toBe(`${KC}/realms/${REALM}`);
		expect(res.headers.get("location")).toBe("/_emdash/admin");
		const user = await createKyselyAdapter(db as never).getUserByEmail("ada@school.test");
		expect(user?.role).toBe(50);
		expect(session.data.get("user")).toEqual({ id: user!.id });
	});

	it("client_secret_basic client: maps editors to role 40", async () => {
		clearDiscoveryCache();
		vi.stubEnv("EMDASH_OIDC_CLIENT_ID", "emdash-secret");
		vi.stubEnv("EMDASH_OIDC_CLIENT_SECRET", SECRET);
		configure({});
		const { res } = await signIn("eve");
		expect(res.headers.get("location")).toBe("/_emdash/admin");
		expect((await createKyselyAdapter(db as never).getUserByEmail("eve@school.test"))?.role).toBe(40);
	});

	it("does not provision a user outside mapped groups", async () => {
		clearDiscoveryCache();
		vi.stubEnv("EMDASH_OIDC_CLIENT_ID", "emdash-secret");
		vi.stubEnv("EMDASH_OIDC_CLIENT_SECRET", SECRET);
		configure({});
		const { res } = await signIn("mal");
		expect(res.headers.get("location")).toContain("error=not_in_group");
	});
});
