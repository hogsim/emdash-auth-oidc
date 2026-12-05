/**
 * Interop test against a real LemonLDAP::NG (scripts/interop/lemonldap-up.sh).
 * Skipped unless LLNG_URL is set:
 *
 *   set -a; . <out>/env; set +a; npx vitest run test/interop/lemonldap.test.ts
 *
 * Registers relying parties through lemonldap-ng-cli in the container, then
 * logs the Demo users in through the portal's own login form.
 */

import { execFileSync } from "node:child_process";

import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { exportJWK, generateKeyPair } from "jose";
import type { Kysely } from "kysely";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { clearDiscoveryCache } from "../../src/discovery.js";
import { oidc, type OidcOptions } from "../../src/index.js";
import { GET as callback } from "../../src/routes/callback.js";
import { GET as login } from "../../src/routes/login.js";
import { freshDb } from "../db.js";

const LLNG = process.env.LLNG_URL;
const CONTAINER = "bench-oidc-llng";
const SITE = "https://site.test";
const CALLBACK = `${SITE}/_emdash/api/auth/oidc/callback`;
const SECRET = crypto.randomUUID();

function cli(...args: string[]) {
	return execFileSync("docker", ["exec", CONTAINER, "/usr/share/lemonldap-ng/bin/lemonldap-ng-cli", "-yes", "1", ...args], { encoding: "utf8" });
}

/** Register relying parties and reload the portal. */
async function registerRps(jwks: string) {
	const exported = { email: "mail", name: "cn", groups: "groups;string;always", email_verified: "emailVerified;bool" };
	const common = {
		oidcRPMetaDataOptionsRedirectUris: CALLBACK,
		oidcRPMetaDataOptionsRequirePKCE: 1,
		oidcRPMetaDataOptionsAuthnRequireState: 1,
		oidcRPMetaDataOptionsAuthnRequireNonce: 1,
		oidcRPMetaDataOptionsIDTokenSignAlg: "RS256",
		oidcRPMetaDataOptionsBypassConsent: 1,
		oidcRPMetaDataOptionsAuthorizationCodeExpiration: 60,
		oidcRPMetaDataOptionsAccessTokenExpiration: 120,
		oidcRPMetaDataOptionsAllowOffline: 0,
		oidcRPMetaDataOptionsRefreshToken: 0,
		oidcRPMetaDataOptionsAllowPasswordGrant: 0,
		oidcRPMetaDataOptionsAllowClientCredentialsGrant: 0,
	};
	const conf = {
		macros: { emailVerified: "1" },
		oidcRPMetaDataOptions: {
			emdashjwt: { ...common, oidcRPMetaDataOptionsClientID: "emdash-jwt", oidcRPMetaDataOptionsAuthMethod: "private_key_jwt", oidcRPMetaDataOptionsJwks: jwks },
			emdashsecret: { ...common, oidcRPMetaDataOptionsClientID: "emdash-secret", oidcRPMetaDataOptionsClientSecret: SECRET, oidcRPMetaDataOptionsAuthMethod: "client_secret_basic" },
		},
		oidcRPMetaDataExportedVars: { emdashjwt: exported, emdashsecret: exported },
	};
	execFileSync("docker", ["exec", "-i", CONTAINER, "sh", "-c", "cat > /tmp/rp.json"], { input: JSON.stringify(conf) });
	cli("merge", "/tmp/rp.json");
	execFileSync("docker", ["restart", CONTAINER]);
	for (let i = 0; i < 60; i++) {
		try {
			if ((await fetch(`${LLNG}/.well-known/openid-configuration`)).ok) return;
		} catch {}
		await new Promise((r) => setTimeout(r, 1000));
	}
	throw new Error("LemonLDAP did not come back after restart");
}

/** A browser's cookie jar for the portal plus the site's cookies. */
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

const unescape = (s: string) => s.replaceAll("&amp;", "&").replaceAll("&#x2F;", "/").replaceAll("&#x3D;", "=");

/** Submit the portal's login form, following redirects until the site callback. */
async function portalLogin(b: ReturnType<typeof browser>, authUrl: string, user: string): Promise<string> {
	let res = await b.idpFetch(authUrl);
	for (let hop = 0; hop < 10; hop++) {
		const loc = res.headers.get("location");
		if (loc?.startsWith(CALLBACK)) return loc;
		if (loc) {
			res = await b.idpFetch(new URL(loc, LLNG).toString());
			continue;
		}
		const html = await res.text();
		const form = /<form[^>]*id="lform"[^>]*>([\s\S]*?)<\/form>/.exec(html) ?? /<form[^>]*method="post"[^>]*>([\s\S]*?)<\/form>/i.exec(html);
		if (!form) throw new Error(`No login form (HTTP ${res.status}): ${html.slice(0, 400)}`);
		const action = unescape(/action="([^"]*)"/.exec(form[0])?.[1] ?? "");
		const fields = new URLSearchParams();
		for (const m of form[1]!.matchAll(/<input[^>]*type="hidden"[^>]*>/g)) {
			const name = /name="([^"]+)"/.exec(m[0])?.[1];
			const value = /value="([^"]*)"/.exec(m[0])?.[1] ?? "";
			if (name) fields.set(name, unescape(value));
		}
		fields.set("user", user);
		fields.set("password", user);
		res = await b.idpFetch(new URL(action || authUrl, authUrl).toString(), {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded" },
			body: fields,
		});
	}
	throw new Error("Too many redirects at the portal");
}

let db: Kysely<any>;
let provider: ReturnType<typeof oidc>;
const locals = () => ({ emdash: { db, config: { siteUrl: SITE, authProviders: [provider] } } });

async function signIn(user: string, opts: Partial<OidcOptions>) {
	clearDiscoveryCache();
	provider = oidc({ issuer: LLNG!, roleMapping: { timelords: 50 }, allowedGroups: ["users"], ...opts });
	const b = browser();
	const session = { data: new Map<string, unknown>(), async regenerate() {}, set(k: string, v: unknown) { this.data.set(k, v); } };
	const start: Response = await (login as any)({ request: new Request(`${SITE}/_emdash/api/auth/oidc/login`), locals: locals(), cookies: b.site });
	const authUrl = start.headers.get("location")!;
	if (!authUrl.startsWith(LLNG!)) throw new Error(`login did not redirect to the provider: ${authUrl}`);
	const back = await portalLogin(b, authUrl, user);
	const res: Response = await (callback as any)({ request: new Request(back), locals: locals(), cookies: b.site, session });
	return { res, back: new URL(back), authUrl: new URL(authUrl) };
}

describe.skipIf(!LLNG)("LemonLDAP::NG interop", () => {
	beforeAll(async () => {
		const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
		const kid = "site-key-1";
		vi.stubEnv("EMDASH_OIDC_PRIVATE_KEY", JSON.stringify({ ...(await exportJWK(privateKey)), kid, alg: "ES256" }));
		await registerRps(JSON.stringify({ keys: [{ ...(await exportJWK(publicKey)), kid, alg: "ES256", use: "sig" }] }));
		db = await freshDb();
	}, 120_000);

	afterAll(async () => {
		vi.unstubAllEnvs();
		await db?.destroy();
	});

	it("private_key_jwt + signed request object + PKCE: first admin from timelords", async () => {
		vi.stubEnv("EMDASH_OIDC_CLIENT_ID", "emdash-jwt");
		const { res, back, authUrl } = await signIn("dwho", { tokenEndpointAuthMethod: "private_key_jwt", signedRequestObject: true });
		expect(authUrl.searchParams.get("request")).toBeTruthy();
		console.info("[interop] iss in authorization response:", back.searchParams.get("iss"));
		expect(res.headers.get("location")).toBe("/_emdash/admin");
		const user = await createKyselyAdapter(db as never).getUserByEmail("dwho@badwolf.org");
		expect(user?.role).toBe(50);
	});

	it("is refused at the token endpoint when the client assertion is signed with another key", async () => {
		const good = process.env.EMDASH_OIDC_PRIVATE_KEY!;
		const { privateKey } = await generateKeyPair("ES256", { extractable: true });
		vi.stubEnv("EMDASH_OIDC_CLIENT_ID", "emdash-jwt");
		vi.stubEnv("EMDASH_OIDC_PRIVATE_KEY", JSON.stringify({ ...(await exportJWK(privateKey)), kid: "site-key-1", alg: "ES256" }));
		try {
			const { res } = await signIn("dwho", { tokenEndpointAuthMethod: "private_key_jwt" });
			expect(res.headers.get("location")).toContain("error=oidc_token_invalid");
		} finally {
			vi.stubEnv("EMDASH_OIDC_PRIVATE_KEY", good);
		}
	});

	it("client_secret_basic: a users-group member gets the default role", async () => {
		vi.stubEnv("EMDASH_OIDC_CLIENT_ID", "emdash-secret");
		vi.stubEnv("EMDASH_OIDC_CLIENT_SECRET", SECRET);
		const { res } = await signIn("rtyler", {});
		expect(res.headers.get("location")).toBe("/_emdash/admin");
		expect((await createKyselyAdapter(db as never).getUserByEmail("rtyler@badwolf.org"))?.role).toBe(10);
	});
});
