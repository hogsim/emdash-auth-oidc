import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import type { Kysely } from "kysely";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { markSsoSession, RECHECK_MS, SESSION_KEY } from "../src/guard.js";
import { oidc, type OidcOptions } from "../src/index.js";
import { onRequest } from "../src/middleware.js";
import { listEvents } from "../src/settings.js";
import { freshDb } from "./db.js";

const SITE = "https://site.test";
let db: Kysely<any>;
let code: OidcOptions;
let linked: string;
let local: string;

class Session {
	data = new Map<string, unknown>();
	destroyed = false;
	async get(k: string) {
		return this.data.get(k);
	}
	set(k: string, v: unknown) {
		this.data.set(k, v);
	}
	destroy() {
		this.destroyed = true;
		this.data.clear();
	}
}

/** Run the middleware; `route` is what the page or API route would do. */
async function run(path: string, opts: { session: Session; user?: string; token?: boolean; method?: string; route?: (s: Session) => void }) {
	let reached = false;
	const response = (await onRequest(
		{
			url: new URL(SITE + path),
			request: new Request(SITE + path, { method: opts.method ?? "GET" }),
			session: opts.session,
			locals: { emdash: { db, config: { authProviders: [oidc(code)] } }, ...(opts.user ? { user: { id: opts.user } } : {}), ...(opts.token ? { tokenScopes: ["content:read"] } : {}) },
		} as never,
		(async () => {
			reached = true;
			opts.route?.(opts.session);
			return new Response("ok");
		}) as never,
	)) as Response;
	return { response, reached };
}

beforeEach(async () => {
	db = await freshDb();
	code = { issuer: "https://idp.test", ssoOnly: true };
	const adapter = createKyselyAdapter(db as never);
	linked = (await adapter.createUser({ email: "sso@school.test", name: "S", role: 40, emailVerified: true })).id;
	local = (await adapter.createUser({ email: "breakglass@school.test", name: "B", role: 50, emailVerified: true })).id;
	await adapter.createOAuthAccount({ provider: "oidc", providerAccountId: "sub-1", userId: linked });
});
afterEach(async () => {
	await db.destroy();
});

describe("ssoOnly guard", () => {
	it("lets a session opened by the OIDC callback through", async () => {
		const session = new Session();
		markSsoSession(session as never, linked);
		const r = await run("/_emdash/admin", { session, user: linked });
		expect(r.reached).toBe(true);
		expect(session.destroyed).toBe(false);
	});

	it("closes a linked account's session that was opened another way", async () => {
		const session = new Session();
		const page = await run("/_emdash/admin", { session, user: linked });
		expect(page.reached).toBe(false);
		expect(session.destroyed).toBe(true);
		expect(page.response.status).toBe(302);
		expect(page.response.headers.get("location")).toContain("error=sso_required");

		const api = await run("/_emdash/api/content/posts", { session: new Session(), user: linked });
		expect(api.response.status).toBe(401);
		expect(await api.response.json()).toMatchObject({ error: { code: "SSO_REQUIRED" } });
		expect((await listEvents(db, { type: "signin.refused" })).items[0]).toMatchObject({ code: "sso_required", userId: linked });
	});

	it("leaves accounts that never used single sign-on alone (break-glass admin)", async () => {
		const session = new Session();
		const r = await run("/_emdash/admin", { session, user: local });
		expect(r.reached).toBe(true);
		expect(session.data.get(SESSION_KEY)).toMatchObject({ userId: local, via: "other" });
		expect((await run("/_emdash/api/auth/passkey/register/options", { session, user: local, method: "POST" })).reached).toBe(true);
	});

	it("refuses a passkey sign-in of a linked account, after the route opened the session", async () => {
		const session = new Session();
		const r = await run("/_emdash/api/auth/passkey/verify", { session, method: "POST", route: (s) => s.set("user", { id: linked }) });
		expect(r.reached).toBe(true);
		expect(r.response.status).toBe(403);
		expect(session.destroyed).toBe(true);

		const other = new Session();
		const ok = await run("/_emdash/api/auth/passkey/verify", { session: other, method: "POST", route: (s) => s.set("user", { id: local }) });
		expect(ok.response.status).toBe(200);
		expect(other.destroyed).toBe(false);
	});

	it("sends an email-link or other-provider sign-in back to the login page", async () => {
		const session = new Session();
		const r = await run("/_emdash/api/auth/magic-link/verify", { session, route: (s) => s.set("user", { id: linked }) });
		expect(r.response.status).toBe(302);
		expect(r.response.headers.get("location")).toContain("sso_required");
	});

	it("refuses passkey registration for a linked account, even in an SSO session", async () => {
		const session = new Session();
		markSsoSession(session as never, linked);
		const r = await run("/_emdash/api/auth/passkey/register/options", { session, user: linked, method: "POST" });
		expect(r.reached).toBe(false);
		expect(r.response.status).toBe(403);
		expect(await r.response.json()).toMatchObject({ error: { code: "PASSKEYS_DISABLED" } });
		expect(session.destroyed).toBe(false);
	});

	it("does nothing when the setting is off, and applies it after the recheck delay", async () => {
		code = { issuer: "https://idp.test" };
		const session = new Session();
		expect((await run("/_emdash/admin", { session, user: linked })).reached).toBe(true);
		expect((await run("/_emdash/api/auth/passkey/register/options", { session, user: linked, method: "POST" })).reached).toBe(true);

		code = { issuer: "https://idp.test", ssoOnly: true };
		expect((await run("/_emdash/admin", { session, user: linked })).reached).toBe(true); // answer cached
		session.set(SESSION_KEY, { userId: linked, via: "other", at: Date.now() - RECHECK_MS - 1 });
		expect((await run("/_emdash/admin", { session, user: linked })).reached).toBe(false);
	});

	it("ignores API tokens, public pages and its own sign-in routes", async () => {
		expect((await run("/_emdash/api/content/posts", { session: new Session(), user: linked, token: true })).reached).toBe(true);
		const s = new Session();
		expect((await run("/blog/hello", { session: s, user: linked })).reached).toBe(true);
		expect((await run("/_emdash/api/auth/oidc/callback", { session: s, route: (x) => x.set("user", { id: linked }) })).response.status).toBe(200);
		expect(s.destroyed).toBe(false);
	});

	it("stays off while single sign-on is not configured", async () => {
		code = { ssoOnly: true };
		expect((await run("/_emdash/admin", { session: new Session(), user: linked })).reached).toBe(true);
	});
});
