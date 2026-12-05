import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import type { Kysely } from "kysely";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { clearDiscoveryCache } from "../src/discovery.js";
import { oidc, type OidcOptions } from "../src/index.js";
import { GET as getConfig, PUT as putConfig } from "../src/routes/admin/config.js";
import { GET as getEvents } from "../src/routes/admin/events.js";
import { GET as getHistory } from "../src/routes/admin/history.js";
import { POST as restore } from "../src/routes/admin/restore.js";
import { POST as test } from "../src/routes/admin/test.js";
import { GET as callback } from "../src/routes/callback.js";
import { GET as login } from "../src/routes/login.js";
import { freshDb } from "./db.js";
import { CLIENT_ID, CLIENT_SECRET, createMockIdp, ISSUER, type MockIdp } from "./mock-idp.js";

const SITE = "https://site.test";
const ADMIN = { id: "u-admin", email: "admin@school.test", role: 50 };
const EDITOR = { id: "u-editor", email: "ed@school.test", role: 40 };

let db: Kysely<any>;
let idp: MockIdp;
let code: OidcOptions = {};

const locals = (user?: object) => ({ emdash: { db, config: { siteUrl: SITE, authProviders: [oidc(code)] } }, ...(user ? { user } : {}) });

function req(route: unknown, path: string, opts: { user?: object; method?: string; body?: unknown } = {}) {
	const url = new URL(`${SITE}/_emdash/api/auth/oidc/admin/${path}`);
	const request = new Request(url, {
		method: opts.method ?? "GET",
		...(opts.body !== undefined ? { body: JSON.stringify(opts.body), headers: { "Content-Type": "application/json", "X-EmDash-Request": "1" } } : {}),
	});
	return (route as (c: unknown) => Promise<Response>)({ request, url, locals: locals(opts.user) });
}

beforeEach(async () => {
	clearDiscoveryCache();
	db = await freshDb();
	idp = await createMockIdp();
	vi.stubGlobal("fetch", idp.fetch);
	vi.stubEnv("EMDASH_OIDC_CLIENT_SECRET", CLIENT_SECRET);
	code = {};
});
afterEach(async () => {
	vi.unstubAllGlobals();
	vi.unstubAllEnvs();
	await db.destroy();
});

describe("admin API access", () => {
	it("requires a signed-in administrator for every route", async () => {
		for (const [route, path, method] of [[getConfig, "config", "GET"], [getHistory, "history", "GET"], [getEvents, "events", "GET"]] as const) {
			expect((await req(route, path, { method })).status).toBe(401);
			expect((await req(route, path, { method, user: EDITOR })).status).toBe(403);
			expect((await req(route, path, { method, user: ADMIN })).status).toBe(200);
		}
		expect((await req(putConfig, "config", { method: "PUT", user: EDITOR, body: { settings: { issuer: ISSUER }, baseRevision: 0 } })).status).toBe(403);
		expect((await req(restore, "restore", { method: "POST", user: EDITOR, body: { revision: 1, baseRevision: 0 } })).status).toBe(403);
		expect((await req(test, "test", { method: "POST", user: EDITOR, body: {} })).status).toBe(403);
	});
});

describe("configure from the admin page", () => {
	it("starts unconfigured, then signs users in once saved, and logs it", async () => {
		const before = await (await req(getConfig, "config", { user: ADMIN })).json();
		expect(before).toMatchObject({ revision: 0, configError: "issuer is required", urls: { redirectUri: `${SITE}/_emdash/api/auth/oidc/callback`, jwksUri: `${SITE}/_emdash/api/auth/oidc/jwks` } });
		const jar = new Map<string, string>();
		const cookies = { get: (n: string) => (jar.has(n) ? { value: jar.get(n)! } : undefined), set: (n: string, v: string) => void jar.set(n, v), delete: (n: string) => void jar.delete(n) };
		const start = () => (login as any)({ request: new Request(`${SITE}/_emdash/api/auth/oidc/login`), locals: locals(), cookies });
		expect((await start()).headers.get("location")).toContain("error=provider_not_configured");

		const saved = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: ISSUER, clientId: CLIENT_ID, label: "School SSO", roleMapping: { admins: 50 } }, baseRevision: 0 } });
		expect(saved.status).toBe(200);

		const checks = await (await req(test, "test", { method: "POST", user: ADMIN, body: {} })).json();
		expect(checks.ok).toBe(true);

		const res = await start();
		const cb = await idp.authorize(new URL(res.headers.get("location")!), { email: "ada@school.test", email_verified: true, groups: ["admins"] });
		const session = { async regenerate() {}, set() {} };
		const done: Response = await (callback as any)({ request: new Request(`${SITE}/_emdash/api/auth/oidc/callback?${cb}`), locals: locals(), cookies, session });
		expect(done.headers.get("location")).toBe("/_emdash/admin");

		const events = await (await req(getEvents, "events?type=signin.", { user: ADMIN })).json();
		expect(events.items[0]).toMatchObject({ type: "signin.success", email: "ada@school.test", details: { role: 50, groupsMatched: ["admins"] } });
	});

	it("shows code options as locked and lets them win", async () => {
		code = { issuer: ISSUER, roleMapping: { codeAdmins: 50 } };
		await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { roleMapping: { admins: 50 }, label: "X" }, baseRevision: 0 } });
		const cfg = await (await req(getConfig, "config", { user: ADMIN })).json();
		expect(cfg.locked).toEqual({ issuer: ISSUER, roleMapping: { codeAdmins: 50 } });
		expect(cfg.effective).toMatchObject({ label: "X", roleMapping: { codeAdmins: 50 } });
	});

	it("moves a site from code options to the admin page without a gap", async () => {
		code = { issuer: ISSUER, roleMapping: { codeAdmins: 50 }, emailVerified: true };
		const before = await (await req(getConfig, "config", { user: ADMIN })).json();
		const saved = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: before.locked, baseRevision: 0, note: "Copy options from code" } });
		expect(saved.status).toBe(200);
		code = {};
		const after = await (await req(getConfig, "config", { user: ADMIN })).json();
		expect(after.locked).toEqual({});
		expect(after.configError).toBeFalsy();
		expect(after.effective).toMatchObject({ issuer: ISSUER, roleMapping: { codeAdmins: 50 }, emailVerified: true });
	});

	it("asks for confirmation before changing the issuer once accounts are linked", async () => {
		const other = "https://other-idp.test";
		// No linked account yet: the issuer can change freely.
		await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: "https://first.test" }, baseRevision: 0 } });
		const free = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: ISSUER }, baseRevision: 1 } });
		expect(free.status).toBe(200);

		const adapter = createKyselyAdapter(db as never);
		const linked = await adapter.createUser({ email: "linked@school.test", name: "L", role: 30, emailVerified: true });
		await adapter.createOAuthAccount({ provider: "oidc", providerAccountId: "sub-1", userId: linked.id });
		const refused = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: other }, baseRevision: 2 } });
		expect(refused.status).toBe(409);
		expect(await refused.json()).toMatchObject({ error: { code: "ISSUER_CHANGE" }, from: ISSUER, to: other, linkedAccounts: 1 });
		expect((await (await req(getConfig, "config", { user: ADMIN })).json()).effective.issuer).toBe(ISSUER);

		// Removing the issuer and setting another one later is still a change.
		await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { label: "X" }, baseRevision: 2 } });
		const sneaky = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: other }, baseRevision: 3 } });
		expect(sneaky.status).toBe(409);
		// Restoring a revision with another issuer is refused the same way.
		expect((await req(restore, "restore", { method: "POST", user: ADMIN, body: { revision: 1, baseRevision: 3 } })).status).toBe(409);

		const confirmed = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: other }, baseRevision: 3, confirmIssuerChange: true } });
		expect(confirmed.status).toBe(200);
		const events = await (await req(getEvents, "events?type=config.saved", { user: ADMIN })).json();
		expect(events.items[0].details.issuerChange).toEqual({ from: ISSUER, to: other });
	});

	it("returns 409 on a stale save and 400 on invalid settings", async () => {
		await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: ISSUER }, baseRevision: 0 } });
		const stale = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: ISSUER, label: "Y" }, baseRevision: 0 } });
		expect(stale.status).toBe(409);
		expect((await stale.json()).currentRevision).toBe(1);
		const bad = await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: ISSUER, privateKeyEnvVar: "X" }, baseRevision: 1 } });
		expect(bad.status).toBe(400);
	});

	it("restores a previous revision", async () => {
		await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: ISSUER, label: "One" }, baseRevision: 0 } });
		await req(putConfig, "config", { method: "PUT", user: ADMIN, body: { settings: { issuer: ISSUER, label: "Two" }, baseRevision: 1 } });
		const r = await req(restore, "restore", { method: "POST", user: ADMIN, body: { revision: 1, baseRevision: 2 } });
		expect((await r.json()).active).toMatchObject({ revision: 3, restoredFrom: 1, settings: { label: "One" } });
		const history = await (await req(getHistory, "history", { user: ADMIN })).json();
		expect(history.items.map((h: { revision: number }) => h.revision)).toEqual([3, 2, 1]);
	});

	it("never returns secrets, only whether they are set", async () => {
		const cfg = await (await req(getConfig, "config", { user: ADMIN })).text();
		expect(cfg).not.toContain(CLIENT_SECRET);
		expect(JSON.parse(cfg).credentials).toMatchObject({ clientSecretSet: true, privateKey: null });
	});
});
