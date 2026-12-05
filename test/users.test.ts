import { createInviteToken, OAuthError, type AuthAdapter } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";
import { OptionsRepository } from "emdash/api/route-utils";
import type { Kysely } from "kysely";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { OidcProfile } from "../src/claims.js";
import { resolveOptions, type OidcOptions } from "../src/options.js";
import { OidcAccessError, resolveUser } from "../src/users.js";
import { freshDb } from "./db.js";

let db: Kysely<any>;
let adapter: AuthAdapter;

beforeEach(async () => {
	db = await freshDb();
	adapter = createKyselyAdapter(db as never);
});
afterEach(async () => {
	await db.destroy();
});

const base: OidcOptions = {
	issuer: "https://idp.test",
	roleMapping: { "Admin-Site": 50, Redaction: 40 },
	allowedGroups: ["Staff"],
};

function profile(over: Partial<OidcProfile> = {}): OidcProfile {
	return { id: "sub-1", email: "alice@school.test", name: "Alice", avatarUrl: null, emailVerified: true, ...over };
}

let ownerId: string;
async function completeSetup() {
	({ id: ownerId } = await adapter.createUser({ email: "owner@school.test", name: "Owner", role: 50, emailVerified: true }));
	await new OptionsRepository(db).set("emdash:setup_complete", true);
}

const run = (groups: string[], p = profile(), opts: OidcOptions = base, inviteToken?: string) =>
	resolveUser(db, adapter, resolveOptions(opts), { profile: p, groups, inviteToken });

describe("first-run setup", () => {
	it("makes a member of an admin-mapped group the first admin and completes setup", async () => {
		const user = await run(["Admin-Site"]);
		expect(user.role).toBe(50);
		expect(await new OptionsRepository(db).get("emdash:setup_complete")).toBe(true);
		expect(await adapter.getOAuthAccount("oidc", "sub-1")).toMatchObject({ userId: user.id });
	});

	it("refuses a signed-in user outside admin groups while setup is pending", async () => {
		await expect(run(["Staff"])).rejects.toMatchObject({ code: "setup_requires_admin_group" });
		expect(await adapter.countUsers()).toBe(0);
	});
});

describe("after setup", () => {
	beforeEach(completeSetup);

	it("auto-provisions a verified member with the highest mapped role", async () => {
		const user = await run(["Staff", "Redaction"]);
		expect(user.role).toBe(40);
	});

	it("gives allowedGroups members without a mapped group the default role", async () => {
		const user = await run(["Staff"]);
		expect(user.role).toBe(10);
	});

	it("lets members of a role-mapped group in even when they are not in allowedGroups", async () => {
		const user = await run(["Redaction"]);
		expect(user.role).toBe(40);
	});

	it("refuses users outside allowedGroups, even with an existing linked account", async () => {
		await run(["Staff"]);
		await expect(run(["Other"])).rejects.toBeInstanceOf(OidcAccessError);
	});

	it("does not provision anyone when neither allowedGroups nor roleMapping match", async () => {
		await expect(run(["Other"], profile(), { issuer: "https://idp.test" })).rejects.toMatchObject({ code: "not_in_group" });
	});

	it("does not provision an unverified email", async () => {
		await expect(run(["Staff"], profile({ emailVerified: false }))).rejects.toBeInstanceOf(OAuthError);
		expect(await adapter.getUserByEmail("alice@school.test")).toBeNull();
	});

	it("links an existing account only for a verified email", async () => {
		const existing = await adapter.createUser({ email: "alice@school.test", name: "A", role: 30, emailVerified: true });
		await expect(run(["Staff"], profile({ emailVerified: false }))).rejects.toMatchObject({ code: "signup_not_allowed" });
		const linked = await run(["Staff"]);
		expect(linked.id).toBe(existing.id);
		expect(linked.role).toBe(30);
	});

	it("syncs the role from groups on each login when syncRoles is on", async () => {
		const opts = { ...base, syncRoles: true };
		const first = await run(["Staff", "Admin-Site"], profile(), opts);
		expect(first.role).toBe(50);
		const again = await run(["Staff"], profile(), opts);
		expect(again.role).toBe(10);
		expect((await adapter.getUserById(first.id))?.role).toBe(10);
	});

	it("keeps the role when syncRoles is off", async () => {
		const first = await run(["Staff", "Admin-Site"]);
		const again = await run(["Staff"]);
		expect(again.role).toBe(first.role);
	});

	it("accepts an invite only for the invited, verified address", async () => {
		const { url } = await createInviteToken({ baseUrl: "https://site.test" }, adapter, "bob@school.test", 30, ownerId);
		const token = new URL(url).searchParams.get("token")!;
		await expect(run(["Staff"], profile({ email: "alice@school.test" }), base, token)).rejects.toMatchObject({ code: "invite_email_mismatch" });
		const bob = await run(["Staff"], profile({ id: "sub-bob", email: "bob@school.test" }), base, token);
		expect(bob.role).toBe(30);
	});
});
