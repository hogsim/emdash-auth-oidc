import type { Kysely } from "kysely";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { OidcConfigError } from "../src/options.js";
import {
	effectiveOptions,
	listEvents,
	listHistory,
	loadActive,
	logEvent,
	pruneEvents,
	restoreRevision,
	sanitizeSettings,
	saveSettings,
	SettingsConflictError,
} from "../src/settings.js";
import { freshDb } from "./db.js";

const ADMIN = { id: "u-admin", email: "admin@school.test" };
let db: Kysely<any>;

beforeEach(async () => {
	db = await freshDb();
});
afterEach(async () => {
	await db.destroy();
});

describe("sanitizeSettings", () => {
	it("keeps known fields with their types", () => {
		expect(
			sanitizeSettings({ issuer: " https://idp.test ", roleMapping: { "it-admins": 50 }, allowedGroups: ["a", "a", " b "], emailVerified: true, defaultRole: 10, groupsSeparator: "; " }),
		).toEqual({ issuer: "https://idp.test", roleMapping: { "it-admins": 50 }, allowedGroups: ["a", "b"], emailVerified: true, defaultRole: 10, groupsSeparator: "; " });
	});

	it("refuses fields that are not editable, such as where secrets are read from", () => {
		expect(() => sanitizeSettings({ privateKeyEnvVar: "OTHER" })).toThrow(OidcConfigError);
		expect(() => sanitizeSettings({ clientSecret: "x" })).toThrow(/cannot be set/);
	});

	it("refuses wrong types, unknown role levels and control characters", () => {
		expect(() => sanitizeSettings({ syncRoles: "yes" })).toThrow(/true or false/);
		expect(() => sanitizeSettings({ roleMapping: { admins: 60 } })).toThrow(/roleMapping/);
		expect(() => sanitizeSettings({ label: "SSO\u0000" })).toThrow(/control/);
		expect(() => sanitizeSettings({ allowedGroups: "admins" })).toThrow(/list/);
	});
});

describe("effective options", () => {
	it("lets code options win over admin settings", () => {
		const o = effectiveOptions({ roleMapping: { codeAdmins: 50 } }, { issuer: "https://idp.test", roleMapping: { "it-admins": 50 }, label: "Example SSO" });
		expect(o.roleMapping).toEqual({ codeAdmins: 50 });
		expect(o.label).toBe("Example SSO");
	});

	it("is incomplete without an issuer anywhere", () => {
		expect(() => effectiveOptions({}, undefined)).toThrow(/issuer is required/);
	});
});

describe("revisions", () => {
	it("saves revisions with history and a config event", async () => {
		const r1 = await saveSettings(db, {}, { settings: { issuer: "https://idp.test", roleMapping: { "it-admins": 50 } }, baseRevision: 0, by: ADMIN, note: "first" });
		expect(r1).toMatchObject({ revision: 1, action: "save", note: "first", by: ADMIN });
		expect((await loadActive(db))?.revision).toBe(1);
		const events = await listEvents(db, { type: "config." });
		expect(events.items[0]).toMatchObject({ type: "config.saved", revision: 1, actor: ADMIN, details: { changed: ["issuer", "roleMapping"] } });
	});

	it("refuses a save based on a stale revision", async () => {
		await saveSettings(db, {}, { settings: { issuer: "https://idp.test" }, baseRevision: 0, by: ADMIN });
		await expect(saveSettings(db, {}, { settings: { issuer: "https://other.test" }, baseRevision: 0, by: ADMIN })).rejects.toBeInstanceOf(SettingsConflictError);
		expect((await loadActive(db))?.settings.issuer).toBe("https://idp.test");
	});

	it("lets only one of two simultaneous saves through", async () => {
		const results = await Promise.allSettled([
			saveSettings(db, {}, { settings: { issuer: "https://a.test" }, baseRevision: 0, by: ADMIN }),
			saveSettings(db, {}, { settings: { issuer: "https://b.test" }, baseRevision: 0, by: ADMIN }),
		]);
		expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
		expect(results.find((r) => r.status === "rejected")).toMatchObject({ reason: expect.any(SettingsConflictError) });
		expect((await listHistory(db)).items).toHaveLength(1);
	});

	it("refuses settings that would not run, checked together with the code options", async () => {
		await expect(saveSettings(db, {}, { settings: { issuer: "http://idp.test" }, baseRevision: 0, by: ADMIN })).rejects.toThrow(/https/);
		await expect(saveSettings(db, {}, { settings: { issuer: "https://idp.test", algorithms: ["HS256"] }, baseRevision: 0, by: ADMIN })).rejects.toThrow(/not allowed/);
		expect(await loadActive(db)).toBeNull();
	});

	it("restores an earlier revision as a new revision, keeping the history", async () => {
		await saveSettings(db, {}, { settings: { issuer: "https://idp.test", roleMapping: { "it-admins": 50 } }, baseRevision: 0, by: ADMIN });
		await saveSettings(db, {}, { settings: { issuer: "https://idp.test", roleMapping: { everyone: 50 } }, baseRevision: 1, by: ADMIN });
		const r3 = await restoreRevision(db, {}, { revision: 1, baseRevision: 2, by: ADMIN });
		expect(r3).toMatchObject({ revision: 3, action: "restore", restoredFrom: 1, settings: { roleMapping: { "it-admins": 50 } } });
		const history = await listHistory(db);
		expect(history.items.map((r) => r.revision)).toEqual([3, 2, 1]);
		const [event] = (await listEvents(db, { type: "config.restored" })).items;
		expect(event).toMatchObject({ revision: 3, details: { restoredFrom: 1, changed: ["roleMapping"] } });
	});

	it("refuses to restore a revision that does not exist", async () => {
		await expect(restoreRevision(db, {}, { revision: 7, baseRevision: 0, by: ADMIN })).rejects.toThrow(/does not exist/);
	});
});

describe("event log", () => {
	it("lists newest first, filters by type or prefix, and prunes old events", async () => {
		await logEvent(db, { type: "signin.success", userId: "u1" });
		await logEvent(db, { type: "signin.refused", code: "not_in_group" });
		await logEvent(db, { type: "config.saved", revision: 1 });
		expect((await listEvents(db)).items.map((e) => e.type)).toEqual(["config.saved", "signin.refused", "signin.success"]);
		expect((await listEvents(db, { type: "signin." })).items).toHaveLength(2);
		expect((await listEvents(db, { type: "signin.refused" })).items).toHaveLength(1);
		expect(await pruneEvents(db, Date.now() + 91 * 86_400_000)).toBe(3);
		expect((await listEvents(db)).items).toHaveLength(0);
	});
});
