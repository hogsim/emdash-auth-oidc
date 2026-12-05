/**
 * Settings edited from the admin page, their history and an event log.
 *
 * Stored with EmDash's auth-provider storage (`_plugin_storage`, namespace
 * `auth:oidc`):
 *
 * - `settings/active`: the current revision. Written with compare-and-set,
 *   so two admins saving at once cannot overwrite each other silently.
 * - `history/<revision>`: every revision ever saved, append-only. Restoring
 *   an old revision saves its settings as a new revision.
 * - `events/<time>-<random>`: configuration changes and sign-in outcomes.
 *   Never tokens, codes or secrets. Pruned after EVENT_RETENTION_DAYS.
 *
 * Options given in code (`oidc({...})`) take precedence over these
 * settings and are shown as locked in the admin page.
 */

import { getAuthProviderStorage } from "emdash/api/route-utils";
import type { Kysely } from "kysely";

import { STORAGE } from "./settings-schema.js";
import { EDITABLE_OPTIONS, OidcConfigError, PROVIDER_ID, ROLE_LEVELS, resolveOptions, type EditableOptions, type OidcOptions, type ResolvedOptions } from "./options.js";


export const EVENT_RETENTION_DAYS = 90;
const ACTIVE = "active";

export interface Actor {
	id: string;
	email?: string;
}

export interface Revision {
	revision: number;
	settings: EditableOptions;
	at: string;
	by: Actor | null;
	action: "save" | "restore";
	/** For a restore: the revision whose settings were restored. */
	restoredFrom?: number;
	note?: string;
}

export type EventType = "config.saved" | "config.restored" | "signin.success" | "signin.refused" | "signin.error";

export interface OidcEvent {
	at: string;
	type: EventType;
	actor?: Actor | null;
	userId?: string;
	email?: string;
	code?: string;
	message?: string;
	revision?: number;
	ip?: string;
	details?: Record<string, unknown>;
}

function stores(db: Kysely<any>) {
	return getAuthProviderStorage(db, PROVIDER_ID, STORAGE);
}

// ---------------------------------------------------------------------------
// Input sanitising: the admin API accepts only known fields of known types.

const STRING_FIELDS = ["issuer", "label", "clientId", "emailClaim", "groupsClaim", "groupsSeparator"] as const;
const LIST_FIELDS = ["acrValues", "requiredAcr", "scopes", "algorithms", "allowedGroups"] as const;
const BOOL_FIELDS = ["signedRequestObject", "autoProvision", "syncRoles", "syncName", "ssoOnly"] as const;
const INT_FIELDS = ["maxAgeSeconds", "clockToleranceSeconds", "defaultRole"] as const;
const MAX_STRING = 512;
const MAX_LIST = 200;

function bad(field: string, what: string): never {
	throw new OidcConfigError(`${field} ${what}`);
}

function cleanString(field: string, v: unknown): string | undefined {
	if (v === undefined || v === null || v === "") return undefined;
	if (typeof v !== "string") bad(field, "must be text");
	const t = v.trim();
	if (t.length > MAX_STRING) bad(field, `is longer than ${MAX_STRING} characters`);
	// Control characters have no place in a URL, claim name or label.
	if (/[\u0000-\u001f\u007f]/.test(t)) bad(field, "contains control characters");
	return t || undefined;
}

function cleanList(field: string, v: unknown): string[] | undefined {
	if (v === undefined || v === null) return undefined;
	if (!Array.isArray(v)) bad(field, "must be a list");
	if (v.length > MAX_LIST) bad(field, `has more than ${MAX_LIST} entries`);
	const out = [...new Set(v.map((x) => cleanString(field, x)).filter((x): x is string => x !== undefined))];
	return out;
}

/** Keep only editable fields, with the right types. Throws OidcConfigError. */
export function sanitizeSettings(input: unknown): EditableOptions {
	if (!input || typeof input !== "object" || Array.isArray(input)) throw new OidcConfigError("settings must be an object");
	const src = input as Record<string, unknown>;
	const out: Record<string, unknown> = {};
	for (const key of Object.keys(src)) {
		if (!(EDITABLE_OPTIONS as readonly string[]).includes(key)) throw new OidcConfigError(`${key} cannot be set from the admin page`);
	}
	for (const f of STRING_FIELDS) {
		const v = cleanString(f, src[f]);
		if (v !== undefined) out[f] = v;
	}
	// The separator may legitimately be whitespace around a character ("; ").
	if (typeof src.groupsSeparator === "string" && src.groupsSeparator !== "") out.groupsSeparator = src.groupsSeparator.slice(0, 8);
	for (const f of LIST_FIELDS) {
		const v = cleanList(f, src[f]);
		if (v !== undefined) out[f] = v;
	}
	for (const f of BOOL_FIELDS) {
		const v = src[f];
		if (v === undefined || v === null) continue;
		if (typeof v !== "boolean") bad(f, "must be true or false");
		out[f] = v;
	}
	for (const f of INT_FIELDS) {
		const v = src[f];
		if (v === undefined || v === null || v === "") continue;
		if (typeof v !== "number" || !Number.isInteger(v)) bad(f, "must be a whole number");
		out[f] = v;
	}
	if (src.emailVerified !== undefined && src.emailVerified !== null) {
		if (typeof src.emailVerified !== "boolean") bad("emailVerified", "must be true, false or unset");
		out.emailVerified = src.emailVerified;
	}
	for (const f of ["tokenEndpointAuthMethod", "clientAssertionAudience"] as const) {
		const v = cleanString(f, src[f]);
		if (v !== undefined) out[f] = v;
	}
	if (src.roleMapping !== undefined && src.roleMapping !== null) {
		const rm = src.roleMapping;
		if (typeof rm !== "object" || Array.isArray(rm)) bad("roleMapping", "must map group names to role levels");
		const entries = Object.entries(rm as Record<string, unknown>);
		if (entries.length > MAX_LIST) bad("roleMapping", `has more than ${MAX_LIST} entries`);
		const mapping: Record<string, number> = {};
		for (const [group, level] of entries) {
			const g = cleanString("roleMapping group", group);
			if (!g) continue;
			if (typeof level !== "number" || !(ROLE_LEVELS as readonly number[]).includes(level)) {
				bad(`roleMapping["${g}"]`, `must be one of ${ROLE_LEVELS.join(", ")}`);
			}
			mapping[g] = level;
		}
		out.roleMapping = mapping;
	}
	return out as EditableOptions;
}

// ---------------------------------------------------------------------------
// Effective options

/** Fields set in code (not undefined): they win over the admin settings. */
export function codeLocked(code: OidcOptions): Partial<OidcOptions> {
	return Object.fromEntries(Object.entries(code).filter(([, v]) => v !== undefined)) as Partial<OidcOptions>;
}

/** Defaults, then admin settings, then code options. */
export function mergeOptions(code: OidcOptions, stored: EditableOptions | undefined): OidcOptions {
	return { ...(stored ?? {}), ...codeLocked(code) };
}

/** Effective options, or an OidcConfigError (e.g. no issuer yet). */
export function effectiveOptions(code: OidcOptions, stored: EditableOptions | undefined): ResolvedOptions {
	return resolveOptions(mergeOptions(code, stored));
}

// ---------------------------------------------------------------------------
// Active settings and history

export async function loadActive(db: Kysely<any>): Promise<Revision | null> {
	return ((await stores(db).settings!.get(ACTIVE)) as Revision | null) ?? null;
}

export class SettingsConflictError extends Error {
	constructor(public current: number) {
		super(`The settings were changed by someone else (now revision ${current}). Reload and try again.`);
	}
}

/**
 * Accounts are linked by the provider's `sub` alone. Under another issuer
 * the same `sub` may be another person, who would sign in as the existing
 * user, so changing the issuer while accounts are linked needs an
 * explicit confirmation.
 */
export class IssuerChangeError extends Error {
	constructor(
		public from: string,
		public to: string,
		/** Linked accounts, or null when they could not be counted. */
		public linkedAccounts: number | null,
	) {
		super(
			`Changing the issuer from ${from} to ${to} keeps ${linkedAccounts ?? "the"} linked account(s), matched by the provider's user identifier (sub) alone. ` +
				"If the new issuer is another directory, one of its users could sign in as an existing user. Confirm only if both addresses serve the same directory.",
		);
	}
}

/** The issuer the linked accounts were last used with; survives a revision without issuer. */
const LAST_ISSUER = "last-issuer";

async function countLinkedAccounts(db: Kysely<any>): Promise<number | null> {
	try {
		const row = await db.selectFrom("oauth_accounts").select((eb) => eb.fn.countAll().as("n")).where("provider", "=", PROVIDER_ID).executeTakeFirst();
		return Number(row?.n ?? 0);
	} catch {
		return null;
	}
}

const pad = (n: number) => String(n).padStart(10, "0");

/**
 * Save settings as a new revision. `baseRevision` is the revision the
 * editor started from (0 when there was none); a mismatch means someone
 * else saved in between.
 */
export async function saveSettings(
	db: Kysely<any>,
	code: OidcOptions,
	input: {
		settings: unknown;
		baseRevision: number;
		by: Actor | null;
		note?: string;
		restoredFrom?: number;
		ip?: string;
		/** The admin has confirmed an issuer change on a site with linked accounts. */
		confirmIssuerChange?: boolean;
	},
): Promise<Revision> {
	const settings = sanitizeSettings(input.settings);
	// Validate what will actually run: the merge with the code options.
	// A configuration without an issuer is allowed only while there is none
	// in code either (first setup in steps); anything else must be valid.
	const merged = mergeOptions(code, settings);
	if (merged.issuer) resolveOptions(merged);
	else resolveOptions({ ...merged, issuer: "https://issuer.invalid" });

	const s = stores(db);
	const current = await s.settings!.getVersioned(ACTIVE);
	const currentRevision = (current?.value as Revision | undefined)?.revision ?? 0;
	if (currentRevision !== input.baseRevision) throw new SettingsConflictError(currentRevision);

	const previousIssuer =
		mergeOptions(code, (current?.value as Revision | undefined)?.settings).issuer ?? ((await s.settings!.get(LAST_ISSUER)) as { issuer?: string } | null)?.issuer;
	const issuerChange = previousIssuer && merged.issuer && previousIssuer !== merged.issuer ? { from: previousIssuer, to: merged.issuer } : undefined;
	if (issuerChange && !input.confirmIssuerChange) {
		const linked = await countLinkedAccounts(db);
		if (linked !== 0) throw new IssuerChangeError(issuerChange.from, issuerChange.to, linked);
	}

	const next: Revision = {
		revision: currentRevision + 1,
		settings,
		at: new Date().toISOString(),
		by: input.by,
		action: input.restoredFrom === undefined ? "save" : "restore",
		...(input.restoredFrom !== undefined ? { restoredFrom: input.restoredFrom } : {}),
		...(input.note ? { note: input.note.slice(0, 500) } : {}),
	};
	const result = await s.settings!.compareAndSet(ACTIVE, current?.revision ?? null, next);
	if (!result.applied) throw new SettingsConflictError(currentRevision + 1);
	await s.history!.put(pad(next.revision), next);
	if (merged.issuer) await s.settings!.put(LAST_ISSUER, { issuer: merged.issuer });
	await logEvent(db, {
		type: next.action === "save" ? "config.saved" : "config.restored",
		actor: input.by,
		revision: next.revision,
		...(input.ip ? { ip: input.ip } : {}),
		details: { changed: changedFields(current?.value as Revision | undefined, next), ...(next.restoredFrom ? { restoredFrom: next.restoredFrom } : {}), ...(issuerChange ? { issuerChange } : {}) },
	});
	return next;
}

/** Names of the fields that differ between two revisions. */
export function changedFields(before: Revision | undefined, after: Revision): string[] {
	const a = (before?.settings ?? {}) as Record<string, unknown>;
	const b = after.settings as Record<string, unknown>;
	return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).sort();
}

export async function getRevision(db: Kysely<any>, revision: number): Promise<Revision | null> {
	return ((await stores(db).history!.get(pad(revision))) as Revision | null) ?? null;
}

export async function listHistory(db: Kysely<any>, opts: { limit?: number; cursor?: string } = {}) {
	const page = await stores(db).history!.query({ orderBy: { revision: "desc" }, limit: Math.min(opts.limit ?? 20, 100), ...(opts.cursor ? { cursor: opts.cursor } : {}) });
	return { items: page.items.map((i) => i.data as Revision), cursor: page.hasMore ? page.cursor : undefined };
}

/** Restore an earlier revision's settings as a new revision. */
export async function restoreRevision(
	db: Kysely<any>,
	code: OidcOptions,
	input: { revision: number; baseRevision: number; by: Actor | null; ip?: string; confirmIssuerChange?: boolean },
): Promise<Revision> {
	const old = await getRevision(db, input.revision);
	if (!old) throw new OidcConfigError(`revision ${input.revision} does not exist`);
	return saveSettings(db, code, {
		settings: old.settings,
		baseRevision: input.baseRevision,
		by: input.by,
		restoredFrom: old.revision,
		...(input.ip ? { ip: input.ip } : {}),
		...(input.confirmIssuerChange ? { confirmIssuerChange: true } : {}),
	});
}

// ---------------------------------------------------------------------------
// Event log

let eventCounter = 0;

/** Record an event. Never throws: logging must not break a sign-in. */
export async function logEvent(db: Kysely<any>, event: Omit<OidcEvent, "at">): Promise<void> {
	try {
		const at = new Date().toISOString();
		// Sortable within the same millisecond: time, then a per-isolate counter.
		const seq = `${at}#${String(++eventCounter % 1_000_000).padStart(6, "0")}`;
		const id = `${seq}-${crypto.randomUUID().slice(0, 8)}`;
		const events = stores(db).events!;
		await events.put(id, { at, seq, ...event });
		// Prune now and then, so the log stays bounded without a cron.
		if (Math.random() < 0.05) await pruneEvents(db);
	} catch (error) {
		console.warn("[oidc] could not record event:", error instanceof Error ? error.message : error);
	}
}

export async function pruneEvents(db: Kysely<any>, now = Date.now()): Promise<number> {
	const events = stores(db).events!;
	const cutoff = new Date(now - EVENT_RETENTION_DAYS * 86_400_000).toISOString();
	const old = await events.query({ where: { at: { lt: cutoff } }, limit: 100 });
	if (old.items.length === 0) return 0;
	return events.deleteMany(old.items.map((i) => i.id));
}

export async function listEvents(db: Kysely<any>, opts: { type?: string; limit?: number; cursor?: string } = {}) {
	const page = await stores(db).events!.query({
		...(opts.type ? { where: { type: opts.type.endsWith(".") ? { startsWith: opts.type } : opts.type } } : {}),
		orderBy: { seq: "desc" },
		limit: Math.min(opts.limit ?? 50, 100),
		...(opts.cursor ? { cursor: opts.cursor } : {}),
	});
	return { items: page.items.map((i) => { const { seq: _seq, ...e } = i.data as OidcEvent & { seq?: string }; return e as OidcEvent; }), cursor: page.hasMore ? page.cursor : undefined };
}
