/**
 * The `ssoOnly` rule: an account linked to this provider may only sign in
 * through it. Otherwise a passkey, an email link or another provider would
 * keep working after the person is disabled in the directory.
 *
 * The OIDC callback marks the session it opens. A session of a linked
 * account without that mark was opened some other way and is closed.
 */

import type { Kysely } from "kysely";

import { PROVIDER_ID } from "./options.js";
import { getOptions, type EmdashLocals } from "./runtime.js";
import { logEvent } from "./settings.js";

export const SESSION_KEY = "oidc";
/** How long a session checked as "not concerned" is trusted before checking again. */
export const RECHECK_MS = 5 * 60 * 1000;

export type SessionMark = { userId: string; via: "sso" } | { userId: string; via: "other"; at: number };

export interface GuardSession {
	get(key: string): Promise<unknown>;
	set(key: string, value: unknown): void;
	destroy(): void;
}

export function markSsoSession(session: { set(key: never, value: never): void }, userId: string): void {
	(session as unknown as GuardSession).set(SESSION_KEY, { userId, via: "sso" } satisfies SessionMark);
}

const INSTALLED = Symbol.for("emdash-auth-oidc:guard");

/** Called by the middleware; lets the admin page tell whether `oidcGuard()` is installed. */
export function markGuardInstalled(): void {
	(globalThis as Record<symbol, unknown>)[INSTALLED] = true;
}
export function guardInstalled(): boolean {
	return (globalThis as Record<symbol, unknown>)[INSTALLED] === true;
}

/** Whether `ssoOnly` is on. Off while the configuration is incomplete: nobody can sign in through SSO then. */
export async function ssoOnlyEnabled(emdash: EmdashLocals): Promise<boolean> {
	try {
		return (await getOptions(emdash)).ssoOnly;
	} catch {
		return false;
	}
}

export async function isLinked(db: Kysely<any>, userId: string): Promise<boolean> {
	const row = await db.selectFrom("oauth_accounts").select("user_id").where("provider", "=", PROVIDER_ID).where("user_id", "=", userId).executeTakeFirst();
	return row !== undefined;
}

/**
 * Check a signed-in session. Returns true when it must be closed: the
 * rule is on, the account is linked, and the session was not opened by
 * the OIDC callback. `fresh` skips the cached "not concerned" answer
 * (right after another sign-in method ran).
 */
export async function mustClose(emdash: EmdashLocals, session: GuardSession, userId: string, opts: { fresh?: boolean; now?: number } = {}): Promise<boolean> {
	const now = opts.now ?? Date.now();
	const mark = (await session.get(SESSION_KEY)) as SessionMark | undefined;
	if (mark?.userId === userId) {
		if (mark.via === "sso") return false;
		if (!opts.fresh && now - mark.at < RECHECK_MS) return false;
	}
	if ((await ssoOnlyEnabled(emdash)) && (await isLinked(emdash.db, userId))) {
		await logEvent(emdash.db, { type: "signin.refused", userId, code: "sso_required", message: "Account linked to single sign-on, session opened another way" });
		return true;
	}
	session.set(SESSION_KEY, { userId, via: "other", at: now } satisfies SessionMark);
	return false;
}
