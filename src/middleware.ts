/**
 * Astro middleware added by `oidcGuard()`, after EmDash's own middleware.
 * Enforces `ssoOnly` (see guard.ts). API tokens are not sessions and are
 * left alone.
 */

import type { MiddlewareHandler } from "astro";

import { isLinked, markGuardInstalled, mustClose, ssoOnlyEnabled, type GuardSession } from "./guard.js";
import { CALLBACK_PATH, INFO_PATH, JWKS_PATH, LOGIN_PATH } from "./options.js";
import { loginError, type EmdashLocals } from "./runtime.js";

const API = "/_emdash/api/";
/** Routes of other sign-in methods, and first-run setup: the only ones that open a session. */
const SIGN_IN = ["/_emdash/api/auth/", "/_emdash/api/setup/"];
const PASSKEY_REGISTER = "/_emdash/api/auth/passkey/register/";
const OWN_PUBLIC = new Set([LOGIN_PATH, CALLBACK_PATH, INFO_PATH, JWKS_PATH]);
const MESSAGE = "This account signs in with single sign-on only.";

/** A page navigation is sent back to the login page; a call from the admin gets JSON. */
function refuse(navigation: boolean, status: number, code: string, message: string): Response {
	if (navigation) return loginError(code, message);
	return Response.json({ error: { code: code.toUpperCase(), message } }, { status, headers: { "Cache-Control": "private, no-store" } });
}

export const onRequest: MiddlewareHandler = async (context, next) => {
	markGuardInstalled();
	const path = context.url.pathname;
	if (!path.startsWith("/_emdash/") || OWN_PUBLIC.has(path)) return next();

	const locals = context.locals as { emdash?: EmdashLocals; user?: { id: string }; tokenScopes?: unknown };
	const session = context.session as unknown as GuardSession | undefined;
	const emdash = locals.emdash;
	if (!emdash?.db || !session) return next();

	if (locals.user) {
		// API and OAuth tokens carry scopes; only browser sessions are checked.
		if (locals.tokenScopes !== undefined) return next();
		const userId = locals.user.id;
		if (await mustClose(emdash, session, userId)) {
			session.destroy();
			return refuse(!path.startsWith(API), 401, "sso_required", MESSAGE);
		}
		if (path.startsWith(PASSKEY_REGISTER) && (await ssoOnlyEnabled(emdash)) && (await isLinked(emdash.db, userId))) {
			return refuse(false, 403, "passkeys_disabled", "Passkeys are disabled for accounts managed by single sign-on.");
		}
		return next();
	}

	// No user yet: if this request signs someone in (passkey, email link,
	// another provider), check the session it opened.
	const response = await next();
	if (!SIGN_IN.some((p) => path.startsWith(p))) return response;
	const opened = (await session.get("user")) as { id?: string } | undefined;
	if (opened?.id && (await mustClose(emdash, session, opened.id, { fresh: true }))) {
		session.destroy();
		// Email links and other providers end with a page navigation (GET).
		return refuse(context.request.method === "GET", 403, "sso_required", MESSAGE);
	}
	return response;
};
