/**
 * Helpers shared by the route handlers.
 */

import type { Kysely } from "kysely";

import { PROVIDER_ID, type OidcOptions, type ResolvedOptions } from "./options.js";
import { effectiveOptions, loadActive } from "./settings.js";

interface ProviderEntry {
	id: string;
	config?: unknown;
}

export interface EmdashLocals {
	db: Kysely<any>;
	config: { authProviders?: ProviderEntry[] } & Record<string, unknown>;
}

function entry(emdash: EmdashLocals): ProviderEntry {
	const p = emdash.config.authProviders?.find((x) => x.id === PROVIDER_ID);
	if (!p) throw new Error("OIDC provider is not configured in emdash({ authProviders })");
	return p;
}

/** Options given in code, `oidc({...})`. */
export function codeOptions(emdash: EmdashLocals): OidcOptions {
	return (entry(emdash).config ?? {}) as OidcOptions;
}

/**
 * Effective options: admin settings with code options on top. Read on
 * every request (one row), so a change or restore applies at once on all
 * isolates. Throws OidcConfigError while the configuration is incomplete.
 */
export async function getOptions(emdash: EmdashLocals): Promise<ResolvedOptions> {
	const active = await loadActive(emdash.db);
	return effectiveOptions(codeOptions(emdash), active?.settings);
}

/** Client IP as Cloudflare reports it, for the event log. */
export function clientIp(request: Request): string | undefined {
	return request.headers.get("cf-connecting-ip") ?? undefined;
}

/**
 * 302 with headers for auth responses: never cached, and no Referer leaks
 * the URL (which may carry a code or state) to the next page (RFC 9700 §4.2.4).
 */
export function redirectTo(location: string): Response {
	return new Response(null, {
		status: 302,
		headers: { Location: location, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" },
	});
}

/** Redirect to the admin login page with an error code and message. */
export function loginError(code: string, message: string): Response {
	return redirectTo(`/_emdash/admin/login?${new URLSearchParams({ error: code, message })}`);
}

/** Sign the user in under a new session id (as EmDash's own login routes do). */
export async function startUserSession(
	db: Kysely<any>,
	session: { regenerate(): Promise<void>; set(key: "user", value: { id: string }): void },
	userId: string,
): Promise<void> {
	await db.updateTable("users").set({ last_login_at: new Date().toISOString() }).where("id", "=", userId).execute();
	await session.regenerate();
	session.set("user", { id: userId });
}
