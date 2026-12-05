/**
 * Shared pieces of the admin API routes (`/_emdash/api/auth/oidc/admin/*`).
 *
 * These routes are not public: EmDash's middleware requires a session and,
 * for POST/PUT, the `X-EmDash-Request: 1` header (CSRF). On top of that,
 * every handler requires an administrator: the settings decide who becomes
 * admin, so only someone with both settings:manage and users:manage may
 * read or change them.
 */

import { hasPermission } from "@emdash-cms/auth";

import { OidcConfigError } from "./options.js";
import type { EmdashLocals } from "./runtime.js";
import { IssuerChangeError, SettingsConflictError, type Actor } from "./settings.js";

const MAX_BODY_BYTES = 64 * 1024;

type User = { id: string; email?: string; role: number; disabled?: boolean | number };

export interface AdminContext {
	emdash: EmdashLocals;
	actor: Actor;
}

const noStore = { "Cache-Control": "private, no-store" };

export function json(data: unknown, status = 200): Response {
	return Response.json(data, { status, headers: noStore });
}

export function fail(status: number, code: string, message: string): Response {
	return json({ error: { code, message } }, status);
}

/** The admin context, or the 401/403 response to return. */
export function requireAdmin(locals: unknown): AdminContext | Response {
	const { emdash, user } = (locals ?? {}) as { emdash?: EmdashLocals; user?: User };
	if (!emdash?.db) return fail(500, "NOT_CONFIGURED", "Database not configured");
	if (!user) return fail(401, "UNAUTHORIZED", "Authentication required");
	if (user.disabled || !hasPermission(user as never, "settings:manage") || !hasPermission(user as never, "users:manage")) {
		return fail(403, "FORBIDDEN", "Only administrators can manage single sign-on");
	}
	return { emdash, actor: { id: user.id, ...(user.email ? { email: user.email } : {}) } };
}

/** Parse a bounded JSON body. */
export async function readJson(request: Request): Promise<Record<string, unknown> | Response> {
	const type = request.headers.get("content-type") ?? "";
	if (!type.includes("application/json")) return fail(415, "UNSUPPORTED_MEDIA_TYPE", "Expected application/json");
	const text = await request.text();
	if (text.length > MAX_BODY_BYTES) return fail(413, "TOO_LARGE", "Request body too large");
	try {
		const v = JSON.parse(text);
		if (!v || typeof v !== "object" || Array.isArray(v)) return fail(400, "INVALID_BODY", "Expected a JSON object");
		return v as Record<string, unknown>;
	} catch {
		return fail(400, "INVALID_BODY", "Invalid JSON");
	}
}

/** Map store errors to responses; rethrow anything unexpected. */
export function handleError(error: unknown): Response {
	if (error instanceof SettingsConflictError) return json({ error: { code: "CONFLICT", message: error.message }, currentRevision: error.current }, 409);
	if (error instanceof IssuerChangeError) {
		return json({ error: { code: "ISSUER_CHANGE", message: error.message }, from: error.from, to: error.to, linkedAccounts: error.linkedAccounts }, 409);
	}
	if (error instanceof OidcConfigError) return fail(400, "INVALID_SETTINGS", error.message);
	console.error("[oidc] admin API error:", error);
	return fail(500, "INTERNAL", "Unexpected error");
}

export function intParam(value: unknown): number | undefined {
	return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : undefined;
}
