/**
 * GET /_emdash/api/auth/oidc/admin/events?type=&cursor=&limit=
 *     event log, newest first. `type` is an event type ("signin.refused")
 *     or a prefix ending with a dot ("signin.", "config.").
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { fail, handleError, json, requireAdmin } from "../../admin-api.js";
import { listEvents } from "../../settings.js";

const TYPE = /^(config|signin)\.([a-z]+)?$/;

export const GET: APIRoute = async ({ url, locals }) => {
	const ctx = requireAdmin(locals);
	if (ctx instanceof Response) return ctx;
	const type = url.searchParams.get("type") || undefined;
	if (type && !TYPE.test(type)) return fail(400, "INVALID_QUERY", "Unknown event type");
	try {
		const limit = Number(url.searchParams.get("limit") ?? 50);
		const cursor = url.searchParams.get("cursor") ?? undefined;
		return json(await listEvents(ctx.emdash.db, { ...(type ? { type } : {}), limit: Number.isFinite(limit) ? limit : 50, ...(cursor ? { cursor } : {}) }));
	} catch (error) {
		return handleError(error);
	}
};
