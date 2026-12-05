/**
 * GET /_emdash/api/auth/oidc/admin/history?cursor=&limit=
 *     saved revisions, newest first
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { handleError, json, requireAdmin } from "../../admin-api.js";
import { listHistory } from "../../settings.js";

export const GET: APIRoute = async ({ url, locals }) => {
	const ctx = requireAdmin(locals);
	if (ctx instanceof Response) return ctx;
	try {
		const limit = Number(url.searchParams.get("limit") ?? 20);
		const cursor = url.searchParams.get("cursor") ?? undefined;
		return json(await listHistory(ctx.emdash.db, { limit: Number.isFinite(limit) ? limit : 20, ...(cursor ? { cursor } : {}) }));
	} catch (error) {
		return handleError(error);
	}
};
