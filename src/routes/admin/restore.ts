/**
 * POST /_emdash/api/auth/oidc/admin/restore  { revision, baseRevision }
 *     save an earlier revision's settings as a new revision
 *     (add confirmIssuerChange: true after a 409 ISSUER_CHANGE)
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { fail, handleError, intParam, json, readJson, requireAdmin } from "../../admin-api.js";
import { clientIp, codeOptions } from "../../runtime.js";
import { restoreRevision } from "../../settings.js";

export const POST: APIRoute = async ({ request, locals }) => {
	const ctx = requireAdmin(locals);
	if (ctx instanceof Response) return ctx;
	const body = await readJson(request);
	if (body instanceof Response) return body;
	const revision = intParam(body.revision);
	const baseRevision = intParam(body.baseRevision);
	if (!revision || baseRevision === undefined) return fail(400, "INVALID_BODY", "revision and baseRevision are required");
	try {
		const ip = clientIp(request);
		const saved = await restoreRevision(ctx.emdash.db, codeOptions(ctx.emdash), { revision, baseRevision, by: ctx.actor, ...(ip ? { ip } : {}), ...(body.confirmIssuerChange === true ? { confirmIssuerChange: true } : {}) });
		return json({ revision: saved.revision, active: saved });
	} catch (error) {
		return handleError(error);
	}
};
