/**
 * GET /_emdash/api/auth/oidc/admin/config  current settings, what code locks,
 *     effective options, URLs to register at the provider, credential status
 * PUT /_emdash/api/auth/oidc/admin/config  { settings, baseRevision, note? }
 *     save a new revision (409 if someone else saved since baseRevision)
 */

import type { APIRoute } from "astro";
import { guardInstalled } from "../../guard.js";
import { getPublicOrigin } from "emdash/api/route-utils";

export const prerender = false;

import { handleError, intParam, json, fail, readJson, requireAdmin } from "../../admin-api.js";
import { credentialStatus, readClientCredentials } from "../../env.js";
import { CALLBACK_PATH, EDITABLE_OPTIONS, JWKS_PATH, LOGIN_PATH, resolveOptions } from "../../options.js";
import { clientIp, codeOptions } from "../../runtime.js";
import { codeLocked, effectiveOptions, loadActive, saveSettings } from "../../settings.js";

export const GET: APIRoute = async ({ request, locals }) => {
	const ctx = requireAdmin(locals);
	if (ctx instanceof Response) return ctx;
	try {
		const code = codeOptions(ctx.emdash);
		const active = await loadActive(ctx.emdash.db);
		let effective = null;
		let configError: string | null = null;
		try {
			effective = effectiveOptions(code, active?.settings);
		} catch (error) {
			configError = error instanceof Error ? error.message : String(error);
		}
		const locked = codeLocked(code) as Record<string, unknown>;
		const origin = getPublicOrigin(new URL(request.url), ctx.emdash.config as never);
		const defaults = resolveOptions({ issuer: "https://issuer.invalid" }) as unknown as Record<string, unknown>;
		// Ready = valid settings and every credential the chosen method needs.
		const ready = effective ? Boolean(await readClientCredentials(effective).catch(() => null)) : false;
		const credentials = await credentialStatus(effective ?? resolveOptions({ ...code, issuer: "https://issuer.invalid" }));
		return json({
			revision: active?.revision ?? 0,
			active,
			settings: active?.settings ?? {},
			locked: Object.fromEntries(EDITABLE_OPTIONS.filter((k) => k in locked).map((k) => [k, locked[k]])),
			defaults: Object.fromEntries(EDITABLE_OPTIONS.filter((k) => k !== "issuer").map((k) => [k, defaults[k]])),
			effective,
			configError,
			ready,
			guardInstalled: guardInstalled(),
			envVars: {
				clientId: effective?.clientIdEnvVar ?? code.clientIdEnvVar ?? "EMDASH_OIDC_CLIENT_ID",
				clientSecret: effective?.clientSecretEnvVar ?? code.clientSecretEnvVar ?? "EMDASH_OIDC_CLIENT_SECRET",
				privateKey: effective?.privateKeyEnvVar ?? code.privateKeyEnvVar ?? "EMDASH_OIDC_PRIVATE_KEY",
			},
			credentials,
			urls: {
				redirectUri: new URL(CALLBACK_PATH, origin).toString(),
				jwksUri: new URL(JWKS_PATH, origin).toString(),
				login: new URL(LOGIN_PATH, origin).toString(),
			},
		});
	} catch (error) {
		return handleError(error);
	}
};

export const PUT: APIRoute = async ({ request, locals }) => {
	const ctx = requireAdmin(locals);
	if (ctx instanceof Response) return ctx;
	const body = await readJson(request);
	if (body instanceof Response) return body;
	const baseRevision = intParam(body.baseRevision);
	if (baseRevision === undefined) return fail(400, "INVALID_BODY", "baseRevision is required");
	try {
		const ip = clientIp(request);
		const saved = await saveSettings(ctx.emdash.db, codeOptions(ctx.emdash), {
			settings: body.settings,
			baseRevision,
			by: ctx.actor,
			...(typeof body.note === "string" ? { note: body.note } : {}),
			...(ip ? { ip } : {}),
			...(body.confirmIssuerChange === true ? { confirmIssuerChange: true } : {}),
		});
		return json({ revision: saved.revision, active: saved });
	} catch (error) {
		return handleError(error);
	}
};
