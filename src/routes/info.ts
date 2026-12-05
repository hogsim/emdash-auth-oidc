/**
 * GET /_emdash/api/auth/oidc/info
 *
 * Public, non-secret details the login button needs: its label.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { getOptions, type EmdashLocals } from "../runtime.js";

export const GET: APIRoute = async ({ locals }) => {
	const emdash = (locals as { emdash?: EmdashLocals }).emdash;
	let label = "SSO";
	try {
		if (emdash) label = (await getOptions(emdash)).label;
	} catch {
		// Misconfiguration surfaces on login; the button keeps its default label.
	}
	return Response.json({ label }, { headers: { "Cache-Control": "public, max-age=300" } });
};
