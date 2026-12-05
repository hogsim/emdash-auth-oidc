/**
 * GET /_emdash/api/auth/oidc/jwks
 *
 * The client's public signing key, for the provider to verify
 * private_key_jwt assertions and signed request objects. Register this
 * URL as the client's JWKS URI so a key rotation needs no provider change.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { readPublicKey } from "../env.js";
import { codeOptions, type EmdashLocals } from "../runtime.js";

export const GET: APIRoute = async ({ locals }) => {
	const emdash = (locals as { emdash?: EmdashLocals }).emdash;
	let keys: unknown[] = [];
	try {
		if (emdash) {
			// Needs only the key: served even before the issuer is configured, so
			// the client can be registered at the provider first.
			const jwk = await readPublicKey({ privateKeyEnvVar: codeOptions(emdash).privateKeyEnvVar ?? "EMDASH_OIDC_PRIVATE_KEY" });
			if (jwk) keys = [jwk];
		}
	} catch (error) {
		console.error("[oidc] client key unavailable:", error);
	}
	return Response.json({ keys }, { headers: { "Cache-Control": "public, max-age=300" } });
};
