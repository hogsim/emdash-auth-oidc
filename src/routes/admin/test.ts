/**
 * POST /_emdash/api/auth/oidc/admin/test  { settings? }
 *     check the provider against the given (unsaved) or current settings:
 *     discovery, PKCE, algorithms, client authentication, credentials.
 *     Nothing is saved.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { handleError, json, readJson, requireAdmin } from "../../admin-api.js";
import { parseMetadata, discoveryUrl } from "../../discovery.js";
import { readClientCredentials } from "../../env.js";
import { resolveOptions } from "../../options.js";
import { codeOptions } from "../../runtime.js";
import { loadActive, mergeOptions, sanitizeSettings } from "../../settings.js";

interface Check {
	id: string;
	ok: boolean;
	level: "error" | "warning" | "info";
	message: string;
}

export const POST: APIRoute = async ({ request, locals }) => {
	const ctx = requireAdmin(locals);
	if (ctx instanceof Response) return ctx;
	const body = await readJson(request);
	if (body instanceof Response) return body;
	try {
		const settings = body.settings !== undefined ? sanitizeSettings(body.settings) : (await loadActive(ctx.emdash.db))?.settings;
		const options = resolveOptions(mergeOptions(codeOptions(ctx.emdash), settings));
		const checks: Check[] = [];
		const add = (id: string, ok: boolean, level: Check["level"], message: string) => checks.push({ id, ok, level, message });

		let doc: Record<string, unknown> | null = null;
		try {
			const res = await fetch(discoveryUrl(options.issuer), { headers: { Accept: "application/json" }, redirect: "manual", signal: AbortSignal.timeout(10_000) });
			if (!res.ok) throw new Error(`HTTP ${res.status}`);
			doc = (await res.json()) as Record<string, unknown>;
			parseMetadata(options.issuer, doc);
			add("discovery", true, "info", "Discovery document found and issuer matches");
		} catch (error) {
			add("discovery", false, "error", `Discovery failed: ${error instanceof Error ? error.message : String(error)}`);
		}

		if (doc) {
			const list = (k: string) => (Array.isArray(doc![k]) ? (doc![k] as unknown[]).filter((x): x is string => typeof x === "string") : undefined);
			const pkce = list("code_challenge_methods_supported");
			add("pkce", !pkce || pkce.includes("S256"), pkce && !pkce.includes("S256") ? "error" : "info", pkce ? `PKCE methods: ${pkce.join(", ")}` : "PKCE methods not advertised (S256 is sent anyway)");
			const algs = list("id_token_signing_alg_values_supported") ?? [];
			const common = options.algorithms.filter((a) => algs.includes(a));
			add("algorithms", common.length > 0, common.length > 0 ? "info" : "error", common.length > 0 ? `ID token algorithm accepted: ${common.join(", ")}` : `None of ${options.algorithms.join(", ")} is advertised (provider: ${algs.join(", ") || "none"})`);
			if (algs.includes("none")) add("alg-none", false, "warning", "The provider advertises the 'none' algorithm; the module refuses it, but disable it at the provider");
			const methods = list("token_endpoint_auth_methods_supported");
			const advertised = !methods || methods.includes(options.tokenEndpointAuthMethod);
			add("client-auth", advertised, advertised ? "info" : "warning", advertised ? `Client authentication ${options.tokenEndpointAuthMethod} supported` : `${options.tokenEndpointAuthMethod} is not advertised (provider: ${methods!.join(", ")}); some providers accept it anyway`);
			if (options.signedRequestObject) {
				const ok = doc.request_parameter_supported === true;
				add("request-object", ok, ok ? "info" : "warning", ok ? "Signed request objects supported" : "The provider does not advertise request_parameter_supported");
			}
			add("iss", true, "info", doc.authorization_response_iss_parameter_supported === true ? "The provider sends iss in authorization responses (checked)" : "iss in authorization responses not advertised (checked when present)");
		}

		const credentials = await readClientCredentials(options).catch((error: unknown) => {
			add("credentials", false, "error", `Client credentials invalid: ${error instanceof Error ? error.message : String(error)}`);
			return undefined;
		});
		if (credentials === null) {
			add("credentials", false, "error", options.tokenEndpointAuthMethod === "private_key_jwt" || options.signedRequestObject ? `Missing client ID or private key (${options.privateKeyEnvVar})` : `Missing client ID or client secret (${options.clientSecretEnvVar})`);
		} else if (credentials) {
			add("credentials", true, "info", `Client ID ${credentials.clientId}${credentials.key ? `, key ${credentials.key.kid} (${credentials.key.alg})` : ""}`);
		}

		return json({ ok: checks.every((c) => c.ok || c.level !== "error"), checks });
	} catch (error) {
		return handleError(error);
	}
};
