/**
 * GET /_emdash/api/auth/oidc/login[?invite=<token>]
 *
 * Starts an authorization code flow with PKCE (S256), state and nonce,
 * and redirects the browser to the provider. Nothing is written to the
 * database: the login state travels in an encrypted cookie.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { computeS256Challenge } from "@emdash-cms/auth";
import { getPublicOrigin } from "emdash/api/route-utils";

import { discover } from "../discovery.js";
import { readClientCredentials } from "../env.js";
import { requestObject } from "../keys.js";
import { CALLBACK_PATH } from "../options.js";
import { OidcConfigError } from "../options.js";
import { getOptions, loginError, redirectTo, type EmdashLocals } from "../runtime.js";
import { randomToken, sealState, STATE_COOKIE, STATE_COOKIE_PATH, STATE_TTL_SECONDS } from "../state.js";

const INVITE_PATTERN = /^[A-Za-z0-9_-]{16,256}$/;

export const GET: APIRoute = async ({ request, locals, cookies }) => {
	const emdash = (locals as { emdash?: EmdashLocals }).emdash;
	if (!emdash?.db) return loginError("server_error", "Database not configured");

	try {
		const options = await getOptions(emdash);
		const client = await readClientCredentials(options);
		if (!client) return loginError("provider_not_configured", "OIDC login is not configured");

		const url = new URL(request.url);
		const invite = url.searchParams.get("invite") ?? undefined;
		if (invite !== undefined && !INVITE_PATTERN.test(invite)) {
			return loginError("invite_invalid", "Invalid invite link");
		}

		const { metadata } = await discover(options.issuer);
		const state = randomToken();
		const nonce = randomToken();
		const codeVerifier = randomToken();
		const redirectUri = new URL(CALLBACK_PATH, getPublicOrigin(url, emdash.config as never)).toString();

		cookies.set(STATE_COOKIE, await sealState({ state, codeVerifier, nonce, redirectUri, ...(invite ? { inviteToken: invite } : {}) }, client.cookieSecret), {
			path: STATE_COOKIE_PATH,
			httpOnly: true,
			secure: redirectUri.startsWith("https:"),
			sameSite: "lax",
			maxAge: STATE_TTL_SECONDS,
		});

		const params: Record<string, string> = {
			response_type: "code",
			client_id: client.clientId,
			redirect_uri: redirectUri,
			scope: options.scopes.join(" "),
			state,
			nonce,
			code_challenge: computeS256Challenge(codeVerifier),
			code_challenge_method: "S256",
		};
		if (options.acrValues.length) params.acr_values = options.acrValues.join(" ");
		if (options.maxAgeSeconds !== undefined) params.max_age = String(options.maxAgeSeconds);

		const auth = new URL(metadata.authorization_endpoint);
		if (options.signedRequestObject) {
			if (!client.key) return loginError("provider_not_configured", "Signed requests need a client private key");
			// OpenID Connect Core §6.1: response_type, client_id and scope also go in the query.
			auth.searchParams.set("response_type", params.response_type!);
			auth.searchParams.set("client_id", client.clientId);
			auth.searchParams.set("scope", params.scope!);
			auth.searchParams.set("request", await requestObject(client.key, client.clientId, options.issuer, params));
		} else {
			for (const [k, v] of Object.entries(params)) auth.searchParams.set(k, v);
		}
		return redirectTo(auth.toString());
	} catch (error) {
		if (error instanceof OidcConfigError) {
			console.error("[oidc] configuration incomplete or invalid:", error.message);
			return loginError("provider_not_configured", "OIDC login is not configured");
		}
		console.error("[oidc] login start failed:", error);
		return loginError("oidc_error", "Could not start the sign-in. Please try again.");
	}
};
