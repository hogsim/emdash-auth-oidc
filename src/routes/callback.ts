/**
 * GET /_emdash/api/auth/oidc/callback
 *
 * Completes the authorization code flow: checks state against the
 * browser's login cookie and the response `iss` (RFC 9207), exchanges the
 * code with the PKCE verifier, verifies the ID token, maps the identity to
 * an EmDash user and starts a session.
 */

import type { APIRoute } from "astro";

export const prerender = false;

import { OAuthError } from "@emdash-cms/auth";
import { createKyselyAdapter } from "@emdash-cms/auth/adapters/kysely";

import { claimAt, groupsFromClaims, profileFromClaims } from "../claims.js";
import { discover } from "../discovery.js";
import { readClientCredentials } from "../env.js";
import { markSsoSession } from "../guard.js";
import { OidcConfigError } from "../options.js";
import { clientIp, getOptions, loginError, redirectTo, startUserSession, type EmdashLocals } from "../runtime.js";
import { logEvent, type OidcEvent } from "../settings.js";
import { openState, STATE_COOKIE, STATE_COOKIE_PATH } from "../state.js";
import { exchangeCode, fetchUserInfo, OidcTokenError, verifyIdToken } from "../tokens.js";
import { OidcAccessError, resolveUser } from "../users.js";

const OAUTH_MESSAGES: Record<string, string> = {
	signup_not_allowed: "Your account cannot sign in to this site. Please contact an administrator.",
	user_not_found: "Your account was not found. It may have been deleted.",
	invite_invalid: "This invite link is invalid or has expired.",
	invite_email_mismatch: "This invite was sent to a different email address than your account.",
	invite_email_unverified: "Your email address is not verified by the identity provider.",
};

export const GET: APIRoute = async ({ request, locals, session, cookies }) => {
	const emdash = (locals as { emdash?: EmdashLocals }).emdash;
	if (!emdash?.db) return loginError("server_error", "Database not configured");
	if (!session) return loginError("server_error", "Sessions are not available");

	const url = new URL(request.url);
	const loginCookie = cookies.get(STATE_COOKIE)?.value;
	cookies.delete(STATE_COOKIE, { path: STATE_COOKIE_PATH });

	// What the provider sent, logged when a sign-in is refused so the site
	// owner can see why (no tokens or codes).
	let diagnostics: Record<string, unknown> | undefined;
	let email: string | undefined;
	const ip = clientIp(request);
	const record = (event: Omit<OidcEvent, "at">) => {
		const details = { ...(diagnostics ?? {}), ...(event.details ?? {}) };
		return logEvent(emdash.db, { ...event, ...(email ? { email } : {}), ...(ip ? { ip } : {}), ...(Object.keys(details).length ? { details } : {}) });
	};

	const providerError = url.searchParams.get("error");
	if (providerError) {
		// Only the error code is shown: the description is provider-controlled text.
		const code = providerError.replace(/[^\w.-]/g, "").slice(0, 64);
		await record({ type: "signin.refused", code: "oidc_denied", message: `provider error ${code}` });
		return loginError("oidc_denied", `The identity provider refused the sign-in (${code})`);
	}

	try {
		const options = await getOptions(emdash);
		const client = await readClientCredentials(options);
		if (!client) return loginError("provider_not_configured", "OIDC login is not configured");

		const stored = await openState(loginCookie, url.searchParams.get("state"), client.cookieSecret);
		const code = url.searchParams.get("code");
		if (!stored || !code) {
			await record({ type: "signin.error", code: "invalid_state", message: "missing or invalid login state" });
			return loginError("invalid_state", "The sign-in expired or was started in another browser. Please try again.");
		}

		const { metadata, keys } = await discover(options.issuer);
		const iss = url.searchParams.get("iss");
		if ((iss !== null || metadata.authorization_response_iss_parameter_supported) && iss !== options.issuer) {
			await record({ type: "signin.error", code: "invalid_issuer", message: "iss in the authorization response does not match the issuer" });
			return loginError("invalid_issuer", "The sign-in response came from an unexpected issuer.");
		}

		const tokens = await exchangeCode(metadata, options, client, {
			code,
			redirectUri: stored.redirectUri,
			codeVerifier: stored.codeVerifier,
		});
		const idClaims = await verifyIdToken(tokens.idToken, keys, {
			issuer: options.issuer,
			clientId: client.clientId,
			nonce: stored.nonce,
			algorithms: options.algorithms,
			clockToleranceSeconds: options.clockToleranceSeconds,
			requiredAcr: options.requiredAcr,
			maxAgeSeconds: options.maxAgeSeconds,
		});

		// Many providers (LemonLDAP::NG by default) put email and groups in
		// userinfo only. ID token claims win where both carry a value.
		let claims: Record<string, unknown> = idClaims;
		if (claimAt(idClaims, options.emailClaim) === undefined || claimAt(idClaims, options.groupsClaim) === undefined) {
			claims = { ...(await fetchUserInfo(metadata, tokens.accessToken, idClaims.sub)), ...idClaims };
		}

		const profile = profileFromClaims(claims, options);
		email = profile.email;
		const groups = groupsFromClaims(claims, options);
		const known = new Set([...options.allowedGroups, ...Object.keys(options.roleMapping)]);
		const matched = groups.filter((g) => known.has(g));
		diagnostics = {
			groupsReceived: groups.length,
			groupsMatched: matched,
			// The names help find a spelling or format mismatch; only when nothing matched.
			...(matched.length === 0 ? { groups: groups.slice(0, 30) } : {}),
			emailVerifiedClaim: claims.email_verified === undefined ? "absent" : String(claims.email_verified),
			emailVerified: profile.emailVerified,
		};
		const adapter = createKyselyAdapter(emdash.db);
		const user = await resolveUser(emdash.db, adapter, options, { profile, groups, inviteToken: stored.inviteToken });

		if (user.disabled) {
			await record({ type: "signin.refused", userId: user.id, code: "account_disabled", message: "Account disabled" });
			return loginError("account_disabled", "Account disabled");
		}

		await startUserSession(emdash.db, session, user.id);
		markSsoSession(session, user.id);
		await record({ type: "signin.success", userId: user.id, details: { role: user.role, ...(diagnostics ?? {}) } });
		return redirectTo("/_emdash/admin");
	} catch (error) {
		if (error instanceof OidcAccessError) {
			console.warn("[oidc] sign-in refused:", error.code, error.message, JSON.stringify(diagnostics));
			await record({ type: "signin.refused", code: error.code, message: error.message });
			return loginError(error.code, error.message);
		}
		if (error instanceof OAuthError) {
			console.warn("[oidc] sign-in refused:", error.code, error.message, JSON.stringify(diagnostics));
			await record({ type: "signin.refused", code: error.code, message: error.message });
			return loginError(error.code, OAUTH_MESSAGES[error.code] ?? "Sign-in failed. Please try again.");
		}
		if (error instanceof OidcConfigError) {
			console.error("[oidc] configuration incomplete or invalid:", error.message);
			return loginError("provider_not_configured", "OIDC login is not configured");
		}
		if (error instanceof OidcTokenError) {
			console.error("[oidc] token rejected:", error.message);
			await record({ type: "signin.error", code: "oidc_token_invalid", message: error.message });
			return loginError("oidc_token_invalid", "The identity provider's response could not be verified.");
		}
		console.error("[oidc] callback failed:", error);
		await record({ type: "signin.error", code: "oidc_error", message: error instanceof Error ? error.message.slice(0, 300) : "unknown error" });
		return loginError("oidc_error", "Sign-in failed. Please try again.");
	}
};
