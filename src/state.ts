/**
 * Per-login state (state, PKCE verifier, nonce, redirect URI, invite),
 * kept in an encrypted HttpOnly cookie on the browser that started the
 * login. Nothing is stored server-side, so an anonymous request to the
 * login route writes nothing to the database.
 *
 * The cookie is the browser binding (RFC 9700 §4.7.1): a callback opened
 * in another browser has no cookie and is refused. It is cleared on the
 * callback, and the provider accepts each code once and only with this
 * login's PKCE verifier.
 */

import { secureCompare } from "@emdash-cms/auth";

import { seal, unseal } from "./keys.js";
import { ROUTE_PREFIX } from "./options.js";

export const STATE_TTL_SECONDS = 10 * 60;
export const STATE_COOKIE = "emdash_oidc_login";
export const STATE_COOKIE_PATH = ROUTE_PREFIX;

export interface LoginState {
	state: string;
	codeVerifier: string;
	nonce: string;
	redirectUri: string;
	inviteToken?: string;
}

export function randomToken(): string {
	const bytes = new Uint8Array(32);
	crypto.getRandomValues(bytes);
	let s = "";
	for (const b of bytes) s += String.fromCharCode(b);
	return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function sealState(data: LoginState, secretMaterial: string): Promise<string> {
	return seal({ ...data }, secretMaterial, STATE_TTL_SECONDS);
}

/** The login state if the cookie decrypts, is unexpired and carries this `state`; otherwise null. */
export async function openState(cookieValue: string | undefined, stateParam: string | null, secretMaterial: string): Promise<LoginState | null> {
	if (!cookieValue || !stateParam) return null;
	const p = await unseal(cookieValue, secretMaterial);
	if (!p) return null;
	const { state, codeVerifier, nonce, redirectUri, inviteToken } = p;
	if (typeof state !== "string" || typeof codeVerifier !== "string" || typeof nonce !== "string" || typeof redirectUri !== "string") return null;
	if (!secureCompare(state, stateParam)) return null;
	return { state, codeVerifier, nonce, redirectUri, ...(typeof inviteToken === "string" ? { inviteToken } : {}) };
}
