/**
 * Generic OpenID Connect login provider for EmDash.
 *
 * @example
 * ```ts
 * import { oidc, oidcAdmin } from "emdash-auth-oidc";
 *
 * emdash({
 *   authProviders: [oidc()],   // settings from the admin page
 *   plugins: [oidcAdmin()],    // the admin page: Plugins → Single sign-on
 * });
 * ```
 *
 * Any option passed to `oidc({...})` takes precedence over the admin page
 * and is shown there as locked.
 */

import type { AstroIntegration } from "astro";
import type { AuthProviderDescriptor, PluginDescriptor } from "emdash";

import { ADMIN_PLUGIN_ID, ADMIN_PAGES, VERSION } from "./plugin-meta.js";
import { ADMIN_PREFIX, CALLBACK_PATH, INFO_PATH, JWKS_PATH, LOGIN_PATH, PROVIDER_ID, checkOptions, type OidcOptions } from "./options.js";
import { STORAGE } from "./settings-schema.js";

export type { OidcOptions, SigningAlgorithm } from "./options.js";

const PACKAGE = "emdash-auth-oidc";

export function oidc(options: OidcOptions = {}): AuthProviderDescriptor {
	checkOptions(options);
	return {
		id: PROVIDER_ID,
		label: options.label ?? "SSO",
		config: { ...options },
		adminEntry: `${PACKAGE}/admin`,
		routes: [
			{ pattern: LOGIN_PATH, entrypoint: `${PACKAGE}/routes/login.ts` },
			{ pattern: CALLBACK_PATH, entrypoint: `${PACKAGE}/routes/callback.ts` },
			{ pattern: INFO_PATH, entrypoint: `${PACKAGE}/routes/info.ts` },
			{ pattern: JWKS_PATH, entrypoint: `${PACKAGE}/routes/jwks.ts` },
			{ pattern: `${ADMIN_PREFIX}config`, entrypoint: `${PACKAGE}/routes/admin/config.ts` },
			{ pattern: `${ADMIN_PREFIX}history`, entrypoint: `${PACKAGE}/routes/admin/history.ts` },
			{ pattern: `${ADMIN_PREFIX}restore`, entrypoint: `${PACKAGE}/routes/admin/restore.ts` },
			{ pattern: `${ADMIN_PREFIX}events`, entrypoint: `${PACKAGE}/routes/admin/events.ts` },
			{ pattern: `${ADMIN_PREFIX}test`, entrypoint: `${PACKAGE}/routes/admin/test.ts` },
		],
		// Exact paths only: the admin API under the same prefix must stay
		// behind EmDash's session and CSRF checks.
		publicRoutes: [LOGIN_PATH, CALLBACK_PATH, INFO_PATH, JWKS_PATH],
		storage: STORAGE,
	};
}

/**
 * Enforces the `ssoOnly` setting: add to Astro's `integrations: []`, after
 * `emdash()`. It adds a middleware that runs after EmDash's own, so it
 * sees the signed-in user. Without it the setting has no effect, and the
 * admin page says so.
 */
export function oidcGuard(): AstroIntegration {
	return {
		name: `${PACKAGE}/guard`,
		hooks: {
			"astro:config:setup": ({ addMiddleware }) => {
				addMiddleware({ entrypoint: `${PACKAGE}/middleware`, order: "post" });
			},
		},
	};
}

/**
 * The admin page (settings, history, restore, event log), as a plugin:
 * add to `plugins: []`. It declares no capability; the page talks to the
 * provider's own admin API, which requires an administrator.
 */
export function oidcAdmin(): PluginDescriptor {
	return {
		id: ADMIN_PLUGIN_ID,
		displayName: "Single sign-on (OIDC)",
		description: "OpenID Connect login: settings, history and sign-in log",
		version: VERSION,
		format: "native",
		entrypoint: `${PACKAGE}/plugin`,
		adminEntry: `${PACKAGE}/admin-page`,
		adminPages: ADMIN_PAGES,
		capabilities: [],
	};
}
