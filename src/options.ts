/**
 * Provider options and their resolved form.
 *
 * Options are plain data: EmDash serializes them into its runtime config,
 * so they must survive JSON (no functions, no class instances).
 */

export const PROVIDER_ID = "oidc";
export const ROUTE_PREFIX = `/_emdash/api/auth/${PROVIDER_ID}/`;
export const LOGIN_PATH = `${ROUTE_PREFIX}login`;
export const CALLBACK_PATH = `${ROUTE_PREFIX}callback`;
export const INFO_PATH = `${ROUTE_PREFIX}info`;
export const JWKS_PATH = `${ROUTE_PREFIX}jwks`;
/** Admin API, not public: session, CSRF header and an administrator required. */
export const ADMIN_PREFIX = `${ROUTE_PREFIX}admin/`;

/** Asymmetric JWS algorithms accepted for ID tokens. `none` and HS* never are. */
export const ALLOWED_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"] as const;
export type SigningAlgorithm = (typeof ALLOWED_ALGORITHMS)[number];

export const ROLE_LEVELS = [10, 20, 30, 40, 50] as const;

export interface OidcOptions {
	/**
	 * Issuer URL exactly as the provider publishes it in its discovery
	 * document. Required, here or in the admin settings page.
	 */
	issuer?: string;
	/**
	 * Client ID. The `clientIdEnvVar` environment variable, when set, takes
	 * precedence; otherwise this value (here or from the admin settings page).
	 */
	clientId?: string;
	/** Text of the login button. @default "SSO" */
	label?: string;
	/** Environment variable holding the client ID. @default "EMDASH_OIDC_CLIENT_ID" */
	clientIdEnvVar?: string;
	/**
	 * Environment variable holding the client secret: a string, or a
	 * Cloudflare Secrets Store binding. @default "EMDASH_OIDC_CLIENT_SECRET"
	 */
	clientSecretEnvVar?: string;
	/**
	 * How the client authenticates at the token endpoint. `private_key_jwt`
	 * (RFC 7523) signs an assertion with the client's private key instead of
	 * sending a shared secret, and is the recommended choice.
	 * @default "client_secret_basic"
	 */
	tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post" | "private_key_jwt";
	/**
	 * Environment variable holding the client's private key as a JWK (JSON,
	 * with `kid` and an asymmetric `alg`), for `private_key_jwt` and signed
	 * request objects. Its public half is served at
	 * `/_emdash/api/auth/oidc/jwks`. @default "EMDASH_OIDC_PRIVATE_KEY"
	 */
	privateKeyEnvVar?: string;
	/**
	 * `aud` of the private_key_jwt assertion: the token endpoint URL (OpenID
	 * Connect Core §9) or the issuer (FAPI 2.0). @default "token_endpoint"
	 */
	clientAssertionAudience?: "token_endpoint" | "issuer";
	/** Send the authorization request as a signed request object (RFC 9101). @default false */
	signedRequestObject?: boolean;
	/** `acr_values` to request, most preferred first, e.g. a two-factor level. */
	acrValues?: string[];
	/** If set, the ID token's `acr` must be one of these. */
	requiredAcr?: string[];
	/** Ask for a fresh authentication when the provider session is older (`max_age`), and check `auth_time`. */
	maxAgeSeconds?: number;
	/** Scopes requested. `openid` is always included. @default ["openid", "email", "profile"] */
	scopes?: string[];
	/** Accepted ID token signature algorithms, a subset of the asymmetric ones. @default ["RS256"] */
	algorithms?: SigningAlgorithm[];
	/**
	 * Claim carrying the user's email: the exact claim name, else a dotted
	 * path. Use `preferred_username` or `upn` for Microsoft Entra ID.
	 * @default "email"
	 */
	emailClaim?: string;
	/**
	 * Claim carrying the user's groups or roles: the exact claim name, else
	 * a dotted path (e.g. `realm_access.roles`). An array, a string (see
	 * `groupsSeparator`) or an object keyed by role name. @default "groups"
	 */
	groupsClaim?: string;
	/** Split a string-valued groups claim on this separator, e.g. "; ". */
	groupsSeparator?: string;
	/**
	 * Whether the provider's email addresses count as verified when it sends
	 * no `email_verified` claim. `true`: trust them (a directory whose
	 * addresses are assigned by the organisation); an explicit
	 * `email_verified: false` still wins. `false`: never verified. Unset:
	 * only an `email_verified: true` claim counts. EmDash links an existing
	 * account, accepts an invite or creates a user only for a verified email.
	 */
	emailVerified?: boolean;
	/**
	 * If set, only members of at least one of these groups, or of a
	 * `roleMapping` group, may sign in.
	 */
	allowedGroups?: string[];
	/**
	 * Group name to role level (10 Subscriber … 50 Admin). A user in several
	 * mapped groups gets the highest role.
	 */
	roleMapping?: Record<string, number>;
	/**
	 * Role for a new user who matches `allowedGroups` but no `roleMapping` group.
	 * @default 10 (Subscriber)
	 */
	defaultRole?: number;
	/**
	 * Create EmDash users on first login. Only users in `allowedGroups` or a
	 * `roleMapping` group are created; with neither set, only existing or
	 * invited users can sign in. @default true
	 */
	autoProvision?: boolean;
	/** Set the role from the user's groups on every login. @default false */
	syncRoles?: boolean;
	/** Update the user's name from the provider on every login. @default true */
	syncName?: boolean;
	/**
	 * Accounts linked to this provider may only sign in through it: passkey
	 * registration is refused for them, and a session opened any other way
	 * (passkey, email link, another provider) is closed. Enforced by the
	 * `oidcGuard()` integration. @default false
	 */
	ssoOnly?: boolean;
	/** Allowed clock skew for token time claims, in seconds. @default 60 */
	clockToleranceSeconds?: number;
}

export interface ResolvedOptions {
	issuer: string;
	label: string;
	clientId: string | undefined;
	clientIdEnvVar: string;
	clientSecretEnvVar: string;
	tokenEndpointAuthMethod: "client_secret_basic" | "client_secret_post" | "private_key_jwt";
	privateKeyEnvVar: string;
	clientAssertionAudience: "token_endpoint" | "issuer";
	signedRequestObject: boolean;
	acrValues: string[];
	requiredAcr: string[];
	maxAgeSeconds: number | undefined;
	scopes: string[];
	algorithms: SigningAlgorithm[];
	emailClaim: string;
	groupsClaim: string;
	groupsSeparator: string | undefined;
	emailVerified: boolean | undefined;
	allowedGroups: string[];
	roleMapping: Record<string, number>;
	defaultRole: number;
	autoProvision: boolean;
	syncRoles: boolean;
	syncName: boolean;
	ssoOnly: boolean;
	clockToleranceSeconds: number;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

function isLoopback(url: URL): boolean {
	return url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
}

/** Issuer must be https (http only for loopback, for local testing), with no query or fragment. */
export function checkIssuer(issuer: string): string {
	let url: URL;
	try {
		url = new URL(issuer);
	} catch {
		throw new OidcConfigError(`issuer is not a URL: ${issuer}`);
	}
	if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback(url))) {
		throw new OidcConfigError(`issuer must use https: ${issuer}`);
	}
	if (url.search || url.hash) {
		throw new OidcConfigError(`issuer must not have a query or fragment: ${issuer}`);
	}
	return issuer;
}

/** An invalid option value; the message names the option. */
export class OidcConfigError extends Error {}

/**
 * Options an administrator may set from the admin settings page. The
 * environment variable names stay in code: they decide where secrets are
 * read from.
 */
export const EDITABLE_OPTIONS = [
	"issuer",
	"label",
	"clientId",
	"tokenEndpointAuthMethod",
	"clientAssertionAudience",
	"signedRequestObject",
	"acrValues",
	"requiredAcr",
	"maxAgeSeconds",
	"scopes",
	"algorithms",
	"emailClaim",
	"groupsClaim",
	"groupsSeparator",
	"emailVerified",
	"allowedGroups",
	"roleMapping",
	"defaultRole",
	"autoProvision",
	"syncRoles",
	"syncName",
	"ssoOnly",
	"clockToleranceSeconds",
] as const satisfies readonly (keyof OidcOptions)[];
export type EditableOptions = Pick<OidcOptions, (typeof EDITABLE_OPTIONS)[number]>;

/**
 * Check options given in code, where the issuer may be left to the admin
 * settings page. Throws on an invalid value.
 */
export function checkOptions(options: OidcOptions): void {
	resolveOptions({ ...options, issuer: options.issuer ?? "https://issuer.invalid" });
}

/** Validate options and fill in defaults. Throws on invalid configuration. */
export function resolveOptions(options: OidcOptions): ResolvedOptions {
	if (!options || typeof options.issuer !== "string" || !options.issuer) {
		throw new OidcConfigError("issuer is required");
	}
	const algorithms = options.algorithms ?? ["RS256"];
	if (algorithms.length === 0) throw new OidcConfigError("`algorithms` must not be empty");
	for (const alg of algorithms) {
		if (!(ALLOWED_ALGORITHMS as readonly string[]).includes(alg)) {
			throw new OidcConfigError(`algorithm ${alg} is not allowed (asymmetric algorithms only)`);
		}
	}
	const roleMapping = options.roleMapping ?? {};
	for (const [group, level] of Object.entries(roleMapping)) {
		if (!(ROLE_LEVELS as readonly number[]).includes(level)) {
			throw new OidcConfigError(`roleMapping["${group}"] must be one of ${ROLE_LEVELS.join(", ")}`);
		}
	}
	const defaultRole = options.defaultRole ?? 10;
	if (!(ROLE_LEVELS as readonly number[]).includes(defaultRole)) {
		throw new OidcConfigError(`defaultRole must be one of ${ROLE_LEVELS.join(", ")}`);
	}
	const clientIdEnvVar = options.clientIdEnvVar ?? "EMDASH_OIDC_CLIENT_ID";
	const clientSecretEnvVar = options.clientSecretEnvVar ?? "EMDASH_OIDC_CLIENT_SECRET";
	const privateKeyEnvVar = options.privateKeyEnvVar ?? "EMDASH_OIDC_PRIVATE_KEY";
	for (const name of [clientIdEnvVar, clientSecretEnvVar, privateKeyEnvVar]) {
		if (!ENV_NAME.test(name)) throw new OidcConfigError(`invalid environment variable name ${name}`);
	}
	const methods = ["client_secret_basic", "client_secret_post", "private_key_jwt"];
	if (options.tokenEndpointAuthMethod !== undefined && !methods.includes(options.tokenEndpointAuthMethod)) {
		throw new OidcConfigError(`tokenEndpointAuthMethod must be one of ${methods.join(", ")}`);
	}
	if (options.clientAssertionAudience !== undefined && !["token_endpoint", "issuer"].includes(options.clientAssertionAudience)) {
		throw new OidcConfigError("clientAssertionAudience must be token_endpoint or issuer");
	}
	if (options.clockToleranceSeconds !== undefined && !(Number.isInteger(options.clockToleranceSeconds) && options.clockToleranceSeconds >= 0 && options.clockToleranceSeconds <= 600)) {
		throw new OidcConfigError("clockToleranceSeconds must be an integer between 0 and 600");
	}
	if (options.maxAgeSeconds !== undefined && !(Number.isInteger(options.maxAgeSeconds) && options.maxAgeSeconds >= 0)) {
		throw new OidcConfigError("maxAgeSeconds must be a non-negative integer");
	}
	const scopes = [...new Set(["openid", ...(options.scopes ?? ["email", "profile"])])];
	return {
		issuer: checkIssuer(options.issuer),
		label: options.label ?? "SSO",
		clientId: options.clientId?.trim() || undefined,
		clientIdEnvVar,
		clientSecretEnvVar,
		tokenEndpointAuthMethod: options.tokenEndpointAuthMethod ?? "client_secret_basic",
		privateKeyEnvVar,
		clientAssertionAudience: options.clientAssertionAudience ?? "token_endpoint",
		signedRequestObject: options.signedRequestObject ?? false,
		acrValues: options.acrValues ?? [],
		requiredAcr: options.requiredAcr ?? [],
		maxAgeSeconds: options.maxAgeSeconds,
		scopes,
		algorithms,
		emailClaim: options.emailClaim ?? "email",
		groupsClaim: options.groupsClaim ?? "groups",
		groupsSeparator: options.groupsSeparator,
		emailVerified: options.emailVerified,
		allowedGroups: options.allowedGroups ?? [],
		roleMapping,
		defaultRole,
		autoProvision: options.autoProvision ?? true,
		syncRoles: options.syncRoles ?? false,
		syncName: options.syncName ?? true,
		ssoOnly: options.ssoOnly ?? false,
		clockToleranceSeconds: options.clockToleranceSeconds ?? 60,
	};
}
