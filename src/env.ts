/**
 * Read the client credentials at request time.
 *
 * On Cloudflare Workers the env comes from EmDash's `virtual:emdash/env`
 * (the Worker env); on Node, from `process.env`. Secrets are never read
 * from `import.meta.env`, which Vite inlines into the build.
 *
 * A value is either a string (Worker secret, Node env var) or a Cloudflare
 * Secrets Store binding, read with `await binding.get()`.
 */

import { parseClientKey, type ClientKey } from "./keys.js";
import type { ResolvedOptions } from "./options.js";

type EnvLike = Record<string, unknown>;

export interface ClientCredentials {
	clientId: string;
	/** For client_secret_basic / client_secret_post. */
	clientSecret?: string;
	/** For private_key_jwt and signed request objects. */
	key?: ClientKey;
	/** Secret material the login cookie key is derived from. */
	cookieSecret: string;
}

async function platformEnv(): Promise<EnvLike | undefined> {
	try {
		// @ts-ignore - virtual module provided by the EmDash Astro integration
		const mod = (await import("virtual:emdash/env")) as { env?: EnvLike | null };
		return mod.env ?? undefined;
	} catch {
		return undefined;
	}
}

export async function readEnvValue(env: EnvLike, name: string): Promise<string | undefined> {
	const v = env[name];
	if (typeof v === "string") return v || undefined;
	if (v && typeof v === "object" && typeof (v as { get?: unknown }).get === "function") {
		const s = await (v as { get(): Promise<unknown> }).get();
		return typeof s === "string" && s ? s : undefined;
	}
	return undefined;
}

export async function getRuntimeEnv(): Promise<EnvLike> {
	const platform = await platformEnv();
	if (platform) return platform;
	return typeof process !== "undefined" ? (process.env as EnvLike) : {};
}

const KEY_CACHE = Symbol.for("emdash-auth-oidc:client-key");

/** Parse the private key once per isolate (per distinct value). */
async function cachedKey(json: string): Promise<ClientKey> {
	const g = globalThis as Record<symbol, unknown>;
	const hit = g[KEY_CACHE] as { json: string; key: ClientKey } | undefined;
	if (hit && hit.json === json) return hit.key;
	const key = await parseClientKey(json);
	g[KEY_CACHE] = { json, key };
	return key;
}

/**
 * Credentials needed by the configured client authentication method, or
 * null when any of them is missing.
 */
export async function readClientCredentials(
	options: Pick<ResolvedOptions, "clientIdEnvVar" | "clientSecretEnvVar" | "privateKeyEnvVar" | "tokenEndpointAuthMethod" | "signedRequestObject"> & Partial<Pick<ResolvedOptions, "clientId">>,
	env?: EnvLike,
): Promise<ClientCredentials | null> {
	const source = env ?? (await getRuntimeEnv());
	// The environment wins over a client ID set in code or the admin page.
	const clientId = (await readEnvValue(source, options.clientIdEnvVar)) ?? options.clientId;
	if (!clientId) return null;
	const needsKey = options.tokenEndpointAuthMethod === "private_key_jwt" || options.signedRequestObject;
	const needsSecret = options.tokenEndpointAuthMethod !== "private_key_jwt";
	const keyJson = needsKey ? await readEnvValue(source, options.privateKeyEnvVar) : undefined;
	const clientSecret = needsSecret ? await readEnvValue(source, options.clientSecretEnvVar) : undefined;
	if ((needsKey && !keyJson) || (needsSecret && !clientSecret)) return null;
	return {
		clientId,
		...(clientSecret ? { clientSecret } : {}),
		...(keyJson ? { key: await cachedKey(keyJson) } : {}),
		cookieSecret: clientSecret ?? keyJson!,
	};
}

/** Public JWK of the client key, if one is configured (for the JWKS route). */
export async function readPublicKey(options: Pick<ResolvedOptions, "privateKeyEnvVar">, env?: EnvLike) {
	const source = env ?? (await getRuntimeEnv());
	const json = await readEnvValue(source, options.privateKeyEnvVar);
	return json ? (await cachedKey(json)).publicJwk : null;
}

/** Which credentials are present (never their values), for the admin page. */
export async function credentialStatus(options: Pick<ResolvedOptions, "clientIdEnvVar" | "clientSecretEnvVar" | "privateKeyEnvVar">, env?: EnvLike) {
	const source = env ?? (await getRuntimeEnv());
	const keyJson = await readEnvValue(source, options.privateKeyEnvVar);
	let key: { kid: string; alg: string } | { error: string } | null = null;
	if (keyJson) {
		try {
			const k = await cachedKey(keyJson);
			key = { kid: k.kid, alg: k.alg };
		} catch (error) {
			key = { error: error instanceof Error ? error.message : "invalid key" };
		}
	}
	return {
		clientIdFromEnv: (await readEnvValue(source, options.clientIdEnvVar)) ?? null,
		clientSecretSet: Boolean(await readEnvValue(source, options.clientSecretEnvVar)),
		privateKey: key,
	};
}
