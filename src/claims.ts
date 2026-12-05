/**
 * Turn verified claims into an EmDash profile, groups and a role decision.
 */

import type { ResolvedOptions } from "./options.js";

export interface OidcProfile {
	id: string;
	email: string;
	name: string | null;
	avatarUrl: string | null;
	emailVerified: boolean;
}

function str(v: unknown): string | undefined {
	return typeof v === "string" && v.trim() !== "" ? v.trim() : undefined;
}

/**
 * A claim by exact name (Auth0-style namespaced names contain dots), else
 * by dotted path into nested objects (Keycloak `realm_access.roles`).
 */
export function claimAt(claims: Record<string, unknown>, name: string): unknown {
	if (name in claims) return claims[name];
	let cur: unknown = claims;
	for (const part of name.split(".")) {
		if (!cur || typeof cur !== "object" || Array.isArray(cur)) return undefined;
		cur = (cur as Record<string, unknown>)[part];
	}
	return cur;
}

export function profileFromClaims(claims: Record<string, unknown>, options: Pick<ResolvedOptions, "emailVerified" | "emailClaim">): OidcProfile {
	const sub = str(claims.sub);
	if (!sub) throw new Error("Claims have no subject");
	const email = str(claimAt(claims, options.emailClaim));
	if (!email || !email.includes("@")) throw new Error("The provider sent no email address");
	const given = str(claims.given_name);
	const family = str(claims.family_name);
	const name = str(claims.name) ?? ([given, family].filter(Boolean).join(" ") || undefined) ?? str(claims.preferred_username) ?? null;
	const picture = str(claims.picture);
	return {
		id: sub,
		email: email.toLowerCase(),
		name,
		avatarUrl: picture?.startsWith("https://") ? picture : null,
		emailVerified: isEmailVerified(claims.email_verified, options.emailVerified),
	};
}

/**
 * The provider's `email_verified` claim decides when present (some
 * providers, AWS Cognito, send it as a string). When absent, the
 * `emailVerified` option decides; an explicit `false` from the provider
 * always wins, and `emailVerified: false` never trusts the claim.
 */
function isEmailVerified(claim: unknown, trust: boolean | undefined): boolean {
	if (trust === false) return false;
	if (claim === false || claim === "false") return false;
	if (claim === true || claim === "true") return true;
	return trust === true;
}

export function groupsFromClaims(claims: Record<string, unknown>, options: Pick<ResolvedOptions, "groupsClaim" | "groupsSeparator">): string[] {
	const raw = claimAt(claims, options.groupsClaim);
	let groups: string[] = [];
	if (Array.isArray(raw)) {
		groups = raw.filter((g): g is string => typeof g === "string");
	} else if (typeof raw === "string") {
		groups = options.groupsSeparator ? raw.split(options.groupsSeparator) : [raw];
	} else if (raw && typeof raw === "object") {
		// Role maps keyed by role name (e.g. Zitadel project roles).
		groups = Object.keys(raw);
	}
	return [...new Set(groups.map((g) => g.trim()).filter(Boolean))];
}

export interface AccessDecision {
	/** User may sign in at all: no allowedGroups, or in one of them or in a roleMapping group. */
	allowed: boolean;
	/** User is in allowedGroups or a roleMapping group: may be auto-provisioned. */
	provisionable: boolean;
	/** Highest mapped role, or undefined when no mapped group matches. */
	mappedRole: number | undefined;
}

export function decideAccess(groups: string[], options: Pick<ResolvedOptions, "allowedGroups" | "roleMapping">): AccessDecision {
	const set = new Set(groups);
	const inAllowed = options.allowedGroups.some((g) => set.has(g));
	let mappedRole: number | undefined;
	for (const [group, level] of Object.entries(options.roleMapping)) {
		if (set.has(group) && (mappedRole === undefined || level > mappedRole)) mappedRole = level;
	}
	return {
		allowed: options.allowedGroups.length === 0 || inAllowed || mappedRole !== undefined,
		provisionable: inAllowed || mappedRole !== undefined,
		mappedRole,
	};
}

/** Whether any mapped group grants Admin; then only such users may complete first-run setup. */
export function hasAdminMapping(options: Pick<ResolvedOptions, "roleMapping">): boolean {
	return Object.values(options.roleMapping).includes(50);
}
