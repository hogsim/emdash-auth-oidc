/**
 * Map a verified OIDC identity to an EmDash user: first-run admin, invite,
 * existing account, or auto-provisioning, then role and name sync.
 */

import {
	acceptInviteViaOAuth,
	findOrCreateOAuthUser,
	OAuthError,
	toRoleLevel,
	type AuthAdapter,
	type User,
} from "@emdash-cms/auth";
import {
	clearFirstAdminClaim,
	createFirstAdmin,
	finalizeSetup,
	findClaimedFirstAdmin,
	OptionsRepository,
} from "emdash/api/route-utils";
import type { Kysely } from "kysely";

import { decideAccess, hasAdminMapping, type OidcProfile } from "./claims.js";
import { PROVIDER_ID, type ResolvedOptions } from "./options.js";

/** Refusal with a stable code for the login page. */
export class OidcAccessError extends Error {
	constructor(
		public code: "not_allowed" | "not_in_group" | "setup_requires_admin_group",
		message: string,
	) {
		super(message);
		this.name = "OidcAccessError";
	}
}

export interface ResolveUserInput {
	profile: OidcProfile;
	groups: string[];
	inviteToken?: string;
}

async function isSetupComplete(db: Kysely<any>): Promise<boolean> {
	const v = await new OptionsRepository(db).get("emdash:setup_complete");
	return v === true || v === "true";
}

export async function resolveUser(
	db: Kysely<any>,
	adapter: AuthAdapter,
	options: ResolvedOptions,
	{ profile, groups, inviteToken }: ResolveUserInput,
): Promise<User> {
	const access = decideAccess(groups, options);
	if (!access.allowed) {
		throw new OidcAccessError("not_allowed", "Your account is not in a group allowed to sign in");
	}

	if (inviteToken) {
		return acceptInviteViaOAuth(adapter, PROVIDER_ID, profile, inviteToken);
	}

	if (!(await isSetupComplete(db))) {
		return createOrResumeFirstAdmin(db, adapter, options, profile, access.mappedRole);
	}

	let user: User;
	try {
		user = await findOrCreateOAuthUser(
			adapter,
			PROVIDER_ID,
			profile,
			async () => {
				if (!options.autoProvision || !access.provisionable) return null;
				return { allowed: true, role: toRoleLevel(access.mappedRole ?? options.defaultRole) };
			},
			{ requireVerifiedEmail: true },
		);
	} catch (error) {
		// EmDash says "email domain"; the real reason here is a missing group.
		if (error instanceof OAuthError && error.code === "signup_not_allowed" && options.autoProvision && !access.provisionable && !(await adapter.getUserByEmail(profile.email))) {
			throw new OidcAccessError("not_in_group", "Your account is not in a group that may sign up to this site");
		}
		throw error;
	}

	const update: { role?: ReturnType<typeof toRoleLevel>; name?: string } = {};
	if (options.syncRoles) {
		const role = toRoleLevel(access.mappedRole ?? options.defaultRole);
		if (role !== user.role) update.role = role;
	}
	if (options.syncName && profile.name && profile.name !== user.name) update.name = profile.name;
	if (Object.keys(update).length) {
		await adapter.updateUser(user.id, update);
		user = { ...user, ...update };
	}
	return user;
}

/**
 * During first-run setup the first user becomes Admin. When the options
 * map a group to Admin, only a member of such a group may claim it, so a
 * stranger reaching an unconfigured site first cannot take it over.
 */
async function createOrResumeFirstAdmin(
	db: Kysely<any>,
	adapter: AuthAdapter,
	options: ResolvedOptions,
	profile: OidcProfile,
	mappedRole: number | undefined,
): Promise<User> {
	if (hasAdminMapping(options) && mappedRole !== 50) {
		throw new OidcAccessError("setup_requires_admin_group", "Only a member of an admin group can complete setup");
	}
	const claim = { provider: PROVIDER_ID, providerAccountId: profile.id };

	const resumed = await findClaimedFirstAdmin(db, claim);
	let user: User | null;
	if (resumed) {
		if (!(await adapter.getOAuthAccount(PROVIDER_ID, profile.id))) {
			await adapter.createOAuthAccount({ ...claim, userId: resumed });
		}
		user = await adapter.getUserById(resumed);
	} else {
		user = await findOrCreateOAuthUser(adapter, PROVIDER_ID, profile, async () => ({
			allowed: true,
			role: toRoleLevel(50),
			createUser: async (newUser, account) => {
				const admin = await createFirstAdmin(db, {
					email: newUser.email,
					name: newUser.name ?? null,
					avatarUrl: newUser.avatarUrl,
					emailVerified: newUser.emailVerified,
					claim: account,
				});
				const id = admin?.id ?? (await findClaimedFirstAdmin(db, account));
				return id ? adapter.getUserById(id) : null;
			},
		}));
	}
	if (!user) throw new OAuthError("user_not_found", "First admin not found");
	await clearFirstAdminClaim(db, user.id);
	await finalizeSetup(db);
	return user;
}
