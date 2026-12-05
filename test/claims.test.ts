import { describe, expect, it } from "vitest";

import { groupsFromClaims, profileFromClaims } from "../src/claims.js";
import { resolveOptions } from "../src/options.js";

const opts = (o: Record<string, unknown> = {}) => resolveOptions({ issuer: "https://idp.test", ...o });

describe("claims across providers", () => {
	it("reads Keycloak realm roles by dotted path", () => {
		const claims = { realm_access: { roles: ["cms-admin", "offline_access"] } };
		expect(groupsFromClaims(claims, opts({ groupsClaim: "realm_access.roles" }))).toEqual(["cms-admin", "offline_access"]);
	});

	it("prefers an exact namespaced claim name (Auth0) over a dotted path", () => {
		const claims = { "https://example.org/groups": ["editors"] };
		expect(groupsFromClaims(claims, opts({ groupsClaim: "https://example.org/groups" }))).toEqual(["editors"]);
	});

	it("takes role names from an object-valued claim (Zitadel)", () => {
		const claims = { "urn:zitadel:iam:org:project:roles": { admin: { "1": "org" }, editor: { "1": "org" } } };
		expect(groupsFromClaims(claims, opts({ groupsClaim: "urn:zitadel:iam:org:project:roles" }))).toEqual(["admin", "editor"]);
	});

	it("splits a single-string groups claim only when a separator is set", () => {
		expect(groupsFromClaims({ groups: "a; b" }, opts())).toEqual(["a; b"]);
		expect(groupsFromClaims({ groups: "a; b" }, opts({ groupsSeparator: ";" }))).toEqual(["a", "b"]);
	});

	it("uses another claim as email when configured (Entra preferred_username)", () => {
		const p = profileFromClaims({ sub: "s", preferred_username: "Alice@Contoso.com" }, opts({ emailClaim: "preferred_username", emailVerified: true }));
		expect(p).toMatchObject({ email: "alice@contoso.com", emailVerified: true });
	});

	it("treats a missing or false email_verified as unverified unless configured", () => {
		expect(profileFromClaims({ sub: "s", email: "a@b.test" }, opts()).emailVerified).toBe(false);
		expect(profileFromClaims({ sub: "s", email: "a@b.test", email_verified: "false" }, opts()).emailVerified).toBe(false);
		expect(profileFromClaims({ sub: "s", email: "a@b.test" }, opts({ emailVerified: true })).emailVerified).toBe(true);
	});

	it("lets an explicit email_verified: false win over emailVerified: true", () => {
		expect(profileFromClaims({ sub: "s", email: "a@b.test", email_verified: false }, opts({ emailVerified: true })).emailVerified).toBe(false);
		expect(profileFromClaims({ sub: "s", email: "a@b.test", email_verified: "false" }, opts({ emailVerified: true })).emailVerified).toBe(false);
	});

	it("never trusts the email with emailVerified: false", () => {
		expect(profileFromClaims({ sub: "s", email: "a@b.test", email_verified: true }, opts({ emailVerified: false })).emailVerified).toBe(false);
	});

	it("accepts email_verified sent as a string (Cognito)", () => {
		expect(profileFromClaims({ sub: "s", email: "a@b.test", email_verified: "true" }, opts()).emailVerified).toBe(true);
	});
});
