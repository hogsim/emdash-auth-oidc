/** Storage collections of the provider (namespace `auth:oidc`). */
export const STORAGE = {
	settings: { indexes: [] as string[] },
	history: { indexes: ["revision"] },
	events: { indexes: ["at", "seq", "type"] },
};
