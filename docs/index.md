---
title: emdash-auth-oidc
description: Generic OpenID Connect login provider for EmDash CMS.
---

# emdash-auth-oidc

`emdash-auth-oidc` adds an OpenID Connect (OIDC) "Sign in with…"
button to the EmDash admin. It works with any standard OpenID Provider
(LemonLDAP::NG, Keycloak, Authentik, Zitadel…) and maps provider groups to
EmDash roles.

Status: 0.2.0, not published. Requires EmDash 1.7.0 or later.

## Quick start

```js title="astro.config.mjs"
import emdash from "emdash/astro";
import { oidc, oidcAdmin, oidcGuard } from "emdash-auth-oidc";

export default defineConfig({
	integrations: [
		emdash({
			// database, storage…
			authProviders: [oidc()],
			plugins: [oidcAdmin()],
		}),
		oidcGuard(), // optional: enforces "SSO only" for linked accounts
	],
});
```

Then, in the admin, **Plugins → Single sign-on**: enter the issuer, client
ID, groups and roles, test the connection, save. The page starts with a
checklist of what is still missing. Every save is a revision
that can be restored, and sign-ins are logged (see [Admin page](admin.md)).

Options can also be given in code, `oidc({ issuer: "…", roleMapping: {…} })`:
they take precedence and show as locked in the admin page.

Secrets stay out of the admin page and the database. Set them as runtime
secrets; the private key is piped, never printed:

```
npm run keygen --silent | npx wrangler secret put EMDASH_OIDC_PRIVATE_KEY
npx wrangler secret put EMDASH_OIDC_CLIENT_SECRET   # only for client_secret_* methods
```

The admin page shows the two URLs to register at the provider:

```
Redirect URI: https://<site>/_emdash/api/auth/oidc/callback
JWKS URI:     https://<site>/_emdash/api/auth/oidc/jwks
```

## Pages

- [Admin page](admin.md): settings, history and restore, event log, admin API
- [Setup](setup.md): options, client key and secrets, recommended provider settings, Cloudflare hardening
- [Providers](providers.md): Keycloak, LemonLDAP::NG, Okta, Entra ID, Auth0, Zitadel…; what is tested
- [Architecture](architecture.md): login flow, security checks, how users and roles are resolved
