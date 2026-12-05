---
title: Setup
description: Options, client keys and secrets, recommended provider settings and deployment hardening.
---

# Setup

## Install

Until the package is published, install from git:

```
npm install github:hogsim/emdash-auth-oidc
```

Peer dependencies: `emdash` >= 1.7.0, `@emdash-cms/auth` >= 1.7.0, `astro`,
`react`, `@cloudflare/kumo` (all already present in an EmDash site).

## Recommended configuration

For a new client, use an asymmetric client key instead of a shared secret
(RFC 9700 §2.5, ANSSI OIDC guide R23) and signed authorization requests
(ANSSI R9):

```js
oidc({
	issuer: "https://auth.example.org",
	label: "Example SSO",
	tokenEndpointAuthMethod: "private_key_jwt",
	signedRequestObject: true,
	roleMapping: { "cms-admins": 50, "cms-editors": 40 },
	syncRoles: true,
});
```

Generate the key straight into the secret store; the private key is never
printed, the public key is (on stderr):

```
npm run keygen --silent | npx wrangler secret put EMDASH_OIDC_PRIVATE_KEY
npx wrangler secret put EMDASH_OIDC_CLIENT_ID
```

The site then serves the public key at
`https://<site>/_emdash/api/auth/oidc/jwks`. Register that URL as the
client's JWKS URI at the provider, so a key rotation needs no change
there: add the new key, deploy, remove the old one.

## Options

Set in the [admin page](admin.md) or in `oidc({...})`; code wins and is
shown as locked. The `*EnvVar` options can only be set in code.

| Option | Default | Description |
|---|---|---|
| `issuer` | required (here or in the admin page) | Issuer URL exactly as in the provider's discovery document |
| `clientId` | none | Client ID; the `clientIdEnvVar` environment variable wins when set |
| `label` | `"SSO"` | Login button text |
| `clientIdEnvVar` | `EMDASH_OIDC_CLIENT_ID` | Env var with the client ID |
| `tokenEndpointAuthMethod` | `client_secret_basic` | `private_key_jwt` (recommended), `client_secret_basic`, `client_secret_post` |
| `privateKeyEnvVar` | `EMDASH_OIDC_PRIVATE_KEY` | Env var with the client's private JWK (`kid` and `alg` required) |
| `clientSecretEnvVar` | `EMDASH_OIDC_CLIENT_SECRET` | Env var with the client secret (secret methods only) |
| `clientAssertionAudience` | `token_endpoint` | `aud` of the client assertion: token endpoint URL, or `issuer` |
| `signedRequestObject` | `false` | Send the authorization request as a signed JWT (RFC 9101) |
| `acrValues` | none | `acr_values` to request, e.g. a two-factor level |
| `requiredAcr` | none | Reject ID tokens whose `acr` is not in this list |
| `maxAgeSeconds` | none | Send `max_age`, reject an `auth_time` older than it |
| `scopes` | `["email", "profile"]` | Scopes besides `openid` (always sent) |
| `algorithms` | `["RS256"]` | Accepted ID token algorithms; asymmetric only (RS*, PS*, ES*, EdDSA) |
| `emailClaim` | `email` | Claim with the email (exact name or dotted path) |
| `groupsClaim` | `groups` | Claim with the groups or roles: exact name or dotted path; array, string or object |
| `groupsSeparator` | none | Split a string groups claim, e.g. `"; "` |
| `emailVerified` | from `email_verified` claim | When the provider sends no `email_verified`: `true` trusts its addresses (directory assigned by the organisation), `false` never does. An explicit `email_verified: false` always wins |
| `allowedGroups` | none | Only members of these groups (or of a `roleMapping` group) may sign in |
| `roleMapping` | none | Group to role level: 10 Subscriber, 20 Contributor, 30 Author, 40 Editor, 50 Admin. Highest match wins |
| `defaultRole` | `10` | Role for a new `allowedGroups` member with no mapped group |
| `autoProvision` | `true` | Create users on first login (only `allowedGroups` / `roleMapping` members) |
| `syncRoles` | `false` | Recompute the role from groups on every login |
| `syncName` | `true` | Update the name from the provider on every login |
| `ssoOnly` | `false` | Accounts linked to this provider may only sign in through it; needs `oidcGuard()`, see [SSO only](admin.md#sso-only) |
| `clockToleranceSeconds` | `60` | Allowed clock skew for `exp`, `iat`, `auth_time` |

Who can sign in:

- With neither `allowedGroups` nor `roleMapping`, nobody is created
  automatically: only existing users (linked by verified email), invited
  users, and the first admin during setup.
- `allowedGroups` also applies to users who already have an account:
  leaving the group locks them out at the next login.
- With `syncRoles: true`, a user whose groups no longer map to a role
  falls back to `defaultRole`, admins included.

First-run setup: if `roleMapping` maps any group to 50, only a member of
such a group can create the first admin through OIDC. Otherwise, as with
EmDash's built-in providers, the first person to sign in becomes admin.

## Secrets

Credentials are read at request time: from the Worker env on Cloudflare,
from `process.env` on Node. They are never read from `import.meta.env`, so
they are not baked into the build. Each value may be a Worker secret or a
Cloudflare Secrets Store binding under the same name (read with
`await env.NAME.get()`):

```jsonc
"secrets_store_secrets": [
	{ "binding": "EMDASH_OIDC_PRIVATE_KEY", "store_id": "<store id>", "secret_name": "<name>" }
]
```

The login-state cookie is encrypted with a key derived (HKDF-SHA256) from
the client secret or private key, so changing it ends logins in progress
(at most 10 minutes old) and nothing else.

Local development: put the values in `.env` (or `.dev.vars` with Wrangler).

## Provider side: recommended client settings

Create one client per site, confidential:

| Setting | Value | Why |
|---|---|---|
| Redirect URI | exactly `https://<site>/_emdash/api/auth/oidc/callback` | exact matching (RFC 9700 §4.1.3) |
| Grant types | authorization code only; no implicit, password, client credentials | RFC 9700 §2.1.2, §2.4; ANSSI R1 |
| Client authentication | `private_key_jwt`, JWKS URI `https://<site>/_emdash/api/auth/oidc/jwks` | ANSSI R23; RFC 9700 §2.5 |
| PKCE | required (S256) | RFC 9700 §2.1.1 |
| Signed authorization requests | required | ANSSI R9 |
| `state` / `nonce` | required | ANSSI R12, R16 |
| ID token signature | RS256 or stronger asymmetric (PS256, ES256); never HS* or `none` | ANSSI R8+, R44 |
| Authorization code lifetime | 60 s or less | ANSSI R19 |
| Access token lifetime | short (e.g. 60–300 s): the site only uses it once, for userinfo | ANSSI R33 |
| Refresh tokens, offline access | off: the site does not use them | least privilege |
| Claims | `email`, `email_verified`, `name`, groups (`groups`) | role mapping, verified-email linking |
| Access rule | only the groups that should reach this site | defence in depth |
| Authentication level | require two-factor for admin groups (then set `acrValues` / `requiredAcr`) | ANSSI R29 |
| Discovery `iss` in authorization responses (RFC 9207) | on if offered | mix-up defence; the module enforces it when advertised |

### LemonLDAP::NG

Verified against LemonLDAP::NG 2.23.4 (`test/interop/lemonldap.test.ts`).
Relying-party parameters, as set through `lemonldap-ng-cli` (manager
labels in brackets):

| Parameter | Value |
|---|---|
| `oidcRPMetaDataOptionsClientID` | the client ID |
| `oidcRPMetaDataOptionsRedirectUris` (Allowed redirection addresses) | `https://<site>/_emdash/api/auth/oidc/callback` |
| `oidcRPMetaDataOptionsAuthMethod` (Token endpoint authentication method) | `private_key_jwt` |
| `oidcRPMetaDataOptionsJwksUri` (Keys → JWKS URI) | `https://<site>/_emdash/api/auth/oidc/jwks` (or the JWKS JSON in `oidcRPMetaDataOptionsJwks`) |
| (client key algorithm) | ES256 with `npm run keygen` (the default); the client assertion and request object are signed with it. Verified with 2.23.4: no RP setting needed beyond the JWKS |
| `oidcRPMetaDataOptionsRequirePKCE` (Require PKCE) | `1` |
| `oidcRPMetaDataOptionsAuthnRequireState` / `…RequireNonce` | `1` |
| `oidcRPMetaDataOptionsIDTokenSignAlg` | `RS256` (or PS256) |
| `oidcRPMetaDataOptionsAuthorizationCodeExpiration` | `60` |
| `oidcRPMetaDataOptionsAccessTokenExpiration` | short, e.g. `120` |
| `oidcRPMetaDataOptionsAllowOffline`, `…RefreshToken`, `…AllowPasswordGrant`, `…AllowClientCredentialsGrant` | `0` |
| `oidcRPMetaDataOptionsBypassConsent` | `1` for an internal site |
| `oidcRPMetaDataOptionsRule` (Access rule) | the groups allowed to reach the site |
| `oidcRPMetaDataOptionsAuthnLevel` (Required authentication level) | the two-factor level, if used |

Exported attributes (`oidcRPMetaDataExportedVars`):

| Claim | Value |
|---|---|
| `email` | `mail` |
| `name` | `cn` |
| `groups` | `groups;string;always` (sent as a JSON array). The session variable `groups` must hold the directory groups: with an AD/LDAP backend that needs the LDAP group search (`ldapGroupBase`) configured; check it in the session explorer. Also add `groups` to a requested scope's claims (RP → "Scope values content", e.g. scope `profile` → `groups`): the export alone may not release the claim |
| `email_verified` | optional. LemonLDAP sends none by default: if the directory's addresses are assigned by the organisation, set `emailVerified: true` in the module (simplest), or export `emailVerified;bool` with a macro `emailVerified` = `1`. Otherwise addresses stay unverified (no account linking or auto-provisioning) |

## Deployment hardening (Cloudflare)

Applies to the site, not the package, but worth setting from day one:

- SSL/TLS: Full (strict), Always Use HTTPS, minimum TLS 1.2, HSTS.
- WAF managed rules on; a rate limiting rule on `/_emdash/api/auth/*`
  (e.g. challenge or block above a few dozen requests per minute per IP).
- Security headers on the site (Transform Rules or the Worker):
  `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: strict-origin-when-cross-origin`, a
  `Content-Security-Policy` with `frame-ancestors 'self'` for the admin.
- Secrets as Worker secrets or Secrets Store bindings, never `vars`.
- Workers Logs on, without logging tokens (the package logs only error
  codes and messages, never tokens or codes).
- Keep Astro >= 7.4.7 (security advisories on earlier versions).

## Local test

```
npm install
npm test          # tokens, users on a real EmDash 1.7 SQLite DB, full login flow
npm run typecheck
```

## Troubleshooting

A refused sign-in is logged as `[oidc] sign-in refused: <code> <reason>`
with a summary of what the provider sent: number of groups, the groups
that matched `allowedGroups` / `roleMapping`, the received group names when
none matched, and the `email_verified` claim. Read it with
`npx wrangler tail` or Workers Logs.

| Reason | Fix |
|---|---|
| `not_in_group` | No group matched (`groupsReceived: 0`: the provider sends no groups claim). Check that the claim is exported and released for the requested scopes, and the exact names and format (`groupsClaim`, `groupsSeparator`) |
| `Cannot link account: email not verified by provider` | A user with this email already exists and the email is unverified: export `email_verified`, or set `emailVerified: true` if the provider does not send `false` |
| `Cannot sign up: email not verified by provider` | Same, for a new user |
