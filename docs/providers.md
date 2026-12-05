---
title: Providers
description: Settings for common OpenID Providers and what has been tested.
---

# Providers

The package speaks plain OpenID Connect (discovery, authorization code,
PKCE, JWKS), so any compliant provider works. Provider differences come
down to where the email and groups are, and which client authentication
the provider offers. `emailClaim` and `groupsClaim` take an exact claim
name or a dotted path; an object-valued claim yields its keys.

| Provider | Tested | Typical options |
|---|---|---|
| Keycloak | yes, 26.8.1 (`test/interop/keycloak.test.ts`) | groups mapper `groups` (full path off), or `groupsClaim: "realm_access.roles"` for realm roles |
| LemonLDAP::NG | yes, 2.23.4 (`test/interop/lemonldap.test.ts`) | export `groups;string;always` and add `groups` to the `profile` scope's claims; `emailVerified: true` if the directory's addresses are assigned by the organisation; see [setup](setup.md#lemonldapng) |
| Okta | no | `groupsClaim: "groups"` with a groups claim filter on the authorization server; `private_key_jwt` supported |
| Microsoft Entra ID | no | single-tenant issuer `https://login.microsoftonline.com/<tenant>/v2.0`; `emailClaim: "preferred_username"`; groups are object IDs (map IDs in `roleMapping`); `emailVerified: true` only if every sign-in address is in a verified domain |
| Auth0 | no | groups in a namespaced custom claim, e.g. `groupsClaim: "https://example.org/groups"`; issuer ends with `/` |
| Zitadel | no | `groupsClaim: "urn:zitadel:iam:org:project:roles"` (object keyed by role) |
| Authentik | no | `groups` claim by default |
| Google | no | no groups: rely on invites, or `allowedGroups` empty and existing users |
| Duo, others | no | set `emailVerified: true` if the provider omits `email_verified` but verifies addresses |
| AWS Cognito | no | `email_verified` arrives as a string; accepted |

Not supported:

- Multi-tenant issuers whose `iss` varies per user (Entra `common` /
  `organizations`): the issuer must match exactly.
- Distributed or aggregated claims (Entra groups overage beyond ~200
  groups): only claims present in the ID token or userinfo are read.
- Signed or encrypted userinfo responses (`application/jwt`).

## Interop tests against real providers

```
scripts/interop/keycloak-up.sh /tmp/kc-interop      # Docker, HTTPS, throwaway admin password
set -a; . /tmp/kc-interop/env; set +a
npx vitest run test/interop/keycloak.test.ts
scripts/interop/keycloak-down.sh

scripts/interop/lemonldap-up.sh /tmp/llng-interop   # official image, Demo backend, HTTPS
set -a; . /tmp/llng-interop/env; set +a
npx vitest run test/interop/lemonldap.test.ts
scripts/interop/lemonldap-down.sh
```

LemonLDAP test: relying parties registered with `lemonldap-ng-cli`
(`private_key_jwt` and `client_secret_basic`), Demo users `dwho`
(group `timelords`, mapped to Admin) and `rtyler` (group `users`), login
through the portal form, and a client assertion signed with the wrong
key, which the token endpoint refuses.

Keycloak test: a realm with a `private_key_jwt` client (signed request
objects, PKCE S256) and a `client_secret_basic` client, logs users in
through Keycloak's own login form, and checks role mapping and refusals.
Both containers run on Docker's default bridge and are reached by IP,
over HTTPS with a certificate generated for that IP.
