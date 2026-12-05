---
title: Architecture
description: Login flow, security checks, user and role resolution, known limits.
---

# Architecture

The package is an EmDash `AuthProviderDescriptor` (`oidc()`, `src/index.ts`)
with four public routes and an admin API, plus an admin-page plugin
(`oidcAdmin()`, `src/plugin.ts`, `src/admin-page.tsx`). Login state lives in
an encrypted cookie; settings, their history and the event log live in the
provider's storage (`src/settings.ts`, see [Admin page](admin.md)). It ships
TypeScript source; the site's Astro build compiles it.

Effective options = defaults, then admin settings, then `oidc({...})`
options, resolved on each request by `getOptions()` (`src/runtime.ts`).

| Route | File | Role |
|---|---|---|
| `GET /_emdash/api/auth/oidc/login` | `src/routes/login.ts` | Start the flow, redirect to the provider |
| `GET /_emdash/api/auth/oidc/callback` | `src/routes/callback.ts` | Finish the flow, sign the user in |
| `GET /_emdash/api/auth/oidc/info` | `src/routes/info.ts` | Button label for the admin |
| `GET /_emdash/api/auth/oidc/jwks` | `src/routes/jwks.ts` | Public half of the client key |
| `/_emdash/api/auth/oidc/admin/*` | `src/routes/admin/*.ts` | Admin API (not public; administrators only) |

Only the four routes above are declared public, by exact path, so the
admin API under the same prefix stays behind EmDash's session and CSRF
checks.

## Flow

```mermaid
sequenceDiagram
  participant B as Browser
  participant S as EmDash site
  participant P as OpenID Provider
  B->>S: GET /oidc/login
  S->>P: discovery (cached 1 h)
  S-->>B: 302 to authorize (or signed request object), Set-Cookie sealed {state, verifier, nonce}
  B->>P: authenticate
  P-->>B: 302 callback?code&state&iss
  B->>S: GET /oidc/callback (sealed cookie)
  S->>S: decrypt cookie, state matches, iss matches
  S->>P: token (code + verifier, private_key_jwt or secret)
  S->>S: verify ID token (JWKS)
  S->>P: userinfo (if email or groups missing)
  S->>S: resolve user, regenerate session
  S-->>B: 302 /_emdash/admin
```

## Security checks

- **Discovery** (`src/discovery.ts`): `issuer` must equal the configured
  issuer; endpoints must use the issuer's scheme (https except loopback);
  a provider that lists PKCE methods must list S256.
- **Request**: PKCE S256 always, 256-bit `state` and `nonce`; optionally
  a signed request object (RFC 9101), `acr_values`, `max_age`.
- **State** (`src/state.ts`, `src/keys.ts`): `state`, PKCE verifier,
  nonce and invite travel in an HttpOnly, SameSite=Lax cookie scoped to
  the provider's routes, encrypted with JWE `dir`/A256GCM under a key
  derived by HKDF from the client credential, valid 10 minutes. Nothing
  is written to the database before the user is authenticated. A
  callback opened in another browser, or with a tampered or expired
  cookie, is refused before the token request. The cookie is cleared on
  the callback; a replay with a copied cookie fails at the provider,
  which redeems each code once and only with this login's verifier.
- **Response issuer** (RFC 9207): an `iss` parameter must equal the
  issuer, and is required when discovery advertises
  `authorization_response_iss_parameter_supported`.
- **Client authentication**: `private_key_jwt` signs a 60-second
  assertion (`jti`, `iss` = `sub` = client ID) with the client key;
  secret methods remain for providers without it.
- **ID token** (`src/tokens.ts`): signature against the provider's JWKS
  with an allowlist of asymmetric algorithms (default RS256; `none` and
  HS* can't be configured); `iss`, `aud`, `exp`, `iat`, `sub` required;
  `azp` checked when present or when there are several audiences; `nonce`
  must match; `acr` in `requiredAcr` and `auth_time` within `max_age`
  when configured.
- **Userinfo**: only JSON; its `sub` must equal the ID token's.
- **Errors**: the login page shows a code and a fixed message; the
  provider's `error_description` is not echoed.
- **Responses**: redirects carry `Cache-Control: no-store` and
  `Referrer-Policy: no-referrer` (RFC 9700 §4.2.4).

## Users and roles

`src/users.ts`, on top of `@emdash-cms/auth`:

1. Groups → access: refused unless no `allowedGroups`, or the user is in
   one, or in a `roleMapping` group. Highest mapped role wins.
2. Invite in the flow → `acceptInviteViaOAuth` (verified email must match).
3. Setup pending → first admin via `createFirstAdmin` (atomic, resumable);
   restricted to admin-mapped groups when such a mapping exists.
4. Otherwise `findOrCreateOAuthUser`: linked account, else link by
   **verified** email, else create (if `autoProvision` and the user is in
   a configured group, verified email required).
5. `syncRoles` / `syncName`, then the session is regenerated
   (`last_login_at` updated) like EmDash's own login routes.

## Known limits

- **One OIDC provider per site.** The admin renders `LoginButton` without
  the provider id, so one module cannot render buttons for two instances.
- **Label via a request.** For the same reason the button fetches its
  label from `/oidc/info`.
- **One login per browser at a time.** A second login started in another
  tab replaces the state cookie; the first tab's callback is refused.
- **Runtime env** comes from EmDash's internal `virtual:emdash/env`
  (falls back to `process.env`); EmDash has no public API for it yet.
- **Not implemented**: PAR (RFC 9126), DPoP/mTLS sender-constrained
  tokens (the site uses the access token once, for userinfo), RP-initiated
  and back-channel logout (EmDash's logout route is not extensible).

Upstream asks these limits point to: pass `id` (and `label`) to
`LoginButton`, export a runtime env reader and `startUserSession` from
`emdash/api/route-utils`.
