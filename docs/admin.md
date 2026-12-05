---
title: Admin page
description: Settings from the EmDash admin, revision history and restore, event log, and the admin API behind them.
---

# Admin page

`oidcAdmin()` in `plugins: []` adds **Plugins → Single sign-on** to the
EmDash admin (`/_emdash/admin/plugins/oidc-sso/settings`). The plugin only
contributes the page: no hooks, no routes, no capabilities. The page calls
the provider's own admin API.

## Settings

Every option of the [options table](setup.md#options) except the
environment variable names (`clientIdEnvVar`, `clientSecretEnvVar`,
`privateKeyEnvVar`), which decide where secrets are read from and stay in
code.

Precedence, highest first:

1. options passed to `oidc({...})` in `astro.config.mjs`: shown as locked;
2. settings saved from the admin page;
3. defaults.

The client ID is the exception: the `EMDASH_OIDC_CLIENT_ID` environment
variable, when set, wins over both.

Settings are read on every login request (one row), so a save or restore
applies at once, on every Worker isolate.

Before saving, the merged result (admin settings plus code options) is
validated with the same rules as code options: https issuer, asymmetric
algorithms only, known role levels. **Test the connection** runs, without
saving: discovery and exact issuer match, PKCE S256, accepted ID token
algorithm, client authentication method advertised, request objects,
`iss` parameter, and whether the credentials for the chosen method are
present.

Secrets are never accepted, stored or returned: the page shows only
whether `EMDASH_OIDC_PRIVATE_KEY` (with its `kid` and `alg`) and
`EMDASH_OIDC_CLIENT_SECRET` are set.

Changing the issuer on a site that already has users: accounts are
linked by the provider's `sub` alone, not by issuer. If the new issuer
can issue a `sub` that the old one also issued, that person signs in as
the existing user. So once at least one account is linked, a save or a
restore that changes the effective issuer is refused (409
`ISSUER_CHANGE`, with the old and new issuer and the number of linked
accounts) until the admin confirms in the page that both addresses serve
the same directory (`confirmIssuerChange: true` in the API). The change
is recorded in the event's `issuerChange` detail. Removing the issuer and
setting another one later counts as a change. An issuer changed in code
is outside this check: it takes effect with the deploy.

## Page layout

The Settings tab starts with a checklist of what single sign-on needs,
each point marked done or to do: the provider address, the site
registered at the provider (return address to copy, client ID), the
secret or private key (present or missing, and where to set it), and who
may sign in. **Connection** and **Who can sign in** hold the settings a
site normally touches; groups are mapped to roles by name (Admin,
Editor…). Everything else is under **Advanced settings**, collapsed, with
a count of the values changed from their default.

## SSO only

With `ssoOnly` ("These accounts can only sign in with single sign-on"),
an account created or linked through this provider cannot use another
sign-in method, so disabling someone in the directory closes their
access to the site:

- passkey registration is refused for these accounts
  (403 `PASSKEYS_DISABLED`);
- a session of such an account that was not opened by the OIDC callback
  (passkey, email link, another provider) is closed and sent back to the
  login page (`sso_required`, logged as `signin.refused`).

It is enforced by a middleware, added with one more line in
`astro.config.mjs`, after `emdash()`:

```js
import { oidc, oidcAdmin, oidcGuard } from "emdash-auth-oidc";

integrations: [emdash({ authProviders: [oidc()], plugins: [oidcAdmin()] }), oidcGuard()],
```

Without `oidcGuard()` the setting has no effect, and the page says so.

- Accounts that never signed in through SSO are not affected. Keep one
  such administrator (a different email address from the directory's) as
  break-glass access for when the provider is down.
- If every administrator is locked out, set `oidc({ ssoOnly: false })` in
  code and deploy: code options win over the page.
- API tokens are not sessions and keep working; revoke them separately.
- Sessions opened through SSO before the upgrade carry no mark: those
  people sign in again once after the setting is turned on. A session
  already open another way is closed within 5 minutes
  (`RECHECK_MS`, `src/guard.ts`).
- A session opened through SSO lasts as long as EmDash sessions do; it is
  not ended when the person is disabled in the directory.

## History and restore

Each save creates a revision (number, date, administrator, optional note,
changed fields). **Restore** saves an earlier revision's settings as a new
revision: history is append-only, so a restore can itself be undone.

Saves use compare-and-set on the current revision: if another
administrator saved in between, the save is refused (409) instead of
overwriting their change.

## Event log

Kept 90 days, pruned on write. Never contains tokens, authorization codes
or secrets.

| Type | Recorded |
|---|---|
| `config.saved`, `config.restored` | administrator, revision, changed fields, IP |
| `signin.success` | user ID, email, role, groups received and matched, IP |
| `signin.refused` | email, code (`not_in_group`, `signup_not_allowed`, `oidc_denied`…), received groups when none matched, `email_verified`, IP |
| `signin.error` | code (`invalid_state`, `invalid_issuer`, `oidc_token_invalid`…), message, IP |

The IP is Cloudflare's `CF-Connecting-IP`. Refusals are also written to
the Worker log (`[oidc] sign-in refused: …`).

## Storage

EmDash's auth-provider storage, table `_plugin_storage`, namespace
`auth:oidc`: collections `settings` (current revision), `history`
(revisions) and `events`. Backed up with the rest of the D1 database
(Time Travel, `wrangler d1 export`).

## Admin API

Under `/_emdash/api/auth/oidc/admin/`. Not public routes: EmDash's
middleware requires a session, and the `X-EmDash-Request: 1` header on
PUT/POST (CSRF). Each handler also requires the `settings:manage` and
`users:manage` permissions (administrators), since the settings decide who
becomes an administrator.

| Route | Method | Body / query | Result |
|---|---|---|---|
| `config` | GET | | current revision and settings, locked fields, defaults, effective options, `ready`, URLs to register, credential status |
| `config` | PUT | `{ settings, baseRevision, note? }` | new revision; 409 if `baseRevision` is stale, 400 on invalid settings |
| `history` | GET | `?cursor=&limit=` | revisions, newest first |
| `restore` | POST | `{ revision, baseRevision }` | new revision with that revision's settings |
| `events` | GET | `?type=&cursor=&limit=`; `type` is a type or a prefix (`signin.`) | events, newest first |
| `test` | POST | `{ settings? }` (unsaved draft) | provider checks |

## Moving a site from code options to the admin page

1. Add `oidcAdmin()` to `plugins` and deploy: the page shows the code
   options as locked.
2. In the "Options set in code" box, click **Copy code values into the
   form**, then save (the note defaults to "Copy options from code"). The
   code still wins at this point, so nothing changes for users.
3. Remove the options from `oidc({...})` and deploy: nothing changes for
   users, and the fields become editable.

Keep the client secret or private key where they are (Worker secrets):
they never move into the page. `test/admin.test.ts` covers this sequence.
