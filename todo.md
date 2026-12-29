# todo

## OIDC provider review

Findings from a review of `lib/App/Nisaba/WebSSO/Controller/SSO.pm`,
`lib/App/Nisaba/WebSSO.pm`, `lib/App/Nisaba/WebSSO/Storage*`,
`lib/App/Nisaba/WebCSRF.pm`, `lib/App/Nisaba/Web/Controller/OIDC.pm`, the OIDC
LDAP methods in `lib/App/Nisaba.pm`, and the SSO/admin templates.

Line numbers are from the state of the tree at commit `b72f119`, and are stale
for anything already fixed.

### High — all fixed

Each of the first six has a regression test that was confirmed to fail against
the unfixed code. The seventh was a design change rather than a patch, and is
covered by rewritten key-management tests instead.

- [x] **Session consent is not keyed by user — consent bypass after a user switch**
  - Where :: `WebSSO/Controller/SSO.pm:616-621` (write), `:1339-1351`
    (`_consented_scopes`), `:445-450` (`set_logged_in`)
  - Problem :: `consent` stores granted scopes as `sso_consents{client_id}` with
    no user component, and `_consented_scopes` reads that map without consulting
    the user — the `$user` argument is only used for the durable lookup, which
    *is* correctly keyed `user\0client_id`. `set_logged_in` never clears
    `sso_consents`. On a shared browser: Alice consents to `testapp`, then Bob
    POSTs to `/sso/login` (that action does not require a pending authz), and
    `testapp`'s next request runs `_advance_authz` → `_consent_covers` → true →
    `_issue_code` binds the code to `session('sso_user')` = Bob, with no consent
    screen. The same root cause leaves a stale `sso_user` in place while a new
    login is only password-verified and TOTP-pending.
  - Fixed :: Session consents are now keyed by `_consent_key( $user,
    $client_id )` — the same `user\0client_id` form the durable store already
    used — and `set_logged_in` drops `sso_consents` when the incoming user
    differs from the session's. The pending `sso_authz` map is deliberately
    *not* dropped: those requests belong to the browser rather than to a user,
    and the one being answered is usually why the login happened.

- [x] **`max_age` produces an unsatisfiable re-authentication loop**
  - Where :: `WebSSO/Controller/SSO.pm:351-354`, `:1331` (`_authz_auth_ok`),
    `:553` (`consent_form`), `:598` (`consent`)
  - Problem :: `max_age=0` sets both `min_auth_time` and `max_age`, and
    `_authz_auth_ok` enforces `(time() - $auth_time) > $authz->{max_age}` — which
    the consent screen re-runs. The user logs in, lands on consent, spends more
    than one second there, and is bounced back to login, forever. OIDC Core
    defines `max_age=0` as equivalent to `prompt=login`, so this is a required
    value. Any small `max_age` fails the same way, as does an
    `oidcDefaultMaxAge` of 0 (which the admin UI accepts).
  - Fixed :: `_authz_auth_ok` now accepts any authentication at or after
    `$authz->{created}`, the moment the request arrived — that authentication
    was performed *for* this request, which settles both `max_age` and
    `min_auth_time` by construction. A session that predates the request is
    still measured against `max_age` as before. `min_auth_time` is taken from
    `created` rather than a second `time()` call so the two cannot straddle a
    second boundary.
  - Tests :: the old `t/web-sso.t:2376` only asserted the bounce to login;
    the flow is now driven to completion for both `max_age=0` and `max_age=1`,
    with a deliberate delay on the consent screen.

- [x] **`request` and `request_uri` are silently ignored**
  - Where :: `WebSSO/Controller/SSO.pm:92-125` (discovery), `authorize`
  - Problem :: Neither parameter is handled anywhere. OIDC Discovery §3 says
    `request_uri_parameter_supported` defaults to **true** when omitted, and the
    discovery document omits it, so RPs are entitled to assume request objects
    work. An RP using a signed request object for parameter integrity has its
    signed parameters dropped while the attacker-modifiable query parameters are
    honoured.
  - Fixed :: Discovery states `request_parameter_supported`,
    `request_uri_parameter_supported` and `claims_parameter_supported` as
    false, and `/authorize` answers `request_not_supported`,
    `request_uri_not_supported` and `invalid_request` respectively rather than
    proceeding on the query string.

- [x] **Refresh-token reuse does not revoke the chain**
  - Where :: `WebSSO/Controller/SSO.pm:1014` (`consume`)
  - Problem :: `consume` retires the presented token, so a replay returns
    `invalid_grant` and nothing else. Reuse is the signal that a token was
    stolen; RFC 9700 §4.14.2 expects the whole grant to be revoked at that point.
    Today the thief who redeems first keeps a working chain and the legitimate
    client just gets an error. Reuse cannot even be detected, because the
    consumed record is deleted rather than tombstoned.
  - Related :: RFC 6749 §4.1.2 says a replayed authorization code SHOULD revoke
    the tokens already issued from it — same gap, lower stakes.
  - Fixed :: Redeeming a code or refresh token now writes a `redeemed`
    tombstone carrying its `grant_id`; presenting either again is recognised as
    a replay and tears the grant down through `_revoke_grant`, which the
    refresh grant, UserInfo and introspection all consult. A `grant_id` is
    minted for every grant now, not just those that get a refresh token, so
    code replay can cascade to the access token too. Helpers:
    `_revoke_grant` / `_grant_revoked` / `_mark_redeemed` / `_detect_replay`.
  - Consequence :: an RP that loses a token response in transit and retries
    with the old refresh token loses its grant. That is the intended trade —
    the AS cannot tell a lost response from a stolen token — and is documented
    in the `mojo_nisaba_sso` POD.

- [x] **Introspection reports expired refresh tokens as active**
  - Where :: `WebSSO/Controller/SSO.pm:1218-1220` vs `:1027-1029`
  - Problem :: `_token_refresh` measures the absolute lifetime from
    `grant_issued_at`; `introspect` measures from the rotated token's own
    `issued_at`. Past the chain's absolute lifetime, `/token` rejects the token
    while `/introspect` returns `active: true` with an `exp` in the future. A
    resource server trusting introspection accepts a token the AS considers dead.
  - Fixed :: `introspect` measures a refresh token's expiry from
    `grant_issued_at // issued_at` for both the `active` decision and the
    reported `exp`; `iat` still reports this token's own issue time.

- [x] **`/jwks` publishes every client's key as one set**
  - Where :: `WebSSO/Controller/SSO.pm:131-155`
  - Problem :: The endpoint unioned the public keys of all registered clients
    into the single set advertised by `jwks_uri`. Per-client signing keys looked
    like isolation but provided none: every RP fetches the same set, and RSA
    verification only needs *some* key in it to match. Compromise of any one
    client's private key yielded forged ID tokens with `aud` set to any other
    client, and no RP could pin its own key.
  - Fixed :: Moved to a single provider signing key. New `oidcProvider`
    objectClass and `oidcProviderJwks` attribute (`schemas/oidc.schema`), stored
    as `cn=provider,<oidcbase>`; new `getOIDCProviderEntry` /
    `setOIDCProviderJwks` in `App::Nisaba`. `_provider_jwks_material` replaces
    `_client_jwks_material` for signing, hint verification and `/jwks`. The
    admin UI grew a provider key panel on the OIDC client list
    (`POST /oidc/provider-keys`) and lost the per-client "Regenerate Keys"
    action; the key is provisioned with the first client registration so a
    fresh install can sign. `oidcJwks` is no longer read by the provider.
  - Note :: the blast radius of the *one* remaining key is unchanged — it still
    signs for every RP, as in any conventional OP. What went away is having N
    keys with that same reach, and a JWKS that grew with every registration.

- [x] **Deleted clients and deleted users keep working at `/userinfo`**
  - Where :: `WebSSO/Controller/SSO.pm:1250-1297`, `:1628-1640`
  - Problem :: `userinfo` never re-resolves the client, so deleting an OIDC
    client leaves its outstanding access tokens fully functional for up to
    `ssoTokenLifetime`. `_build_userinfo_claims` returns `200 {"sub": ...}` when
    `getUserEntry` fails, so a deleted user's token still succeeds.
  - Fixed :: `userinfo` re-resolves the client and 401s (deleting the token)
    when it is gone. `_build_userinfo_claims` now returns `( $claims, $error )`
    and distinguishes a clean miss (App::Nisaba error 17 → `not_found`, 401,
    token deleted) from a lookup that failed (→ `unavailable`, 500, token left
    alone) so a briefly unreachable directory cannot destroy live tokens.
  - Still open :: deleting a client does not sweep its grants from the store —
    see Follow-ups below.

### Medium — all fixed

Each has a regression test confirmed to fail against the unfixed code.

- [x] **Consent screen is framable (clickjacking)**
  - Where :: `share/templates/layouts/sso.html.ep`; no security headers anywhere
    in the tree
  - Problem :: No `X-Frame-Options` / CSP `frame-ancestors` and no frame-busting.
    `/sso/consent` can be framed and "Allow" clickjacked — durably, since the
    same click can tick "Remember this decision".
  - Fixed :: New `WebUtil::install_security_headers`, wired into
    `install_common_startup` so all three apps get it: `X-Frame-Options: DENY`,
    CSP with `frame-ancestors 'none'` / `form-action 'self'` / `base-uri
    'none'` / `object-src 'none'`, `nosniff`, and `Referrer-Policy:
    same-origin`. HSTS only on requests that actually arrived over TLS, so a
    plain-HTTP dev instance does not pin itself.
  - Note :: script-src and style-src allow `'unsafe-inline'` — see Follow-ups
    below. The framing and form-action directives, which are what this item
    was about, hold regardless.

- [x] **Stored XSS via admin-set client URIs**
  - Where :: `Web/Controller/OIDC.pm:308-335`;
    `share/templates/sso/consent.html.ep:14,44,50`
  - Problem :: `update` passes `logoURI`/`policyURI`/`tosURI`/`clientURI` through
    with no validation, and the consent page renders them as `<a href="...">`.
    `javascript:` survives HTML escaping intact, so an OIDC admin — or anyone
    with LDAP write on `oidcRelyingParty` — escalates to script execution in the
    SSO origin, where the session cookie lives.
  - Fixed :: New `_valid_display_uri` constrains all four to `http(s)` on
    write, in both `create` and `update`.

- [x] **`_valid_absolute_uri` is too permissive**
  - Where :: `Web/Controller/OIDC.pm:43-46`
  - Problem :: Accepts any scheme matching `[A-Za-z][A-Za-z0-9+.-]*:`, including
    `javascript:` and `data:`, and does not reject fragments. OIDC Core §3.1.2.1
    forbids a fragment in `redirect_uri`; Registration §2 requires `https` for
    `application_type=web`.
  - Fixed :: Replaced by `_valid_redirect_uri`, which rejects fragments and
    the non-transport schemes (`javascript:`, `data:`, `vbscript:`, `file:`,
    `about:`, `blob:`), and for `application_type=web` requires https and
    refuses localhost. Native clients keep loopback and private-use schemes.
    Applies to post-logout redirect URIs too, and switching a client to `web`
    is vetoed while a registered URI would no longer qualify.
    `_redirect_uri_complaint` names the specific rule so the admin is not left
    guessing.

- [x] **`plain` PKCE is accepted but not advertised**
  - Where :: `WebSSO/Controller/SSO.pm:301-307`, `:915-921`, `:122`
  - Problem :: `authorize` allows `code_challenge_method=plain` for confidential
    clients and the token endpoint honours it, while discovery advertises
    `code_challenge_methods_supported => ['S256']`.
  - Fixed :: `plain` is gone. A `code_challenge` with no method is refused too
    rather than silently reinterpreted as S256 — RFC 7636 says an absent
    method means `plain`, and a client that computed its verifier that way
    could never redeem the code.

- [x] **Registered client metadata is stored but never enforced**
  - Where :: `Web/Controller/OIDC.pm:308-335`; `WebSSO/Controller/SSO.pm:952`,
    `:995`
  - Problem :: The admin UI writes `oidcSubjectType`,
    `oidcIdTokenEncryptedResponseAlg`/`Enc`,
    `oidcUserInfoSignedResponseAlg`/`Encrypted*`, `oidcRequestObjectSigningAlg`,
    `oidcJwksURI`, `oidcSectorIdentifierURI`, `oidcApplicationType`,
    `oidcResponseType`, and `oidcTokenEndpointAuthSigningAlg` — the provider
    honours none of them. A client registered `pairwise` still gets public `sub`
    values (and discovery says `subject_types_supported => ['public']`, so they
    disagree); configuring ID-token encryption yields plaintext tokens. Only
    `refresh_token` is checked in `oidcGrantType`; `authorization_code` never is.
  - Fixed :: Both. `oidcApplicationType` now decides how strictly redirect
    URIs are checked; `oidcResponseType` and `authorization_code` are enforced
    at `/authorize`, and `authorization_code` at the token endpoint too. The
    genuinely unimplemented fields (subject type, sector identifier, client
    JWKS URI, `oidcRequireAuthTime`, initiate-login URI, every JWE/JWS
    response field, request-object algorithms, `oidcTokenEndpointAuthSigningAlg`)
    are out of `%single_attrs` and off the client page, with a comment listing
    each and why. The schema keeps them; existing values are left alone.

- [x] **`sub` is the username**
  - Problem :: OIDC Core §2 requires a subject that is never reassigned. A
    recycled LDAP username hands the new account every RP identity of the old one.
  - Fixed :: New `_subject_for` publishes `ssoSubjectAttribute` (default
    `entryUUID`); `uid` restores the old behaviour. A user with no value for
    the configured attribute gets no token rather than a recyclable subject.
    `getUserEntry` grew an optional `attrs` argument so the operational
    attribute can be requested without changing what every other caller sees.
    The ID token, UserInfo, introspection and the logout hint check all use it;
    the username stays the internal identity and is published as
    `preferred_username`.

- [x] **`id_token_hint` is ignored at `/authorize`**
  - Problem :: OIDC Core §3.1.2.1 requires an error when the hint identifies a
    different End-User than the current session. Interacts badly with the
    session-consent finding above.
  - Fixed :: The hint is verified and its subject carried on the pending
    request; `_authz_auth_ok` refuses a session belonging to anyone else, so
    the request goes back through login — or answers `login_required` under
    `prompt=none`. An unverifiable hint is `invalid_request` rather than
    ignored.

- [x] **Issuer derived from the Host header**
  - Where :: `WebSSO.pm:196-205`; `issuer_config_warnings`
  - Problem :: `sso_issuer` falls back to `req->url->to_abs` when `ssoIssuer` is
    unset, and the misconfiguration only produces a warning, only in production
    mode. That is a host-header-injected `iss` in signed tokens and in the
    discovery document.
  - Fixed :: `startup` dies in production mode when `ssoIssuer` is unset.
    Development keeps the derivation so an ad-hoc instance still runs.

- [x] **Client secrets stored in cleartext**
  - Where :: `WebSSO/Controller/SSO.pm:825-833`
  - Problem :: `oidcClientSecret` was compared against stored plaintext. HS256
    forced that: it used the secret as an HMAC key, so the provider had to be
    able to read it back.
  - Fixed :: HS256 was dropped, which made hashing possible.
    `oidcClientSecret` now holds a salted SHA-256 digest written
    `{SSHA256}...`, in the manner of OpenLDAP's `userPassword`. New helpers in
    `WebUtil`: `hash_client_secret` / `client_secret_matches` /
    `client_secret_is_hashed`. A plain salted digest is enough — the secrets
    are 48 CSPRNG characters from a 64-character alphabet, so there is nothing
    to brute-force and no slow KDF is warranted.
  - HS256 removal :: `_build_id_token` and `_verify_id_token_hint` lost their
    HS256 branches, discovery advertises `['RS256']`, and the admin UI no
    longer offers it. A client still registered for HS256 gets a
    `server_error` rather than a token signed some other way.
  - Migration :: `client_secret_matches` still accepts a cleartext stored
    value, so an existing directory keeps working. The client page marks such
    entries and offers a `hashSecret` action that digests the value in place —
    the relying party keeps the secret it already has and needs no
    reconfiguration.

### Low / polish — all fixed

Each has a regression test confirmed to fail against the unfixed code.

- [x] `split /\s+/` on `scope` and `prompt` yielded a phantom empty leading
      field on leading whitespace. Every occurrence in the controller is now
      awk-mode `split ' '`.
- [x] `_verify_id_token_hint` took the algorithm from the token header. It now
      comes from the client's registered `oidcIdTokenSignedResponseAlg`, and a
      header naming anything else is not verified at all. The shape that
      mattered: a confidential client registered for RS256 still has a client
      secret, so anyone holding it could forge an HS256 hint and have the
      provider switch to HMAC to check it.
- [x] `/userinfo` accepted a token in the query string (RFC 6750 §2.3), which
      writes bearer tokens into access, proxy and Referer logs. Now refused by
      name with `invalid_request`; the header and the form body still work. It
      also now requires the `openid` scope (OIDC Core §5.3), answering
      `insufficient_scope` with a 403 otherwise.
- [x] Duplicate parameters are refused at both `/authorize` and `/token`
      (RFC 6749 §3.1) via `_first_duplicated_param`, rather than silently
      resolving to the last value.
- [x] RFC 9207: every authorization response — success and error — carries
      `iss`, and discovery advertises
      `authorization_response_iss_parameter_supported`.
- [x] `SameSite` is now an `install_common_startup` option. The SSO app passes
      `None`, because being entered cross-site is what it is for; the other two
      keep `Lax`. Falls back to `Lax` when the cookie is not `Secure`, since
      browsers discard `SameSite=None` cookies that are not.
- [x] `introspect` no longer reports `token_type => 'refresh_token'` — RFC 7662's
      `token_type` is how a token is presented to a resource server, and a
      refresh token never is, so the field is simply absent for one. `aud` added.
- [x] `%jwks_material_cache` is gone; the provider-key rework replaced it with a
      single validated scalar.
- [x] The admin UI now vetoes `authMethod=none` while a secret is stored, the
      mirror of the veto that was already there.
- [x] Rate-limit rejections use registered OAuth error codes: `slow_down`
      (RFC 8628) for 429 and `temporarily_unavailable` (RFC 6749) for 503,
      instead of an invented `too_many_requests`.
- [x] `/sso/consents` lists what the signed-in user has remembered and lets them
      withdraw any of it, dropping both the durable record and the session copy.
      The store hashes its keys, so the list is built by asking after each
      registered client in turn rather than enumerating the key space.
- [x] `b64_encode` / `b64_decode` are no longer imported.

### Deployment notes

- Cookies :: the SSO app now sends `SameSite=None`, which browsers only accept
  with `Secure`. Serve it over HTTPS or the session cookie is dropped
  entirely — it falls back to `Lax` when `cookieSecure=0`, so a plain-HTTP dev
  instance still works, but a production instance behind a TLS-terminating
  proxy must pass the scheme through.
- ID tokens are RS256 only :: a client registered
  `oidcIdTokenSignedResponseAlg: HS256` will get a `server_error` at the token
  endpoint. Flip those to `RS256` — one attribute per client, no key to
  generate, and a relying party reading provider metadata picks it up with no
  reconfiguration. Only an RP that explicitly pinned HS256 (e.g.
  `OIDCIDTokenSignedResponseAlg HS256` in mod_auth_openidc) needs touching.
- Client secrets are hashed on write :: existing cleartext values still
  authenticate, and the client page offers to convert them in place. Nothing
  breaks if you do not, but the directory keeps holding usable credentials
  until you do.
- `/userinfo` :: a token in the query string is now a 400 rather than
  accepted, and a token without the `openid` scope is a 403. Relying parties
  doing either were relying on behaviour that OIDC discourages.
- The provider signing key needs an LDAP ACL of its own :: `oidcProviderJwks`
  on `cn=provider,<oidcbase>` holds private key material and should be
  readable only by the provider's bind DN.
- Existing installs have dead `oidcJwks` values :: on their
  `oidcRelyingParty` entries. The provider no longer reads them, but they are
  still private keys sitting in the directory and are worth purging.
- `sub` changed :: it is now `entryUUID`, not the username. Any relying party
  that already has accounts keyed on the old value will see returning users as
  new ones. Set `ssoSubjectAttribute=uid` to keep the previous behaviour, or
  re-link accounts on the RP side using `preferred_username`.
- `ssoIssuer` is now mandatory in production :: the SSO app refuses to start
  without it.
- Client registrations are checked more strictly :: a web client with an
  `http://` or localhost redirect URI, or one registered without
  `authorization_code` in its grant types, will now be refused. Existing
  entries are not rewritten — they fail at use, so audit them before
  upgrading.

### Follow-ups

Every item from the review itself is closed. These two came out of the work
rather than the review, and neither is a security gap — they were noted inside
completed entries, which is how things get lost, so they are stated here.

- [ ] **Deleting a client leaves its grants in the store**
  - `deleteOIDCClient` removes the LDAP entry; the codes, access tokens and
    refresh tokens it issued stay in the SQLite store until they expire.
  - Not a gap :: `/userinfo` re-resolves the client and refuses a token whose
    client is gone, and `/token` cannot authenticate one. The records are
    inert, just not reaped.
  - Doing it :: the store is keyed by hash with no index on client_id, so a
    sweep needs either a client_id column or an accepted full scan on delete.
    That is the reason it was not done inline.

- [ ] **CSP still allows `'unsafe-inline'` for scripts and styles**
  - The templates carry inline `<script>` blocks, inline `<style>`, and a few
    `onclick` handlers, so a strict policy would break the UI rather than
    protect it.
  - Doing it :: move the inline script out to files under `share/public`,
    replace the `onclick` handlers with listeners, and drop `'unsafe-inline'`
    — or add a per-request nonce. Worth it: `script-src 'self'` is what would
    actually contain an injected script, and the stored-XSS item fixed under
    Medium was reachable precisely because nothing else would have.

### Operator actions

The Deployment notes above are things to do to a running installation, not
code changes. The two that matter most on an existing install: put an ACL on
`oidcProviderJwks`, and flip any `oidcIdTokenSignedResponseAlg: HS256`
registrations to `RS256` before upgrading, or those clients stop getting
tokens.
