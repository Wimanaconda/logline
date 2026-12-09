# Auth round two: decisions for review (#131)

Written for the owner with the pull requests that build #131: linking an SSO
identity to a local account, finer token scopes, the terminal under
index access, macros, Entra's groups overage, and the SAML extras.
Each decision says what was built, why, and what else was possible.
Numbered D131-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[AUTH.md](../AUTH.md) and [SEARCH.md](../SEARCH.md). The first SSO
round's decisions are in [SAML.md](SAML.md) (D101-n).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | A link needs both proofs | a signed-in local account links an identity by signing in at the provider from its Account page; never by an administrator, never by matching names | built |
| 2 | A linked account keeps its own role | the group mapping does not apply to a local account that signs in through a link | built |
| 3 | Tokens narrowed to capabilities | `capabilities`, a subset of the owner's, cut again at every use like the index list | built |
| 4 | A token for one saved search | `saved_search`: the token may only fetch that search's results, run under the owner's access, actions never fired | built |
| 5 | The terminal searches as someone | `logline spl run --token` searches through the engine's API under the token; `--as <user>` plans with that account's access; without either the terminal stays root's, and says so | built |
| 6 | Macros are text, expanded before parsing | `` `name` `` and `` `name(a,b)` `` with `$arg$` in the definition, nested up to ten deep; shared definitions written by `macros.write`; in the configuration history | built |
| 7 | Entra's overage read from Graph | when an Entra ID token says the groups did not fit, the engine reads `/me/transitiveMemberOf` with the access token (`User.Read`); OIDC only | built |
| 8 | A SAML key per provider | an RSA key and a self-signed certificate made when a feature needs one, the key sealed with the master key, published in the metadata | built |
| 9 | Signed requests | `sign_requests`: the AuthnRequest and LogoutRequest signed on the redirect binding with RSA-SHA256 | built |
| 10 | Encrypted assertions | RSA-OAEP key transport and AES-CBC or AES-GCM content decrypted with the provider's key; RSA PKCS#1 v1.5 key transport refused; the decrypted assertion verified as if it came in the clear | built |
| 11 | ECDSA signatures | `ecdsa-sha256/384/512` from an identity provider with an EC certificate, verified like RSA | built |
| 12 | Sign-ins started at the identity provider, behind a switch | `allow_idp_initiated`: a response answering no request is accepted, its assertion id remembered until it expires so it cannot be used twice, its relay state only a path on this engine | built |
| 13 | Single logout | signing out sends a signed LogoutRequest to the provider; a LogoutRequest from the provider ends the sessions of that NameID and is answered | built |
| 14 | The artifact binding | `binding: artifact`: the provider sends an artifact, the engine resolves it over a signed SOAP request to the provider's artifact service | built |
| 15 | The Settings pages already write the providers | SETTINGS.md's line was stale; the Authentication page has written them since #7 | built |

## 1. A link needs both proofs

Today a sign-in whose username belongs to a local account is refused,
because taking that account over by name would let anyone who can
create `jdoe` at the identity provider become the local `jdoe`. A link
must show that the person holds both: the account's password, and the
identity at the provider. So it is made from the Account page of a
signed-in local account: *Link a provider* starts the provider's
sign-in (OIDC or SAML) with the link intent bound to that session in
the flow's cookie, and the callback attaches the identity (provider and
subject) to the account that started it. An LDAP identity is linked by
typing its directory password on the same page. The account keeps its
password; it may unlink on the same page, and an administrator may
unlink on the Users page.

An administrator cannot link on someone's behalf, and the engine never
links by matching usernames or e-mail addresses: both would hand the
account to whoever controls that name at the provider. An identity that
already has its own account cannot be linked until that account is
deleted, so one identity never reaches two accounts.

Else: link on first sign-in when the e-mail matches (the takeover
above); an administrator links (the administrator would be vouching for
an identity they did not see sign in).

## 2. A linked account keeps its own role

The account was local before the link, with a role an administrator
chose. Applying the group mapping at every sign-in through the link
would let a directory change demote, or promote, a local account,
including the last local admin, which must always work when the
provider is down. A linked account therefore keeps its role, index list
and password; the link only adds a way to sign in. The sign-in records
the groups for the audit line and the Users page, and the account's
display name and e-mail are left as they are.

Else: the mapping overrides the local role (the takeover risk in a
different shape); the account becomes an SSO account and loses its
password (no way in when the provider is down).

## 3. Tokens narrowed to capabilities

A token acts with its owner's role (`full`) or only on the search
endpoints (`search`). A token for a dashboard screen needs to read
dashboards and search; a token for a deploy script needs inputs and
nothing else. A token may now carry `capabilities`, each one its owner
holds when it is made; at every use the token's access is the owner's
current access with the capabilities cut to that list, as the index list
is cut (#99). A capability the owner has since lost is gone from the
token too. `tokens.write` and the password change stay unavailable to
any token.

## 4. A token for one saved search

An external system that polls a result (a wallboard, a ticketing
integration) should not hold a token that can run any search. A token
with `saved_search` may only call `GET /api/saved/{id}/results` for that
one search: the engine runs the saved query under the owner's access,
narrowed by the token's indexes, and returns the rows; the alert's
actions never fire from it. If the owner loses sight of the search
(it is unshared, or deleted), the token gets 404.

## 5. The terminal searches as someone

`logline spl run` reads ClickHouse directly with the engine's
credentials, which only root and the `logline` group can read, beside
the master key, so no check inside the CLI can bind whoever runs it
that way. What the
issue asks for is that the terminal not be a way around a role for
people who are not root. Two flags do that:

- `--token` (or `LOGLINE_TOKEN`) sends the search to the engine's API at
  `--url` (the local engine by default) with that token, so it runs with
  the token's access, under the concurrency caps, and is audited by the
  engine as any API search. Anyone with a token can search from a
  terminal without the host's credentials.
- `--as <user>` (root) plans with that account's index access, to see
  what an account would see.

Without either, the terminal keeps every index, as the way back in when
the only admin is locked out, and prints that to stderr.

Else: refuse to search without an identity (root would read the
credentials and run `clickhouse client` instead; the protection would be
nominal).

## 6. Macros are text, expanded before parsing

A macro is a named piece of search text: `` `web_errors` `` or
`` `errors_for(web, 500)` `` in a query, defined as text with `$arg$`
placeholders for its arguments (`errors_for(2)` with arguments `index`
and `status`). Macros are expanded before the query is parsed, wherever
a search starts (the search page, dashboards, saved searches and alerts,
jobs, the API, the terminal with the data directory), so every
command can use them and the planner never sees one. A macro may use
another, up to ten deep; a cycle or an unknown macro is an error that
names it. Arguments are split on commas outside quotes and brackets.

Macros are shared by the tenant, as lookups are: everyone who may search
uses them, `macros.write` (power and up, the capability reserved since
#13) writes them. Each has a description and its argument names; there
are no eval-based macros (a definition computed by an expression) and no
argument validation expressions. A saved search is checked against the
macros at save time, and a macro in use cannot be deleted without
`force`, which names the searches that use it. They are in the
configuration history as `macros/<name>.json`.

The query as typed is what history and saved searches keep; the audit
line of a search carries the expanded text as well.

As built, the expansion is a hook at the start of the parser's entry
point, which the engine and the terminal set once at start: every path
above parses there, so none can miss it, and a query without a backtick
skips it. A backtick inside a double-quoted string is the string's.

Else: expand inside the parser's grammar (every command would need to
know where a macro may stand); per-user macros (one more sharing model;
dashboards already have one).

## 7. Entra's overage read from Graph

When a user is in more groups than fit in a token (200 in a JWT), Entra
leaves the `groups` claim out and adds `_claim_names` with `groups`, or
`hasgroups`; the sign-in then saw no groups and was refused as unmapped.
Microsoft's guidance is to read the memberships from Microsoft Graph and
to rely only on the overage claim's presence, not its value. The engine
now does that for an OIDC provider with the Entra preset (or
`graph_groups` set): it calls
`GET https://graph.microsoft.com/v1.0/me/transitiveMemberOf/microsoft.graph.group?$select=id,displayName&$top=999`
with the access token of the sign-in, following `@odata.nextLink` up to
5,000 groups, and takes each group's id and display name, as LDAP takes
a group's name and DN. The least privileged delegated permission for the
signed-in user's own memberships is `User.Read`, which the preset now
asks for. Without it, Graph answers 403 and the sign-in says which
permission is missing.

SAML has no delegated access token to call Graph with, and Entra's SAML
overage (a `groups.link` claim past 150 groups) would need an
application permission across the tenant. It is not built; the try and
the test name the overage when they see it.

## 8. A SAML key per provider

Signed requests, encrypted assertions, single logout and the artifact
binding all need a key of the engine's. D101-6 kept the engine keyless
until a feature needed one. Now a provider gets an RSA 2048 key and a
self-signed certificate (ten years; the identity provider trusts it by
pinning, not by a chain) when one of those features is turned on or
when the administrator asks for one. The private key is sealed with the
master key in `sso.json`, never returned, and left out of the
configuration history; the certificate is in the metadata as
`KeyDescriptor` for signing and encryption. *Renew the key* makes a new
one; the old one is kept for decryption until the next renew, since an
identity provider re-reads metadata on its own schedule.

## 9. Signed requests

With `sign_requests`, the AuthnRequest (and the LogoutRequest, 13) on
the redirect binding carries `SigAlg` and `Signature` over the
`SAMLRequest`, `RelayState` and `SigAlg` parameters as the binding
specifies, with RSA-SHA256; the metadata says
`AuthnRequestsSigned="true"`.

## 10. Encrypted assertions

An `EncryptedAssertion` is decrypted with the provider's key: the
content key from an `EncryptedKey` with RSA-OAEP (`rsa-oaep-mgf1p`, or
`xmlenc11#rsa-oaep` with SHA-1 or SHA-256 and MGF1), the assertion with
AES-128, -192 or -256 in CBC or GCM. RSA PKCS#1 v1.5 key transport is
refused: it is open to padding oracle attacks, and every provider we
checked offers OAEP. The plaintext must be exactly one `Assertion`, and
it is verified as an assertion in the clear would be (its own signature,
or the response's signature over the encrypted form), so encryption adds
no path around the checks of D101-2. A provider with
`want_encrypted` refuses assertions that arrive in the clear.

## 11. ECDSA signatures

Identity providers with EC keys sign with
`http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` (and -384, -512).
The verifier accepts them against an EC certificate, the signature value
being the two integers back to back as XML-DSig 1.1 defines. Ed25519 has
no SAML profile in use and is not built.

## 12. Sign-ins started at the identity provider, behind a switch

D101-4 refused a response that answers no request, because the request
binding is what stops replay and login CSRF. Some portals only offer a
tile that posts a response directly. With `allow_idp_initiated` (off by
default) such a response is accepted, and the engine guards what the
binding used to: every assertion id is remembered in the state store
until its `NotOnOrAfter`, so a second presentation is refused on any
engine of a cluster, and the relay state, if any, is used only as a path
on this engine (`/#dashboards`), never as a URL. The login CSRF risk
remains by nature: a site can post someone else's assertion to a
browser. The Authentication page says so beside the switch.

## 13. Single logout

When the provider's metadata has a `SingleLogoutService` and
`single_logout` is on, signing out of the engine ends the session here,
then sends the browser to the provider with a signed LogoutRequest
naming the NameID and the session index of the sign-in; the provider's
LogoutResponse comes back to `<public URL>/api/auth/saml/<id>/slo` and
is verified. A LogoutRequest the provider sends there (another
application signed out) ends every session of the engine signed in with
that NameID and session index, and is answered with a signed
LogoutResponse. Requests and responses are verified with the provider's
certificates on the redirect binding (the query signature) and the POST
binding (the XML signature).

## 14. The artifact binding

With `binding: artifact`, the AuthnRequest asks for the response by
artifact; the provider sends the browser back with `SAMLart` only, and
the engine fetches the response from the provider's
`ArtifactResolutionService` with an `ArtifactResolve` it signs, over
SOAP and HTTPS. The response is then checked as one posted would be.
The artifact keeps the assertion off the browser; it costs a
back-channel the engine must reach.

## 15. The Settings pages already write the providers

The issue's last item came from SETTINGS.md, which still listed the
OIDC and LDAP providers as read-only. They have been written from the
Authentication page since #7 (and SAML since #101); the line was stale
and is removed.
