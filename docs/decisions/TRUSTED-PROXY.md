# Trusted proxies: decisions for review (#93)

Written for the owner with the pull request that lets the engine believe a
reverse proxy's forwarding headers. Numbered D93-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[AUTH.md](../AUTH.md) ("Behind a reverse proxy").

## 1. A stored list, not a flag

**Built.** The trusted proxies are a list of addresses and networks in
`sso.json` beside the public URL, edited on the Authentication page and
over `PUT /api/sso/trusted-proxies` (`settings.write`), audited and in
the configuration history, read on every request. Nothing to restart.

**Why.** The public URL already lives there for the same reason (how
browsers reach the engine when something stands in front of it), and an
operator who puts a proxy in front wants to fix the client address from
the page they are on, not from `engine.env` and a restart.

**Else.** A `--trusted-proxies` flag or `LOGLINE_TRUSTED_PROXIES` in
`engine.env`, as nginx and Caddy take it; it would need a restart and
would not be in the configuration history.

## 2. Rightmost untrusted hop

**Built.** For a request from a trusted peer, the client is the
rightmost `X-Forwarded-For` entry that is not itself a trusted proxy;
`X-Real-IP` serves when there is no `X-Forwarded-For`; an entry that is
not an address leaves the peer's own. From an untrusted peer the
headers are ignored.

**Why.** Each proxy appends the address it saw, so walking from our
side outward over the trusted ones lands on the client that reached the
first proxy, and whatever the client itself put in the header is left
of that and never read. Taking the leftmost entry, as some setups do,
lets any client choose its own address.

## 3. The proxy's scheme and host count

**Built.** `X-Forwarded-Proto` and `X-Forwarded-Host` from a trusted
peer make the OIDC redirect base when no public URL is stored (the
stored one still wins), and `https` in the former marks the session and
OIDC cookies Secure as `--secure-cookies` does.

**Why.** A TLS-terminating proxy is the common case; without this the
redirect URL says http and the cookies are not Secure unless the
operator remembers a flag.

## 4. Resolved once, at the door

**Built.** `ServeHTTP` resolves the client before anything else and
replaces the request's peer address with it (port 0), keeping what the
proxy said in the request's context. Every reader of the client address
(lockout, sessions, the audit log, the request log, jobs, saved search
runs) is unchanged.

**Else.** A `clientIP` that knows about proxies, called wherever the
address is read; one more thing for each new reader to remember.
