# SAML 2.0 identity providers: decisions for review (#101)

Written for the owner with the pull request that adds SAML 2.0 as the third
kind of SSO provider. Numbered D101-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[AUTH.md](../AUTH.md) ("SSO sign-in", SAML).

## 1. XML signatures verified in-house

**Built.** `internal/sso/xml.go` and `xmldsig.go`: a small document
model kept from `encoding/xml`'s raw tokens (prefixes, namespace
declarations and whitespace intact), exclusive and inclusive
canonicalization, and the verifier for an enveloped signature: one
reference, to the enveloping element by its ID, the
enveloped-signature and canonicalization transforms, SHA-2 digests, RSA
PKCS#1 v1.5 over the canonical SignedInfo. About 600 lines with the
SAML reading on top. The canonicalizer is checked against cases worked
out from the specifications and against a response a real identity
provider (SimpleSAMLphp 1.15 in a container) signed, kept in
`testdata/saml`, so the two implementations agree on a text neither
produced for the other.

**Why.** The repository takes no third-party Go dependencies beyond
`golang.org/x` (and the two SSO libraries already in). The SAML
libraries available pull an XML-DSig library and a DOM behind it, and
their histories carry the wrapping and parsing bugs that make SAML
feared. The part SAML actually needs is small once the verifier is
strict: SAML signatures have one reference, to the element they sit in,
with two transforms; everything else in XML-DSig (XPath, detached
signatures, multiple references, key info trust) can be refused.

**Else.** `crewjam/saml` or `russellhaering/gosaml2` with `goxmldsig`:
more of the specification covered, against the dependency rule, and
with a parser of their own to keep up with.

## 2. One assertion, directly inside the response

**Built.** A response is accepted only when it holds exactly one
assertion, a direct child of the response element, and either that
assertion carries a valid signature or the response does (or both; a
signature that is present must verify). The identity is read from that
one assertion. An `EncryptedAssertion` anywhere is refused.

**Why.** Signature wrapping attacks put a signed assertion where the
verifier finds it and an unsigned one where the reader finds it. With
one assertion allowed in the whole document, and the signed element
required to be that assertion or the response around it, the two are
the same element; there is nothing to wrap. Counting all assertions in
the document, not only direct children, closes the variants that hide
the second one inside an `Extensions` or the signature's own `Object`.

## 3. Trust is the pinned certificates, from metadata

**Built.** A provider's signing certificates come from its metadata,
fetched from `idp_metadata_url` every time the provider is saved (https
only, or localhost), or pasted as `idp_metadata`, or typed as PEM or
base64. The response's own `KeyInfo` is ignored. An expired pinned
certificate still verifies; the provider test warns about a certificate
expired or expiring within thirty days, and, with a metadata URL, about
the metadata there differing from what is stored.

**Why.** SAML trust is metadata trust: the administrator took the
certificate from the provider, not from a chain, and providers rotate
certificates by publishing new metadata, often with a certificate that
is self-signed and sometimes already past its date. Refusing expired
certificates would lock people out on a date the provider does not care
about; checking the certificate the message carries would let any
holder of any certificate sign in. Fetching at save rather than at
every sign-in keeps the sign-in path offline and the metadata change
an administrator's deliberate act, visible in the audit line.

## 4. Only sign-ins this engine started

**Built.** The start writes the request id and the engine's endpoints
into a flow keyed by the relay state, which the browser carries in a
cookie (`logline_saml`, SameSite=None over TLS because the provider's
answer is a cross-site POST). The response must carry the relay state
of a live flow, the cookie must match, and `InResponseTo` must be that
flow's request id; the flow is spent on first use. A response with no
`InResponseTo` (a sign-in started at the identity provider) is refused.

**Why.** A response bound to a single-use request cannot be replayed:
the second presentation finds no flow, so no assertion-id cache is
needed, and the cookie binding keeps an attacker from completing a
victim's browser with the attacker's own assertion (login CSRF).
IdP-initiated sign-in gives up both properties for the convenience of
a tile on the provider's portal; the portal can link to the start URL
instead.

## 5. SHA-1 behind a switch

**Built.** RSA-SHA1 signatures and SHA-1 digests are refused unless the
provider has `allow_sha1`; the test warns while it is set.

**Why.** SHA-1 is deprecated for signatures, and Okta, Entra and ADFS
sign with SHA-256 by default, but some installations (SimpleSAMLphp
1.15, the lab provider, among them) still default to SHA-1. A switch
per provider, with a warning, lets those in without lowering the bar
for the rest.

## 6. No encryption, no signing by the engine

**Built.** The engine signs nothing (no `AuthnRequestsSigned`) and
decrypts nothing, so it holds no SAML key. Encrypted assertions, signed
requests, single logout and the artifact binding are not built; the
metadata says so (`WantAssertionsSigned`, no `KeyDescriptor`), and an
encrypted assertion is refused with the instruction to turn encryption
off for the application.

**Why.** Every provider can leave assertions unencrypted over TLS,
which is what the ACS is served over, and the attributes a sign-in
carries are a username, a name, an e-mail and group names. Encryption
would mean a key pair per engine, its lifecycle, `xmlenc` with its own
attack surface, and a metadata that providers must re-read when the
key rotates. Single logout needs the same key and is rarely wanted on a
logging console. Should someone need them, the key and the metadata
`KeyDescriptor` are the first step, and the verifier is unchanged.
