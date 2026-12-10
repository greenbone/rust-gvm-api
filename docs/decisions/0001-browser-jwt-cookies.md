# ADR 0001: Two HttpOnly cookies for browser JWT authentication

Date: 2026-12-10. Status: transport accepted; implementation blocked on verified
principal support. Issue: greenbone/rust-gvm-api#788. Backend prerequisite #787
is still open at the time of this decision; do not assume it has merged.

## Context and decision

Follow greenbone/gsad#489 at ff0c28b8734df0571f8d311de2d4a74a34df7c3c:
keep both access and refresh credentials in HttpOnly cookies. gvmd#3281 requires
both for refresh/revocation, including expired access. Memory-only access plus a
refresh cookie fails after reload. GSA#5818 illustrates coordinated refresh; the
protocol reference is python-gvm#1417. Neither transport nor retries are copied
without this gateway's security/compatibility constraints.

The normative planned [browser contract](../../spec/rest-api/browser-jwt.md)
defines routes, DTOs, credentials, connection lifetime and failures. Both cookies
are always Secure and SameSite=Strict, host-only and scoped to the configured
versioned API root, not gsad's fixed Path=/. Both persist through refresh expiry,
so reload can supply an expired access JWT. HTTPS is mandatory, including local
development. Deny-by-default Origin/CSRF/Fetch-Metadata/CORS checks supplement
SameSite. Explicit trusted-proxy configuration, not forwarded headers alone,
controls terminated TLS. Basic and opaque Bearer remain unchanged; mixed modes
are rejected and CLI JWT is deferred.

## Identity boundary and implementation gate

A token-authenticated GMP connection is available in rust-gvm, but pinned typed
responses do not expose its verified principal. Gateway-local job access and
identity limits cannot safely use a guessed username or unsigned JWT subject.
The selected context model requires typed verified-principal support before
browser endpoints are enabled. All GMP response/identity protocol interpretation
stays upstream. This is not a reason to block independent same-connection feature
discovery in backend issuance.

A stateful registry bound to successful password login is a technically safe
alternative, but would reject unknown otherwise-valid cookies, lose restoration
on restart without persistence, need replica affinity/shared state, and introduce
additional atomic rotation/identity lifecycle policy. Do not silently introduce
that architecture as if it were stateless cookie restoration. Revisit explicitly
if upstream cannot supply a trusted identity capability.

## Consequences

No JavaScript token persistence, third cookie, unsigned claims, silent Bearer
migration or automatic consuming-operation retry. Browser clients coordinate
refresh/logout and treat uncertain responses as requiring login. Outstanding
access JWTs survive logout until backend expiry. No local disconnect is advertised
as revocation. Do not advertise planned routes in generated runtime OpenAPI before
the upstream gate and browser qualification pass. #788 remains open while blocked.

Upstream prerequisite: [rust-gvm#901](https://github.com/greenbone/rust-gvm/issues/901).
