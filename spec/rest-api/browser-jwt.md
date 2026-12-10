# Browser JWT authentication (#788)

**Approved transport; implementation contract, not shipped.** The current runtime
and generated OpenAPI still expose only Basic and opaque Bearer sessions. This
contract must not be advertised as available until the verified-principal
prerequisite below and all browser acceptance tests are implemented.

[Planned OpenAPI](browser-session.planned.yaml) describes the proposed DTOs/routes;
it is deliberately excluded from the shipped root document.

## Decision and compatibility

Use two host-only cookies, `__Secure-gvm_access` and `__Secure-gvm_refresh`, both
`HttpOnly; Secure; SameSite=Strict`, never JavaScript token storage. Primary
reference: greenbone/gsad#489 at
`ff0c28b8734df0571f8d311de2d4a74a34df7c3c`. See
[ADR](../../docs/decisions/0001-browser-jwt-cookies.md). CLI JWT transport is
explicitly deferred. Existing `POST/GET/DELETE /session`, Basic request-scoped
credentials, and opaque Bearer tokens retain their semantics. A JWT-looking
Bearer string remains an opaque gateway-session lookup; never sniff token shape.

All paths below are relative to the configured versioned API root (default
`/gvm/public/v1`). On browser routes any Authorization header is rejected (400),
except login, which requires exactly one Basic header and no existing auth
cookies. On ordinary resource routes an Authorization header combined with
either auth cookie is rejected (400); neither silently wins. Duplicate auth
cookies, malformed cookies, partial pairs and oversized credentials fail closed.
Unrelated cookies do not select JWT mode. Operational probes are unaffected.

## Routes and DTOs

| Route | Request | Success |
| --- | --- | --- |
| `POST /browser-session` | Basic credentials, empty body, Origin and `X-GVM-CSRF: 1` | 201, both cookies, Location `/browser-session`, JSON `{ "gmpVersion": "22.7", "refreshExpiresAt": 1800000900 }` |
| `GET /browser-session` | both cookies | 200, backend-verified `{ "userId": "UUID", "gmpVersion": "22.7" }` |
| `POST /browser-session/refresh` | both cookies, empty body, Origin and `X-GVM-CSRF: 1` | 200, replacement cookies and same metadata as login |
| `POST /browser-session/logout` | both cookies, empty body, Origin and `X-GVM-CSRF: 1` | 204, both deletion cookies |

Refresh and logout are explicit POST state-transition exceptions, not GET side
effects. No DTO includes either credential. All successes and failures in this
flow use `Cache-Control: no-store`; errors use the existing RFC 9457 contract.
Missing/invalid/expired ordinary access credentials return 401; forbidden origin
or Fetch Metadata returns 403; malformed or ambiguous credentials return 400;
rate/queue limits return 429; unsupported JWT capability returns 501; transport
and malformed backend responses return 502, backend unavailable 503, timeout 504.
Typed GMP semantic authentication failure (including GMP 400 Authentication
failed) maps to 401, not ordinary REST invalid input. Never echo GMP status text,
headers, passwords or token material in logs, spans, problems or URLs.

## Trusted identity and resource execution

Every ordinary cookie-authenticated request opens a fresh GMP connection,
authenticates the access token using typed `AuthenticateRequest::with_token`,
and executes its resource command on that **same** authenticated connection.
Disconnect on completion/error/cancellation; bound connection/command concurrency
using existing queue and rate policies. Never cache successful token authentication
past a request, so expired access is not accepted via a retained authenticated
connection. gvmd enforces authorization for each backend operation.

Gateway-owned job ownership, audit identity and per-user limits require a stable
principal verified by gvmd. Use a typed verified-principal capability bound to
successful access authentication, yielding the subject UUID; use a separate
principal namespace from legacy username ownership. Do not equate UUID strings
with usernames, list visible users to guess the current user, trust a caller's
username, or decode unsigned JWT claims to create a gateway session. Background
jobs require an explicit bounded connection ownership transfer, and cannot use
request-scoped cleanup to destroy the worker's live transport. Cross-mode access
to legacy username-owned jobs is not inferred from matching display names.

**Prerequisite:** pinned rust-gvm `ca546a9ed92145af8ec3db96c588d17e1976c92c`
returns role/timezone/tokens but no verified subject or username in
`AuthenticateResponse`; `GmpClient` has no verified-principal API. Token
authentication establishes a GMP connection but alone cannot reconstruct the
user identity required by gateway jobs. Implementing protocol identity extraction
locally would violate the GMP ownership boundary. Request upstream typed support
based on actual gvmd behavior before wiring these routes. If gvmd cannot provide
this identity, the alternative is an explicitly reviewed server-side login-bound
registry, not an unverified claim workaround. That alternative would need restart,
replica-affinity, persistence and token-binding lifecycle decisions and is not
silently introduced by this contract.

## Cookies, deployment and reload

Cookie Path is exactly the normalized configured API root **with trailing slash**
(e.g. `/gvm/public/v1/`); resource and browser-session routes are descendants.
Reject ambiguous/invalid base-path configuration, traversal, semicolons and
control characters. Do not set Domain. Both cookies persist until the backend
refresh-expiry absolute timestamp, including the access cookie: the expired access
JWT must still be sent for refresh/revocation. Never use unverified JWT expiry
claims to set cookie lifetime. Cookie lifetime does not authorize ordinary access.
Compute Max-Age from backend expiry and current clock, bounded to representable
cookie values; an already-expired issuance is unusable. Deletions use the same
name, Path, host scope, Secure, HttpOnly and SameSite, with Max-Age=0 and an expiry
in the past. Changing the configured path requires clearing cookies at the old
path during migration; never widen scope automatically. `__Host-` is intentionally
not used because that prefix requires Path=/.

Browser mode requires a configured canonical HTTPS public origin. Secure is never
disabled, including development (use local HTTPS). Ignore client-controlled Host,
Forwarded and X-Forwarded-* for policy decisions. TLS termination is allowed only
through explicitly configured trusted proxy peers; direct plaintext listeners
must not expose this mode. Configuration validation must reject browser enablement
without a verifiable TLS/trusted-proxy deployment. Do not infer trust from headers.

After reload both HttpOnly cookies are available to browser fetch with credentials;
GET inspection validates access via gvmd, then a 401 can initiate a coordinated
refresh. An expired access cookie is retained for that operation. No JavaScript
persistence, username hint, third cookie or login password is required.

## CSRF and CORS

Use an explicit canonical-origin allowlist, deny by default; exact scheme/host/port
matching, never reflected arbitrary origins or wildcard with credentials. SameSite
Strict means cross-site embedding/clients are unsupported. Cross-origin browser
clients must be explicitly permitted and same-site; do not relax SameSite to make
arbitrary origins work. Credentialed CORS sends only the matched origin,
`Access-Control-Allow-Credentials: true`, and `Vary: Origin`; preflight additionally
varies on request method/headers. Limit allowed headers to required Basic login,
Content-Type and X-GVM-CSRF and methods to the actual route; never expose Set-Cookie.
OPTIONS preflight performs no auth or backend operation and sets no cookies.

All unsafe cookie-authenticated operations (including login, refresh, logout and
resource mutations) require a non-null allowlisted Origin plus `X-GVM-CSRF: 1`.
Reject absent Origin; Referer is not a fallback. Reject `Sec-Fetch-Site: cross-site`
or `none`, navigation/no-cors modes and contradictory metadata. Safe requests with
Origin must pass the same allowlist; safe requests without Origin are allowed only
with `Sec-Fetch-Site: same-origin` and a fetch (not navigation) mode. Reject missing
both provenance sources. Fetch Metadata cannot override failed Origin checks.
Apply these checks before any credential parsing/backend side effect. SameSite is
an additional protection, not the CSRF authorization mechanism. Failed CSRF/CORS
requests must not clear/rotate another site's cookies.

## Rotation, failure and logout

Refresh/logout bypass ordinary access authentication and expiry middleware. Send
both supplied credentials directly to typed gvmd refresh/revoke on a fresh
connection; gvmd validates signature, subject, refresh-session ownership and replay,
including when access has expired. Do not probe features on either path. Cookie
pairs arriving on these routes have no trusted expiry metadata; do not synthesize
an authorization decision from a placeholder expiry.

Coordinate refresh single-flight across tabs (Web Locks/BroadcastChannel in a
browser client) and across concurrent API requests with a bounded in-flight
credential-digest guard. Reject an overlapping refresh (409) without clearing
cookies that may have just rotated. Never retain/log plaintext tokens in guards.
Backend single-use enforcement remains authoritative across instances. Do not
persist/replay a replacement as a retry cache. A caller must not race logout with
refresh; serialize both through its coordinator. Assemble both Set-Cookie headers
before sending a successful response; never publish only one half.

A refresh dispatched to gvmd is never retried automatically, even after timeout,
client cancellation, malformed result or lost response: consumption may already
have occurred. On a delivered uncertain refresh failure clear both cookies and
require login; a lost response means the browser must not retry its old pair.
Coordinate waiters around the one result; do not auto-replay arbitrary mutations.
An application may retry an explicitly safe read once after successful refresh.

Logout revokes the selected refresh session, not all user sessions. Once admitted
by CSRF/provenance checks, always clear both cookies on logout success or backend
failure; return the real error on failure, not a false 204. Unknown/partial pairs
can clear local cookies after provenance validation but do not claim revocation.
Disconnect is not revocation. Already-issued access JWTs remain valid until expiry,
even after refresh revocation; clearing cookies is local cleanup, not immediate
access-token invalidation. Failure/cancellation may leave uncertain backend state.

Login and refresh have explicit existing client-address/global rate budgets;
authenticated resources use verified-principal budgets only after authentication.
Use trusted peer extraction, body/header size caps and bounded in-flight backend
work. Reject excess work before authentication; do not key a rate bucket on an
unverified subject. Never log Cookie/Set-Cookie/Authorization or request bodies.

## Independent issuance feature detection (implemented separately)

On the exact issuance connection: connect/version negotiation, successful password
authentication requesting tokens, then typed `get_features` immediately. Inspect
`ENABLE_JWT_AUTH.enabled`, not `compiled_in`. Explicit false returns 501 with
`JWT authentication is disabled on the backend`, before incomplete-pair handling.
A missing feature entry returns 501 with `backend does not advertise JWT authentication`.
Query/parse/transport failure remains a distinct sanitized discovery error, not
"disabled". Only after enabled discovery accept a complete nonblank pair. Failed
password login never probes. Refresh, revoke and access authentication never probe.
Malformed typed authentication responses may fail before discovery; no local XML
inspection is added to recover an upstream parse error.

## Required qualification

Sidecar unit tests cover policy, cookie attributes/clearing/base paths, strict
credential selection, metadata/CSRF/CORS negatives, proxy trust, no-store and
redaction. Integration tests cover enabled/disabled/missing discovery, same-client
ordering, auth400 semantics, incomplete responses, legacy Basic/opaque sessions,
forged/expired cookies, cross-user jobs, reload, rotation/replay, concurrent tabs,
logout errors and uncertain replies. Real-gvmd browser E2E is required for expiry,
refresh revocation and outstanding access validity; mock tests are not that proof.
Run workspace tests, fmt, strict all-target/all-feature Clippy, architecture and
security gates. Browser cases remain blocked/unimplemented until typed identity
support is available; publishing this contract does not mark #788 complete.

Upstream prerequisite: [rust-gvm#901](https://github.com/greenbone/rust-gvm/issues/901).
