# Backend JWT capability

This is a backend-only Rust capability, not a new REST authentication mode.
`BackendTokenPair` and `BackendTokenPort` belong to `gvm-gateway-domain`;
`BackendTokenService` in `gvm-gateway-app` delegates directly to that port.
The service requires only `Arc<dyn BackendTokenPort>`: it does not depend on
session managers, job registries, or `GatewayService`.

The public REST contract remains unchanged: `POST /session` issues an **opaque
gateway session token**, not a backend JWT. Backend access and refresh tokens
are separate credentials and must not be used as REST session tokens. This
capability does not expose a JWT endpoint, register a REST session, hold a
session connection, or associate jobs with these credentials.

## Operations and connection ownership

Each adapter operation opens a fresh backend connection; connections are not
registered or reused as gateway session contexts.

- **Issue:** authenticate username/password using the typed backend issuance
  capability; immediately query typed `get_features` on that same authenticated
  connection. Require `ENABLE_JWT_AUTH.enabled` before interpreting token-pair
  completeness. Explicitly disabled returns `NotImplemented` with "JWT
  authentication is disabled on the backend"; an absent feature returns
  `NotImplemented` with "backend does not advertise JWT authentication". Discovery
  failures retain their sanitized error category with "backend JWT feature
  discovery failed", not a false disabled result. Only then return a complete
  access/refresh pair. Failed login never probes. A typed parse failure during
  authentication cannot proceed to discovery.
- **Authenticate:** authenticate a backend access token and return only the GMP
  protocol version, not a REST session or a persistent connection.
- **Refresh:** consume the old pair and return a complete replacement on success.
  Refresh is a pre-authentication operation and must work without authenticating
  with the old access token, which may already be expired.
- **Revoke:** consume the pair and perform pre-authentication backend logout of
  its refresh session. An expired access token must not prevent this operation.
  Logout invalidates the refresh session, **not an already-issued access JWT**;
  that JWT can remain usable until backend-enforced expiry.

GMP construction/parsing remains in typed `rust-gvm` APIs. This capability does
not decode JWT claims, implement signing, emulate backend token support, or
impose a local refresh-expiry policy.

## Refresh renewal

`refresh_backend_tokens(pair)` preserves existing omission behavior (gvmd renews).
Use `refresh_backend_tokens_with_options(pair, BackendTokenRefreshOptions { renew })`
for an explicit policy: `None` omits the selection, `Some(false)` rotates both
credentials without extending the refresh deadline, and `Some(true)` rotates both
and grants the configured lifetime. Always replace the whole pair and trust its
returned `refresh_expires_at()`; never calculate a local replacement deadline.
This timestamp is not the opaque gateway-session idle timeout.

Existing third-party port implementations remain source-compatible: the additive
method delegates omission to their existing method and returns NotImplemented
for explicit options unless they implement support. It never silently ignores
`false`. The gvmd adapter implements all three modes via typed rust-gvm requests.
The dependency is pinned to merged #905 commit
`024050cc93a378927fed08c67c59b0d3fa2b39f9` (upstream #904).

The [planned browser renewal amendment](../spec/rest-api/browser-renewal.planned.md)
distinguishes background/reload rotation (`false`) from user activity (`true`).
It updates the pending #788/#790 design without exposing routes/cookies or
resolving the verified-principal implementation blocker.

## Ownership and failure semantics

A pair has private fields, rejects missing/empty/whitespace-only credentials,
preserves original token bytes and the signed backend refresh-expiry timestamp
(absolute Unix seconds, `i64`, never the gateway idle `expiresIn`),
and redacts both secrets in `Debug`. It implements neither `Clone` nor
`Serialize`. Borrowed accessors and a consuming `into_parts` are available for
deliberate credential use; do not log their results.

Refresh and revoke consume the pair. Neither an error nor cancellation returns
it. This is a Rust ownership safeguard, **not cryptographic revocation or
zeroization**. Callers can explicitly copy borrowed strings, and ordinary
string destruction does not guarantee erasure. Dropping a pair or a future
does not send logout or guarantee removal of backend state.

There are no automatic retries, retained credentials, recovery pairs, or
background cancellation cleanup. A timeout, disconnect, malformed response, or
cancellation may occur after the backend commits an operation. In particular,
issuance or refresh can leave an orphaned backend refresh session/new pair whose
credentials were never received by the caller. A failed revoke may or may not
have taken effect. Do not infer rollback from an error or cancellation, and do
not blindly retry a consumed refresh operation.

Keep exactly one owner/coordinator for each refresh session. Do not copy a pair
to fan out concurrent refresh requests: backend single-use enforcement can reject
replay and invalidate rotated descendants. Ownership constrains this API, not
other processes or deliberately copied credentials.

All adapter error details are fixed local messages; upstream transport, parser,
validation and status text are discarded because any of them may echo secrets.
Legacy gateway session deletion, idle reaping and job cancellation continue to
disconnect only; they never invoke this explicit refresh-session revocation.

Verification uses the typed upstream mock and scripted failure fixtures, not a
live gvmd deployment. Real-server JWT enablement and lifecycle interoperability
remain deployment qualification work.

## Typed use

The composition root supplies a backend adapter implementing `BackendTokenPort`.
This function needs no session or job registry:

```rust
use std::sync::Arc;
use gvm_gateway_app::BackendTokenService;
use gvm_gateway_domain::{BackendTokenPort, BackendTokenRefreshOptions, GatewayError};

async fn backend_only_flow(
    backend: Arc<dyn BackendTokenPort>,
    username: &str,
    password: &str,
) -> Result<String, GatewayError> {
    let service = BackendTokenService::new(backend);
    let pair = service.issue_backend_tokens(username, password).await?;
    let version = service
        .authenticate_backend_token(pair.access_token())
        .await?;
    // Background rotation must not keep an idle refresh session alive.
    let replacement = service.refresh_backend_tokens_with_options(
        pair, BackendTokenRefreshOptions { renew: Some(false) },
    ).await?;
    service.revoke_backend_tokens(replacement).await?;
    Ok(version)
}
```

This minimal example propagates errors; it is not a guaranteed cleanup strategy.
If authentication fails after issuance, dropping the pair does not revoke its
backend refresh session. Applications must choose an explicit lifecycle policy
and account for uncertain network effects without assuming access-JWT logout.

## Planned browser transport

The approved two-cookie design is documented separately in
[the browser contract](../spec/rest-api/browser-jwt.md) and
[ADR 0001](decisions/0001-browser-jwt-cookies.md). It is not exposed by this backend
capability. Typed verified-principal support is required before reconstructing
user-owned gateway resource/job contexts from cookies without login-bound state.
