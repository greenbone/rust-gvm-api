# Planned browser refresh renewal amendment (#791)

**Design only, not a shipped endpoint.** This amends the empty-body refresh
request in the [#788 / #790 browser contract](https://github.com/greenbone/rust-gvm-api/pull/790)
(reviewed at `6cbdd844f633bee76aefd96b548efea0554c3153`). That PR is still open;
this document is independent of its issuance-only feature discovery. Integrate
this amendment into its planned OpenAPI before implementing browser routes.
The shipped OpenAPI, Basic authentication and opaque Bearer sessions are unchanged.

## Proposed request and authoritative response

`POST /browser-session/refresh`, relative to the configured API root, receives
both HttpOnly cookies and an optional JSON object `{ "renew": false }` or
`{ "renew": true }`. An empty body or `{}` omits the selection and preserves
backend default renewal. If supplied, `renew` must be a boolean: reject null,
strings, numbers, arrays, duplicate keys and unknown properties with 400 before
backend dispatch. A nonempty body requires `Content-Type: application/json`;
unsupported content types return 415. This replaces only refresh's empty-body
restriction, not login/logout's request contracts.

| Selection | Backend operation | Intended browser trigger |
| --- | --- | --- |
| omitted | omit typed renewal option; gvmd renews by default | compatibility only; new clients choose explicitly |
| `false` | rotate both tokens, preserve existing refresh-session deadline | timer/background polling, automatic safe-read recovery after 401, reload/restoration |
| `true` | rotate both tokens, grant the configured refresh lifetime | explicit “Continue session” action or refresh triggered by a genuine user-initiated interaction |

A passive open tab, focus/visibility change, reload, periodic poll or network retry
is not user activity. The browser coordinator may remember a genuine user gesture
(e.g. navigation or a submitted action) and consume it once for the next refresh;
clear this activity marker when dispatching, not on successful response. Do not
turn a timer into indefinite keepalive. Renewal is still a caller-selectable
backend capability, not a server-verifiable proof of human activity. This browser
policy does not claim to enforce a hard maximum lifetime against arbitrary clients.

The success response remains replacement cookies plus login metadata
`{ "gmpVersion": "22.7", "refreshExpiresAt": 1800000900 }` with no token fields.
Use the **returned** `refresh_token_expiration_time` for `refreshExpiresAt` and
both cookies' absolute Expires / bounded Max-Age in every mode; never calculate
`now + configured lifetime` or retain stale request metadata. In false mode the
backend preserves the absolute deadline, while the remaining cookie lifetime
shrinks. This deadline is unrelated to opaque gateway-session idle `expiresIn`.
Already-expired returned deadlines are unusable in the planned browser flow.

## Unchanged security and concurrency requirements

Keep the approved two-cookie design: access and refresh both HttpOnly, Secure,
SameSite=Strict, host-only, scoped to the normalized configured API root. Both
persist through refresh expiry so reload can send even an expired access JWT.
Never expose or persist either token in JavaScript. Retain the #790 Origin,
X-GVM-CSRF, Fetch-Metadata, restrictive credentialed CORS and trusted-proxy rules,
including absent-Origin rejection on refresh. Validate provenance before any
backend effect. A renewal field does not bypass any of these checks.

Refresh remains pre-auth and may accept expired access only for pair validation
by gvmd; ordinary resource authentication must still reject expired access. Do
not add issuance feature probes to refresh or logout. The single-flight browser
and bounded server coordination must cover **all renewal modes together**, not
use separate locks for true/false. A concurrent user action waits for an ongoing
background rotation and uses its outcome; it must not start a parallel renewal,
retry the consumed old pair, or turn a lost response into a second request.
Publish both replacement cookies together, update UI countdown from that same
response, and notify waiters only after completion. No arbitrary mutation replay.
Keep no-store, secret redaction, logout semantics and uncertain-response handling
from #790; successful access JWT issuance does not imply immediate logout revocation.

## Implementation gate and future browser tests

Browser routes/cookies remain blocked on the verified-principal capability
tracked by [rust-gvm #901](https://github.com/greenbone/rust-gvm/issues/901), or an
explicitly reviewed alternative architecture. This backend renewal addition does
not implement that flow or close #788. Non-browser/CLI JWT transport remains
separately deferred; current CLI Basic/opaque-session support is unchanged.

When implementing the browser slice, contract tests must cover omitted/{}/false/
true, malformed selection and content type, preserved versus extended absolute
expiry, shrinking versus renewed Max-Age, both cookie attributes and UI metadata,
reload choosing false with expired access, user-activity renewal, background idle
expiry, mixed-mode single-flight across tabs, no retry after consumption or lost
response, and unchanged CSRF/Origin/CORS and legacy-session negatives. Verify real
gvmd expiry behavior separately; typed mock tests prove backend propagation only.
