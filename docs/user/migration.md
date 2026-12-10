# Technology Preview API migration notes

## Public API base path

The versioned API moves from `/api/v1` to `/gvm/public/v1`. Update client
URLs and reverse-proxy routing accordingly; the old prefix is not an alias or
redirect. OpenAPI and browser documentation now live at
`/gvm/public/v1/openapi.json` and `/gvm/public/v1/docs`. Resource `Location`
headers and export-job result links use the new prefix.

The application-owned liveness and readiness endpoints move to `/gvm/health`
and `/gvm/ready`. Update deployment probe URLs from `/health` and `/ready`;
the former root paths are not retained as aliases. Both probes remain
unauthenticated and unversioned.

Ingress routing should forward `/gvm/...` to the API service without stripping
`/gvm`: the service routes the full path, including `/gvm/public/v1/...`.

## Authentication modes

Protected resource operations accept either a persistent bearer session or
request-scoped HTTP Basic credentials. Create a persistent session with
`POST /gvm/public/v1/session`; inspect or delete that session with bearer-authenticated
`GET` or `DELETE /gvm/public/v1/session`. When Basic credentials are sent directly to
a protected resource operation, the gateway creates a backend context for that
request and tears it down before returning.

## Removed ticket surface

The former `GET /gvm/public/v1/tickets` and `GET /gvm/public/v1/tickets/{id}` Technology
Preview routes have been removed. They now behave like other unknown routes and
return the standard `404` problem response. Integrations should manage tickets
through their external ticketing system rather than through this gateway.

## Report import

`POST /gvm/public/v1/reports` imports one XML report into an existing import task. It
requires `taskId`, accepts optional `inAssets`, enforces a 10 MiB body limit,
and returns `201 Created` with the canonical report `Location`. The XML body is
opaque to the gateway; typed rust-gvm code validates and constructs the GMP
request.

## Explicit scan-configuration and policy bases

The Technology Preview create contract now matches gvmd's copy-based
configuration lifecycle. `POST /gvm/public/v1/scan-configs` requires
`baseScanConfigId`, identifying an active scan configuration, and
`POST /gvm/public/v1/policies` requires `basePolicyId`, identifying an active policy.

The gateway no longer accepts name-only creation and never chooses a base
automatically. A missing or malformed selector, a nonexistent or trashed base,
or a base from the other configuration family returns the standard `400`
RFC 9457 invalid-input response.

Scan-configuration request example:

```json
{
  "name": "Custom full and fast",
  "comment": "Local copy",
  "baseScanConfigId": "daba56c8-73ec-11df-a475-002264764cea"
}
```

Policy request example:

```json
{
  "name": "Custom compliance policy",
  "comment": "Local copy",
  "basePolicyId": "085569ce-73ed-11df-83c3-002264764cea"
}
```

## Task host ordering

`hostsOrdering` is no longer accepted by task or audit create/modify requests.
Pinned gvmd versions do not parse a request-side host-ordering field, so the
previous Technology Preview input was misleading. Response-side
`hostsOrdering` remains unchanged when gvmd reports it.

## Tech Preview breaking change: structured agent schedules (#730)

This unreleased Tech Preview deliberately changes v1 schedule responses from string entries to objects. No negotiated or version endpoint is introduced. Migrate readers from `entry` to `entry.cron`; retain optional `entry.maxDelaySeconds` (absent differs from zero). Writes accept both legacy `"0 */6 * * *"` and `{"cron":"0 */6 * * *","maxDelaySeconds":30}` entries. Groups retain a single cron string and gain optional top-level `maxDelaySeconds`. Write delays are non-null integers in 0–2147483647; response observations preserve the full typed 0–4294967295 range. The public OpenAPI object schemas distinguish `AgentScheduleInput` writes from `AgentScheduleResponse` observations. Omission remains distinct from zero. An empty schedule array does not promise clearing schedules. Omitted group name on updates is preserved by fetching its authorized typed current representation; gvmd receives its required name. This behavior needs live Agent Control qualification.

## Planned browser JWT cookies (#788; not available yet)

Existing Basic authentication and opaque Bearer sessions do not change. Do not
send a gvmd JWT as a Bearer session token: it is not silently reinterpreted.
The approved browser mode will use two HttpOnly/Secure cookies, not JavaScript
local storage, and reject mixed Authorization/cookie credentials. CLI JWT remains
deferred. HTTPS, an explicit origin policy and coordinated refresh/logout are
required; changing the API base path requires deleting cookies at the old path.

The [browser contract](../../spec/rest-api/browser-jwt.md) and
[planned OpenAPI document](../../spec/rest-api/browser-session.planned.yaml) are
not part of the shipped runtime routes. Implementation is gated by
[rust-gvm#901](https://github.com/greenbone/rust-gvm/issues/901) for trusted
principal reconstruction; do not migrate clients until the implementation and
real-backend browser qualification are complete.
