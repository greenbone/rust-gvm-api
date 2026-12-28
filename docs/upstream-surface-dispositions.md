# Buffered exchange cancellation (#802)

The workspace pins rust-gvm `bf126cffae07aeffb150aa04bd420ed49cc45261`
(merged upstream PR #920). If a report deadline or cancellation drops an
in-progress buffered exchange, rust-gvm invalidates the transport before the
shared client can be reused. This applies to both rendered and JSON exports.

# Backend JWT lifecycle addition (#786)

The immutable workspace dependency adopts merged rust-gvm PR #905 at
`024050cc93a378927fed08c67c59b0d3fa2b39f9` for optional refresh renewal (#904),
building on the backend-only JWT lifecycle from merged PR #899. `refresh_token` and `logout` are classified
as **internal**: they are delegated through `BackendTokenPort`, never exposed as
REST routes. Typed token authentication returns only the negotiated protocol
version, not a gateway identity. See [backend JWT ownership and usage](backend-jwt.md).
The release-tag inventory below remains a historical v0.12.0 baseline; it does
not include these two later helpers. The dependency revision is enforced
separately by the architecture test and the workspace manifest.

# Historical adopted rust-gvm v0.12.0 baseline

The release inventory was adopted at immutable rust-gvm v0.12.0 commit
`ab437cfaab51b636b0ef69bddde09103dbb16b92`. The published release retains the
reviewed 270-helper feature-stack facade. AD verification/discovery helpers are
exposed through the #727–728 REST slices; inventory-token retrieval is exposed
by #731. Other dispositions remain unchanged. Historical release notes below
describe the prior baseline.

# rust-gvm upstream surface dispositions

This document records the deliberate product-surface decisions completed while
`main` adopted canonical typed requests from `rust-gvm`. Upstream request
availability does not by itself authorize a REST route, domain port, or OpenAPI
operation. Completed issue #381 is the closure record for the v0.7.0 baseline;
new upstream methods require a new, explicit disposition review.

Issue #588 established the reviewed rust-gvm v0.8.0 facade inventory, and issues
#620 and #634 advanced the accepted inventory baseline through v0.10.0. For
#723, the v0.10.0 and v0.11.0 `gvm-client/src/typed` trees were compared at the
two release commits and are byte-identical, retaining the same 267 public async
helpers. The inventory and disposition ledger therefore advance atomically,
with unchanged method dispositions, to v0.11.0 release revision
`bee36e69c2bfe9e4bc169a346600fcc9cebc2283`.

The v0.11.0 public typed model adds generic NVT reference entries to result and
catalog NVT responses, and its existing agent-group modification request now
supports explicit membership clearing on compatible gvmd versions. Neither
change adds a facade method or, by itself, changes the gateway's published REST
contract; adopting new response fields or clear semantics remains a separate
contract and implementation decision.

The v0.12.0 release packages the adopted feature stack without changing its
typed-facade method inventory. The complete method-level closure record is the
machine-readable
[`upstream-surface-dispositions.tsv`](upstream-surface-dispositions.tsv). It
classifies every public async method in the pinned `rust-gvm` typed facade as
exactly one of `exposed`, `mapped`, `internal`, `blocked`, `deferred`, or
`omitted`, with a review rationale and repository evidence. The offline drift
guard reconciles that ledger against the checked-in
[`rust-gvm-v0.12.0-typed-facade.tsv`](../crates/gvm-gateway-gvmd/tests/fixtures/rust-gvm-v0.12.0-typed-facade.tsv)
snapshot at the accepted release. A separate architecture assertion pins every
workspace rust-gvm component to the canonical repository and the same immutable
v0.12.0 release commit.
This table remains the family-level product narrative; the TSV is the
exhaustive per-method source of truth.

The [planned GMP feature supplement](../spec/rest-api/planned-gmp-features.md)
records downstream contracts and prerequisites for API #727–736 after rust-gvm
#847–857. It does not advance the accepted release inventory or change any
implemented disposition below. In particular, scanner #850 remains an upstream
sensor-port correction, not authorization for REST scanner writes; report
scan-config metadata does not authorize specialized audit/delta routes.

Disposition meanings are deliberately closed:

- `exposed`: a public REST operation directly represents the upstream method;
- `mapped`: another documented REST workflow or mode represents it;
- `internal`: the gateway uses the capability without exposing raw GMP
  semantics;
- `blocked`: exposure requires missing typed upstream support;
- `deferred`: a future contract needs separate product or security review; and
- `omitted`: the operation is deliberately outside the gateway surface.

| Upstream family | Downstream disposition | Existing supported distinction |
| --- | --- | --- |
| Agent integration configuration | Deferred under #381/#401; integration endpoints and mutable connection details need an explicit ownership and secret-handling contract. | Existing agent, agent-group, installer-instruction, support-bundle, and synchronization routes remain supported. |
| Alert clone, test, and trigger controller commands | Omitted under #381; the bounded alert resource exposes list, detail, create, update, and delete without adding controller-style actions. | Existing alert CRUD behavior remains unchanged. |
| Report import: `ImportReportRequest` / `import_report` | Adopted by #570 as bounded `POST /reports` collection creation. The body is opaque outside rust-gvm, limited to 10 MiB while reading, and allowlisted to `application/xml`. | Existing import-task creation supplies the required task relationship; optional `inAssets` preserves omission versus explicit `false`, and success returns the canonical report readback location. |
| Report-export lifecycle: `export_scan_report`, `get_report_exports`, `download_report_export`, and `cancel_report_export` | Adopted internally by the existing asynchronous REST report-export job contract. The worker retains the opaque backend export ID, polls typed lifecycle states with bounded timing, downloads into the existing in-memory artifact model, and reconciles active backend cancellation for job and session cancellation. Terminal exports remain subject to gvmd retention. | Existing `/reports/{id}/exports`, `/jobs/{id}`, and `/jobs/{id}/result` paths remain unchanged. |
| Audit/scan-specific report reads and export helpers, including `export_audit_report`, `export_delta_audit_report`, and `export_delta_scan_report` | Existing type-neutral reads and supported export selection map to report resources and the asynchronous job workflow. The three new audit/delta helpers are omitted because no existing public contract selects those specialized operations. | Report IDs use the existing `/reports/{id}` family; this layer adds no audit-specific or delta-export route. |
| Report-configuration list, detail, create, clone, modify, and delete | Omitted under #381; no administration REST surface is planned in this migration. | `reportConfigId` remains an optional, validated selector on synchronous and job-backed report export. |
| Report-format create/import, clone, modify, delete, and verify | Omitted or deferred under #381; canonical upstream mutation requests do not authorize new administration routes. | Existing report-format list/detail and report export selection remain supported. |
| TLS-certificate create/import, clone, modify, and delete | Omitted under #381; this migration does not add certificate administration or transport TLS/mTLS controls. | Existing global TLS-certificate list/detail and report-scoped projections remain supported. |
| NVT and result projections | The v0.8.0 release's optional catalog-NVT `discovery` flag and source-shaped result-NVT `type_metadata` string, plus v0.9.0's optional EPSS projection on catalog NVTs and ordinary-result NVT references, are adopted additively on existing resources. | `discovery`, `typeMetadata`, and `epss` are optional and omitted when gvmd does not provide them; aggregate report-vulnerability, closed-CVE, note, and override NVT summaries remain EPSS-free. `typeMetadata` is not parsed or narrowed by the gateway. |
| NVT preference and scan-config NVT/family selection mutations | Adopted through completed #523 using canonical typed requests; the migration added no routes and did not alter the existing public contract. | Existing NVT, NVT-family, scan-config NVT, preference, and selection routes keep their current REST/OpenAPI surface. |
| Generic SecInfo dispatch and observed-vulnerability detail | Omitted under #381; the gateway keeps the existing specialized CVE, CPE, CERT-Bund, DFN-CERT, and vulnerability list/detail disposition and does not expose the upstream generic command as a new endpoint. Additional detailed NVT `tech_info.description_md` and the `web_application_vt` subtype remain unconsumed with that generic get-info surface. | SecInfo identifiers remain opaque strings, and existing list filters, pagination, conversions, and error mapping remain supported. |
| Agent support-bundle encryption selector | Adopted as the optional `encryption` query on the existing support-bundle download route. | Omission, explicit `false`, and explicit `true` remain distinct through REST, domain, and the typed request; no new route is added. |
| System discovery additions: public settings, aggregates, features, license, help/schema, resource-name lookup, system reports, feed-sync, auth-description, and related administrative operations | Omitted or internal/deferred under #381/#401; issue #528 consumes canonical typed support only for existing version, authentication, timezone, and feed reads and adds no routes. | The existing read-only system-discovery surface remains limited to public version fallback, authenticated backend timezone discovery, and filtered feed status. Canonical optional feed access metadata maps missing values to `false` so the established required REST booleans remain non-null. |
| Current-user settings: `GetUserSettingsRequest`, `GetUserSettingRequest`, and `ModifyUserSettingRequest` | Adopted by #529 for the existing #381 current-user settings surface; this is not generic global-setting administration. | Existing `GET /user-settings`, `GET /user-settings/{id}`, and `PUT /user-settings/{id}` routes remain unchanged. `POST` and `DELETE` stay omitted. |
| Authentication configuration: `DescribeAuthRequest` and `ModifyAuthRequest` | Internal/deferred under #401. Authentication-configuration discovery and mutation require a separately reviewed administration and secret-handling contract. | Session authentication and existing user authentication-type fields remain supported; no auth-configuration route is added. |
| License administration: `GetLicenseRequest` and `ModifyLicenseRequest` | Omitted under #381/#401. License content and replacement/clear operations are appliance administration, not part of the current gateway resource surface. | Existing version and feed-status discovery remain supported; no license route is added. |
| Global settings administration: `GetSettingsRequest` and `ModifySettingRequest` | Omitted under #381/#401. Global settings must not be confused with the authenticated principal's existing user-setting resources. | Only the three current-user setting operations listed above are public. |
| Wizard execution: `RunWizardRequest` | Omitted under #381. Wizard execution is an open-ended controller command with confidential parameters and needs an explicit product/API design before exposure. | Existing concrete task, target, and scan-config workflows remain supported; no wizard action route is added. |
| Trash cleanup and recovery: `EmptyTrashcanRequest` and `RestoreRequest` | Deferred under #381. Bulk permanent cleanup and cross-resource restoration need resource-specific authorization, destructive-operation, and HTTP-semantics review. | Existing resource-specific delete behavior remains unchanged; no trashcan or restore route is added. |
| Scanner administration: `CreateScannerRequest`, `CloneScannerRequest`, `ModifyScannerRequest`, `DeleteScannerRequest`, and `VerifyScannerRequest` | Deferred under #401. Connection credentials, verification side effects, and appliance ownership require a dedicated administration contract. | Existing scanner list/detail and agent installer-instruction reads remain supported; scanner mutation/action routes stay absent. |
| Removed #664 compatibility surfaces: `ModifyLicenseWithOptsRequest`, `RunWizardWithOptsRequest`, `RestoreFromTrashcanRequest`, the former user-setting option bags, and their free builders/facade forwarding forms | Omitted as upstream cleanup artifacts, not downstream operations. Their canonical replacements inherit the explicit adopted, omitted, internal, or deferred dispositions above. | No compatibility endpoint, local GMP builder, or alias is introduced. |


### Implemented report projection adoption (#734–736, #742)

See [endpoint/source matrix and limitations](report-projection-adoption.md).
Application summaries now carry optional typed counts/threat. Full and summary
result NVTs carry open-string type where their actual typed source provides it;
ordinary results and catalog NVTs carry generic raw refs. No KEV data is
fabricated: its producer/typed dependencies are documented separately.

Report detail and gateway JSON exports use the typed structured scan-report
snapshot for report-specific task.scanConfig. Generic report lists omit that
field because their upstream task is only NamedEntity; extending generic list
coverage requires upstream typed generic Report support. Generic ResourceRef
and current-task reads are unchanged, as are omitted audit/delta surfaces.
