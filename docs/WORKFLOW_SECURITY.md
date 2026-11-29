# Workflow Security Policy

The required `Security` check is a fail-closed aggregate over Cargo Audit,
Cargo Machete, Cargo Vet, security-policy regression tests, SBOM quality,
Cargo Geiger evidence, the first-party unsafe-code gate, and direct Semgrep.
Every dependency must finish with `success`; failure, cancellation, or an
unexpected skip makes the aggregate fail without changing its branch-protection
context name.

## Deterministic tooling and workflow actions

External actions are pinned by full commit SHA. Rust jobs use Greenbone's
`greenbone/actions/setup-rust` action with cache keys that separate the job,
toolchain, runner OS and architecture, relevant Cargo tool versions, and
`Cargo.lock` content. Keep those dimensions when adding or changing a cache;
sharing target output across jobs, architectures, or toolchains is unsupported.

Cargo-based CI and security tools are installed with an exact version and
`--locked`. The versions live in the workflow `env` blocks; do not replace them
with tags such as `latest`, version ranges, or unpinned installs. The setup
action caches Cargo binaries, so the first run for a new tool version compiles
the tool while subsequent runs can restore the pinned binary. Cargo Geiger is
the exception for scan state: its command retains an isolated `CARGO_HOME` and
`CARGO_TARGET_DIR` so cached installer or registry state cannot affect unsafe
code evidence.

Networked jobs use least-privilege permissions and StepSecurity Harden-Runner
in audited-egress mode. Move to an egress allowlist only after observed Cargo,
crates.io, GitHub, Go, Semgrep, and SARIF endpoints have been reviewed across
scheduled, pull-request, and merge-queue runs.

## Updating Cargo Vet evidence

The repository-owned Vet store is `supply-chain/` and applies to Cargo's locked,
all-feature workspace graph. `config.toml` contains exact-version bootstrap
exemptions plus the Google, Mozilla, and rust-gvm review imports; it contains no
wildcard exemptions. `imports.lock` freezes the imported evidence used by CI.

For a dependency update:

1. Run `cargo vet --locked` to identify missing evidence.
2. Prefer a qualifying imported audit. Refresh deliberately with
   `cargo vet regenerate imports`, inspect the diff, and commit the resulting
   `imports.lock` change.
3. If no suitable review exists, inspect the crate or version delta and record
   it with `cargo vet certify` using the narrowest applicable criterion.
4. Use a new exact-version exemption only to record an explicitly reviewed
   bootstrap decision. Explain that decision in the PR; never add wildcard,
   open-ended, or undocumented broad exemptions.
5. Run `cargo vet --locked` again before pushing.

## SBOM policy

Security and tagged releases both call `scripts/generate-sboms.sh`; workflow
policy tests reject either lane reimplementing or bypassing that command
contract. The script verifies `Cargo.lock` through
`cargo metadata --locked --all-features`, then uses pinned `cargo-cyclonedx`
0.5.10 to generate CycloneDX 1.6 JSON and XML for every member of
`supply-chain/workspace-packages.toml`. `collect_workspace_sboms.py` fails unless
exactly one document of each format exists for every inventoried package. The
checksum-pinned CycloneDX CLI validates every post-processed JSON and
generator-native XML document against the 1.6 schemas.

License conclusions are opt-in and occur only after pinned `cargo-deny` 0.20.2
successfully checks `deny.toml` in the same script. A sole, simple Cargo SPDX
identifier in `[licenses].allow` becomes matching declared and concluded
license objects. Composite expressions, `LicenseRef` or custom values,
malformed or disallowed entries, non-Cargo components, and existing conclusions
remain untouched. Exact unqualified `pkg:cargo/name@version` PURLs receive a
URL-encoded crates.io distribution reference; qualified, fragmented, local,
and non-Cargo PURLs do not.

The transform also adds deterministic document licensing, build lifecycle,
supplier, and repository metadata. It deliberately does not synthesize CPEs,
CycloneDX signatures, or completeness claims. XML remains generator-native.
Pinned `sbomqs` 2.1.4 scores the exact transformed JSON files, and
`check_sbom_quality.py` fails if its machine-readable report is absent,
malformed, incomplete, or below 8.3 for any file. Security uploads both formats
and the report as workflow evidence.

When updating any SBOM tool, review its release notes and atomically update the
matching pins in Security and release publication. Run the helper and workflow
policy tests, generate all seven JSON/XML pairs, validate both formats, and
confirm every JSON score remains at least 8.3.

## First-party unsafe-code policy

`supply-chain/workspace-packages.toml` is the explicit first-party inventory.
The security helper compares it with locked Cargo metadata before producing one
Cargo Geiger JSON report per member. Adding, removing, or renaming any workspace
member without updating the inventory therefore fails both Geiger jobs.

All inventoried packages currently have a zero-unsafe policy. Transitive
dependency unsafe counts remain visible in the uploaded reports but do not
become false first-party violations. A future exception requires a separately
reviewed issue and PR that documents the exact package, code boundary, safety
invariants, owner, and removal trigger; it must also add a narrow machine-
checked allowance rather than weakening or skipping the workspace gate.

## Local policy verification

Run the deterministic helper suite with:

```bash
python3 -B -m unittest \
  tests.test_sbom_postprocess \
  tests.test_sbom_quality \
  tests.test_verify_sbom_release \
  tests.test_workspace_security \
  tests.test_security_workflow -q
cargo vet --locked
```

The normal Rust format, test, strict Clippy, Cargo Deny, Cargo Audit, Cargo
Machete, and live REST Discovery Scan E2E gates remain unchanged.
