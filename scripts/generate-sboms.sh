#!/usr/bin/env bash
# Generate, conservatively enrich, validate, and score the complete SBOM set.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT_DIR="${1:-${ROOT_DIR}/sbom-artifacts}"
QUALITY_REPORT="${2:-${OUTPUT_DIR}/sbomqs-results.json}"
QUALITY_THRESHOLD="${SBOM_QUALITY_THRESHOLD:-8.3}"
CARGO_CYCLONEDX_VERSION="${CARGO_CYCLONEDX_VERSION:?CARGO_CYCLONEDX_VERSION must be set}"
CARGO_DENY_VERSION="${CARGO_DENY_VERSION:?CARGO_DENY_VERSION must be set}"
CYCLONEDX_CLI_VERSION="${CYCLONEDX_CLI_VERSION:?CYCLONEDX_CLI_VERSION must be set}"
SBOMQS_VERSION="${SBOMQS_VERSION:?SBOMQS_VERSION must be set}"

if [[ -e "${OUTPUT_DIR}" ]]; then
  echo "SBOM output path already exists: ${OUTPUT_DIR}" >&2
  exit 2
fi

for tool in cargo cargo-cyclonedx cargo-deny cyclonedx sbomqs; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "Required SBOM tool is not installed: ${tool}" >&2
    exit 2
  fi
done

if [[ "$(cargo cyclonedx --version)" != *" ${CARGO_CYCLONEDX_VERSION}" ]]; then
  echo "cargo-cyclonedx does not match pinned version ${CARGO_CYCLONEDX_VERSION}" >&2
  exit 2
fi
if [[ "$(cargo deny --version)" != "cargo-deny ${CARGO_DENY_VERSION}" ]]; then
  echo "cargo-deny does not match pinned version ${CARGO_DENY_VERSION}" >&2
  exit 2
fi
if [[ "$(cyclonedx --version)" != "${CYCLONEDX_CLI_VERSION}"+* ]]; then
  echo "CycloneDX CLI does not match pinned version ${CYCLONEDX_CLI_VERSION}" >&2
  exit 2
fi
if ! sbomqs version | grep -Fq "GitVersion:    ${SBOMQS_VERSION}"; then
  echo "sbomqs does not match pinned version ${SBOMQS_VERSION}" >&2
  exit 2
fi

cd "${ROOT_DIR}"
cargo metadata --locked --all-features --format-version 1 >/dev/null
cargo cyclonedx --format json --all --all-features --target all --spec-version 1.6
cargo cyclonedx --format xml --all --all-features --target all --spec-version 1.6

python3 scripts/collect_workspace_sboms.py \
  --format json \
  --format xml \
  --remove-sources \
  "${OUTPUT_DIR}"

# License conclusions are enabled only after this pinned tool has successfully
# enforced the same deny.toml allowlist consumed by the postprocessor.
cargo deny --config deny.toml --locked check licenses
python3 scripts/sbom_postprocess.py \
  --cargo-toml Cargo.toml \
  --conclude-allowed-cargo-licenses \
  --deny-policy deny.toml \
  "${OUTPUT_DIR}"/*.cdx.json

for sbom in "${OUTPUT_DIR}"/*.cdx.json; do
  cyclonedx validate \
    --input-file "${sbom}" \
    --input-format json \
    --input-version v1_6 \
    --fail-on-errors
done
for sbom in "${OUTPUT_DIR}"/*.cdx.xml; do
  cyclonedx validate \
    --input-file "${sbom}" \
    --input-format xml \
    --input-version v1_6 \
    --fail-on-errors
done

sbomqs score --json "${OUTPUT_DIR}"/*.cdx.json > "${QUALITY_REPORT}"
python3 scripts/check_sbom_quality.py \
  --threshold "${QUALITY_THRESHOLD}" \
  "${QUALITY_REPORT}"
