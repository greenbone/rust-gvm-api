#!/usr/bin/env bash
# Install a checksum-verified CycloneDX CLI release for schema validation.
set -euo pipefail

VERSION="${CYCLONEDX_CLI_VERSION:?CYCLONEDX_CLI_VERSION must be set}"
DESTINATION="${1:?usage: install-cyclonedx-cli.sh DESTINATION_DIRECTORY}"

case "$(uname -m)" in
  x86_64)
    ASSET="cyclonedx-linux-x64"
    EXPECTED_SHA256="${CYCLONEDX_CLI_LINUX_X64_SHA256:?CYCLONEDX_CLI_LINUX_X64_SHA256 must be set}"
    ;;
  aarch64|arm64)
    ASSET="cyclonedx-linux-arm64"
    EXPECTED_SHA256="${CYCLONEDX_CLI_LINUX_ARM64_SHA256:?CYCLONEDX_CLI_LINUX_ARM64_SHA256 must be set}"
    ;;
  *)
    echo "Unsupported CycloneDX CLI architecture: $(uname -m)" >&2
    exit 2
    ;;
esac

mkdir -p "${DESTINATION}"
TARGET="${DESTINATION}/cyclonedx"
curl --fail --location --proto '=https' --tlsv1.2 \
  --output "${TARGET}" \
  "https://github.com/CycloneDX/cyclonedx-cli/releases/download/v${VERSION}/${ASSET}"
printf '%s  %s\n' "${EXPECTED_SHA256}" "${TARGET}" | sha256sum --check --strict
chmod 0755 "${TARGET}"
