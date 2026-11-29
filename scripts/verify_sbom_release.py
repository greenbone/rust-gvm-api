#!/usr/bin/env python3
"""Verify the release SBOM archive, checksum, inventory, formats, and score floor."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import tarfile
import tomllib
# XML inputs are size-bounded below and DTD/entity declarations are rejected
# before parsing. Keep the standard-library parser so release verification has
# no unpinned runtime dependency.
import xml.etree.ElementTree as ET  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml
from pathlib import Path
from typing import Any

try:
    from scripts.check_sbom_quality import check_report, entry_path
    from scripts.workspace_inventory import load_inventory
except ModuleNotFoundError:  # Direct execution adds scripts/ to sys.path.
    from check_sbom_quality import check_report, entry_path
    from workspace_inventory import load_inventory


CYCLONEDX_XML_NAMESPACE = "http://cyclonedx.org/schema/bom/1.6"
QUALITY_REPORT_NAME = "sbomqs-results.json"
MAX_ARCHIVE_MEMBER_BYTES = 16 * 1024 * 1024
SHA256_LINE = re.compile(r"^(?P<digest>[0-9a-f]{64}) [ *](?P<name>[^/]+)$")


class VerificationError(ValueError):
    """Release SBOM evidence violates the publication contract."""


def expected_members(package_names: list[str]) -> set[str]:
    documents = {
        f"{name}.cdx.{document_format}"
        for name in package_names
        for document_format in ("json", "xml")
    }
    return documents | {QUALITY_REPORT_NAME}


def verify_checksum(archive: Path, checksum: Path) -> None:
    lines = checksum.read_text(encoding="utf-8").splitlines()
    match = SHA256_LINE.fullmatch(lines[0]) if len(lines) == 1 else None
    if match is None or match.group("name") != archive.name:
        raise VerificationError("checksum must contain one SHA-256 entry for the archive")
    actual = hashlib.sha256(archive.read_bytes()).hexdigest()
    if actual != match.group("digest"):
        raise VerificationError("SBOM archive checksum does not match")


def read_regular_members(archive: Path) -> dict[str, bytes]:
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        if any(not member.isfile() or Path(member.name).name != member.name for member in members):
            raise VerificationError("SBOM archive must contain only flat regular files")
        if len({member.name for member in members}) != len(members):
            raise VerificationError("SBOM archive contains duplicate member names")
        if any(member.size > MAX_ARCHIVE_MEMBER_BYTES for member in members):
            raise VerificationError(
                f"SBOM archive members must not exceed {MAX_ARCHIVE_MEMBER_BYTES} bytes"
            )
        result = {}
        for member in members:
            stream = bundle.extractfile(member)
            if stream is None:
                raise VerificationError(f"cannot read archive member: {member.name}")
            result[member.name] = stream.read()
        return result


def verify_json_sbom(name: str, payload: bytes, version: str) -> None:
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"{name} is not valid JSON: {error}") from error
    if not isinstance(document, dict):
        raise VerificationError(f"{name} must contain a JSON object")
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
        raise VerificationError(f"{name} is not CycloneDX 1.6 JSON")
    metadata = document.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(component, dict) or component.get("version") != version:
        raise VerificationError(f"{name} does not identify release version {version}")
    if "signature" in document:
        raise VerificationError(f"{name} must not contain an embedded signature")
    compositions = document.get("compositions", [])
    if isinstance(compositions, list) and any(
        isinstance(composition, dict) and composition.get("aggregate") == "complete"
        for composition in compositions
    ):
        raise VerificationError(f"{name} must not claim complete composition coverage")


def verify_xml_sbom(name: str, payload: bytes, version: str) -> None:
    if b"<!DOCTYPE" in payload.upper() or b"<!ENTITY" in payload.upper():
        raise VerificationError(f"{name} contains a forbidden XML declaration")
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as error:
        raise VerificationError(f"{name} is not valid XML: {error}") from error
    if root.tag != f"{{{CYCLONEDX_XML_NAMESPACE}}}bom":
        raise VerificationError(f"{name} is not CycloneDX 1.6 XML")
    declared = root.attrib.get("specVersion")
    if declared is not None and declared != "1.6":
        raise VerificationError(f"{name} has conflicting CycloneDX version metadata")
    component_version = root.findtext("{*}metadata/{*}component/{*}version")
    if component_version != version:
        raise VerificationError(f"{name} does not identify release version {version}")
    if root.find("{*}signature") is not None:
        raise VerificationError(f"{name} must not contain an embedded signature")
    if any(
        composition.findtext("{*}aggregate") == "complete"
        for composition in root.findall("{*}compositions/{*}composition")
    ):
        raise VerificationError(f"{name} must not claim complete composition coverage")


def verify_quality_report(
    payload: bytes, expected_json: set[str], threshold: float
) -> None:
    try:
        report = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"quality report is invalid JSON: {error}") from error
    if not isinstance(report, dict):
        raise VerificationError("quality report must be a JSON object")
    try:
        failures = check_report(report, threshold)
    except ValueError as error:
        raise VerificationError(f"quality report is malformed: {error}") from error
    if failures:
        raise VerificationError(f"quality report contains scores below {threshold:.1f}")
    entries = report.get("files", [])
    scored = [Path(entry_path(entry)).name for entry in entries if isinstance(entry, dict)]
    if len(scored) != len(set(scored)) or set(scored) != expected_json:
        raise VerificationError("quality report must score every archived JSON SBOM exactly once")


def verify_archive(
    archive: Path,
    checksum: Path,
    package_names: list[str],
    version: str,
    threshold: float,
) -> None:
    if not math.isfinite(threshold) or not 0.0 <= threshold <= 10.0:
        raise VerificationError("quality threshold must be between 0 and 10")
    verify_checksum(archive, checksum)
    members = read_regular_members(archive)
    expected = expected_members(package_names)
    if set(members) != expected:
        missing = sorted(expected - set(members))
        unexpected = sorted(set(members) - expected)
        raise VerificationError(
            f"SBOM archive inventory mismatch; missing={missing}; unexpected={unexpected}"
        )
    for name, payload in members.items():
        if name.endswith(".cdx.json"):
            verify_json_sbom(name, payload, version)
        elif name.endswith(".cdx.xml"):
            verify_xml_sbom(name, payload, version)
    verify_quality_report(
        members[QUALITY_REPORT_NAME],
        {name for name in expected if name.endswith(".cdx.json")},
        threshold,
    )


def workspace_version(cargo_toml: Path) -> str:
    document: dict[str, Any] = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    return str(document["workspace"]["package"]["version"])


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("checksum", type=Path)
    parser.add_argument("--threshold", type=float, default=8.3)
    parser.add_argument("--cargo-toml", type=Path, default=Path("Cargo.toml"))
    parser.add_argument(
        "--inventory",
        type=Path,
        default=Path("supply-chain/workspace-packages.toml"),
    )
    args = parser.parse_args(argv)
    try:
        packages = load_inventory(args.inventory)
        verify_archive(
            args.archive,
            args.checksum,
            [package.name for package in packages],
            workspace_version(args.cargo_toml),
            args.threshold,
        )
    except (OSError, KeyError, tomllib.TOMLDecodeError, VerificationError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
