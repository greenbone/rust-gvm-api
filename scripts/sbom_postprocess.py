#!/usr/bin/env python3
"""Deterministically enrich generated CycloneDX JSON for quality scoring."""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import AbstractSet, Any
from urllib.parse import quote, unquote


CC0_LICENSE = {"license": {"id": "CC0-1.0"}}
BUILD_LIFECYCLE = {"phase": "build"}
SUPPLIER_FALLBACK = "greenbone-hive"
REGISTRY_SUPPLIER = "crates.io"
CRATES_IO_DOWNLOAD_BASE = "https://crates.io/api/v1/crates"
CARGO_PURL = re.compile(r"^pkg:cargo/[^@/?#]+@[^/?#]+(?:\?[^#]+)?(?:#.+)?$")
EXACT_CARGO_PURL = re.compile(
    r"^pkg:cargo/(?P<name>[^@/?#]+)@(?P<version>[^/?#]+)$"
)
SIMPLE_SPDX_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*\+?$")


def workspace_metadata(cargo_toml: Path) -> tuple[str, str, list[Any]]:
    workspace = tomllib.loads(cargo_toml.read_text(encoding="utf-8")).get(
        "workspace", {}
    )
    package = workspace.get("package", {}) if isinstance(workspace, dict) else {}
    repository = str(package.get("repository", ""))
    match = re.search(r"github\.com/([^/]+)/", repository)
    supplier = match.group(1) if match else SUPPLIER_FALLBACK
    license_value = package.get("license")
    licenses = [{"expression": license_value}] if isinstance(license_value, str) else []
    return supplier, repository, licenses


def normalize_spec_version(value: Any) -> str:
    try:
        major, minor = [int(part) for part in str(value).split(".")[:2]]
    except (TypeError, ValueError):
        return "1.6"
    return "1.6" if (major, minor) < (1, 6) else f"{major}.{minor}"


def load_allowed_spdx_identifiers(deny_policy: Path) -> frozenset[str]:
    try:
        policy = tomllib.loads(deny_policy.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"cannot load deny policy {deny_policy}: {error}") from error
    licenses = policy.get("licenses")
    allowed = licenses.get("allow") if isinstance(licenses, dict) else None
    if (
        not isinstance(allowed, list)
        or not allowed
        or any(not isinstance(identifier, str) or not identifier for identifier in allowed)
    ):
        raise ValueError(
            f"deny policy {deny_policy} must define a non-empty [licenses].allow list"
        )
    return frozenset(allowed)


def ensure_list_entry(container: dict[str, Any], key: str, value: dict[str, Any]) -> None:
    current = container.get(key)
    if not isinstance(current, list):
        container[key] = [value]
    elif value not in current:
        current.append(value)


def iter_components(document: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def visit(values: Any) -> None:
        if not isinstance(values, list):
            return
        for component in values:
            if not isinstance(component, dict):
                continue
            found.append(component)
            visit(component.get("components"))

    metadata = document.get("metadata", {})
    primary = metadata.get("component") if isinstance(metadata, dict) else None
    if isinstance(primary, dict):
        found.append(primary)
        visit(primary.get("components"))
    visit(document.get("components"))
    return found


def is_first_party(component: dict[str, Any], repository: str) -> bool:
    bom_ref = str(component.get("bom-ref", ""))
    purl = str(component.get("purl", ""))
    if bom_ref.startswith("path+file://") or "download_url=file://" in purl:
        return True
    references = component.get("externalReferences", [])
    return isinstance(references, list) and any(
        isinstance(item, dict)
        and item.get("type") == "vcs"
        and item.get("url") == repository
        for item in references
    )


def cargo_download_url(purl: Any) -> str | None:
    if not isinstance(purl, str):
        return None
    match = EXACT_CARGO_PURL.fullmatch(purl)
    if match is None:
        return None
    name = quote(unquote(match.group("name")), safe="")
    version = quote(unquote(match.group("version")), safe="")
    return f"{CRATES_IO_DOWNLOAD_BASE}/{name}/{version}/download"


def ensure_cargo_distribution_reference(component: dict[str, Any]) -> None:
    url = cargo_download_url(component.get("purl"))
    if url is None:
        return
    references = component.get("externalReferences")
    if references is None:
        references = []
        component["externalReferences"] = references
    elif not isinstance(references, list):
        return
    reference = {"type": "distribution", "url": url}
    if reference not in references:
        references.append(reference)


def conclude_allowed_cargo_license(
    component: dict[str, Any], allowed_spdx_identifiers: AbstractSet[str]
) -> None:
    purl = component.get("purl")
    if not isinstance(purl, str) or CARGO_PURL.fullmatch(purl) is None:
        return
    licenses = component.get("licenses")
    if not isinstance(licenses, list) or len(licenses) != 1:
        return
    entry = licenses[0]
    if not isinstance(entry, dict) or set(entry) != {"expression"}:
        return
    identifier = entry.get("expression")
    if (
        not isinstance(identifier, str)
        or identifier not in allowed_spdx_identifiers
        or SIMPLE_SPDX_IDENTIFIER.fullmatch(identifier) is None
        or identifier.startswith(("LicenseRef-", "DocumentRef-"))
    ):
        return
    component["licenses"] = [
        {"license": {"id": identifier, "acknowledgement": "declared"}},
        {"license": {"id": identifier, "acknowledgement": "concluded"}},
    ]


def enrich_component(
    component: dict[str, Any],
    supplier: str,
    repository: str,
    workspace_licenses: list[Any],
    allowed_spdx_identifiers: AbstractSet[str] | None,
) -> None:
    first_party = is_first_party(component, repository)
    if not component.get("supplier"):
        if first_party:
            component["supplier"] = {"name": supplier}
        elif str(component.get("purl", "")).startswith("pkg:cargo/"):
            component["supplier"] = {"name": REGISTRY_SUPPLIER}
    if first_party:
        if workspace_licenses and not component.get("licenses"):
            component["licenses"] = copy.deepcopy(workspace_licenses)
        references = component.get("externalReferences")
        if not isinstance(references, list):
            references = []
            component["externalReferences"] = references
        vcs = {"type": "vcs", "url": repository}
        if repository and vcs not in references:
            references.append(vcs)
    ensure_cargo_distribution_reference(component)
    if allowed_spdx_identifiers is not None:
        conclude_allowed_cargo_license(component, allowed_spdx_identifiers)


def transform(
    document: dict[str, Any],
    cargo_toml: Path,
    allowed_spdx_identifiers: AbstractSet[str] | None = None,
) -> dict[str, Any]:
    supplier, repository, licenses = workspace_metadata(cargo_toml)
    document["specVersion"] = normalize_spec_version(document.get("specVersion"))
    metadata = document.setdefault("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("SBOM metadata must be a JSON object")
    ensure_list_entry(metadata, "licenses", CC0_LICENSE)
    ensure_list_entry(metadata, "lifecycles", BUILD_LIFECYCLE)
    if not metadata.get("authors"):
        metadata["authors"] = [{"name": supplier}]
    if not metadata.get("supplier"):
        metadata["supplier"] = {"name": supplier}
    for component in iter_components(document):
        enrich_component(
            component,
            supplier,
            repository,
            licenses,
            allowed_spdx_identifiers,
        )
    return document


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", nargs="+", type=Path)
    parser.add_argument("--cargo-toml", type=Path, default=Path("Cargo.toml"))
    parser.add_argument(
        "--conclude-allowed-cargo-licenses",
        action="store_true",
        help=(
            "represent a sole allowed Cargo SPDX identifier as matching declared "
            "and concluded license objects"
        ),
    )
    parser.add_argument(
        "--deny-policy",
        type=Path,
        help="deny.toml whose [licenses].allow list gates license conclusions",
    )
    args = parser.parse_args(argv)
    if args.conclude_allowed_cargo_licenses and args.deny_policy is None:
        parser.error("--conclude-allowed-cargo-licenses requires --deny-policy")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    allowed = (
        load_allowed_spdx_identifiers(args.deny_policy)
        if args.conclude_allowed_cargo_licenses
        else None
    )
    for path in args.sbom:
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError(f"SBOM must be a JSON object: {path}")
        transformed = transform(document, args.cargo_toml, allowed)
        path.write_text(json.dumps(transformed, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
