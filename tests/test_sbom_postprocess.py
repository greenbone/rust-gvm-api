"""Contract tests for conservative, deterministic CycloneDX enrichment."""

import json
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path

from scripts.sbom_postprocess import (
    BUILD_LIFECYCLE,
    CC0_LICENSE,
    cargo_download_url,
    conclude_allowed_cargo_license,
    ensure_cargo_distribution_reference,
    load_allowed_spdx_identifiers,
    main,
    normalize_spec_version,
    transform,
)


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "sbom" / "minimal.cdx.json"


class SbomPostprocessTests(unittest.TestCase):
    def test_enrichment_adds_evidence_backed_metadata_without_completeness_claim(self) -> None:
        # The quality transform may improve known metadata, but it must not claim
        # that cargo-cyclonedx discovered every possible dependency or component.
        document = json.loads(FIXTURE.read_text(encoding="utf-8"))
        transformed = transform(document, ROOT / "Cargo.toml")
        metadata = transformed["metadata"]

        self.assertEqual(transformed["specVersion"], "1.6")
        self.assertIn(CC0_LICENSE, metadata["licenses"])
        self.assertIn(BUILD_LIFECYCLE, metadata["lifecycles"])
        self.assertEqual(metadata["supplier"], {"name": "greenbone-hive"})
        self.assertEqual(
            metadata["component"]["externalReferences"],
            [{"type": "vcs", "url": "https://github.com/greenbone-hive/rust-gvm-api"}],
        )
        self.assertEqual(transformed["components"][0]["supplier"], {"name": "crates.io"})
        self.assertNotIn("compositions", transformed)

    def test_old_or_invalid_spec_versions_are_normalized_to_cyclonedx_1_6(self) -> None:
        # Post-processing must never regress a generated document below the
        # schema version required by both Security and release workflows.
        self.assertEqual(normalize_spec_version(None), "1.6")
        self.assertEqual(normalize_spec_version("1.5"), "1.6")
        self.assertEqual(normalize_spec_version("1.6"), "1.6")

    def test_license_conclusions_require_an_explicit_deny_allowlist(self) -> None:
        # A caller cannot accidentally conclude licenses without naming the
        # exact policy that the preceding cargo-deny check enforced.
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            main(["--conclude-allowed-cargo-licenses", str(FIXTURE)])

    def test_deny_policy_allowlist_loading_fails_closed(self) -> None:
        # Missing or malformed allowlists must block conclusions instead of
        # silently turning arbitrary Cargo metadata into asserted conclusions.
        directory = tempfile.TemporaryDirectory(prefix="sbom-deny-policy-")
        self.addCleanup(directory.cleanup)
        policy = Path(directory.name) / "deny.toml"
        policy.write_text('[licenses]\nallow = ["MIT", "Apache-2.0"]\n', encoding="utf-8")
        self.assertEqual(
            load_allowed_spdx_identifiers(policy),
            frozenset({"MIT", "Apache-2.0"}),
        )

        policy.write_text('[licenses]\nallow = "MIT"\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"\[licenses\]\.allow"):
            load_allowed_spdx_identifiers(policy)
        with self.assertRaisesRegex(ValueError, "cannot load deny policy"):
            load_allowed_spdx_identifiers(Path(directory.name) / "missing.toml")

    def test_sole_simple_allowed_cargo_license_gets_matching_conclusion(self) -> None:
        # This is the only license shape for which cargo-deny and deny.toml give
        # enough evidence to emit identical declared and concluded identifiers.
        component = {
            "purl": "pkg:cargo/example@1.0.0?download_url=file://.",
            "licenses": [{"expression": "MIT"}],
        }
        conclude_allowed_cargo_license(component, {"MIT", "Apache-2.0"})
        self.assertEqual(
            component["licenses"],
            [
                {"license": {"id": "MIT", "acknowledgement": "declared"}},
                {"license": {"id": "MIT", "acknowledgement": "concluded"}},
            ],
        )

    def test_ambiguous_custom_disallowed_and_non_cargo_licenses_are_preserved(self) -> None:
        # Expressions, LicenseRefs, malformed entries, non-Cargo components,
        # disallowed identifiers, and existing conclusions are not simplified.
        components = [
            {
                "purl": "pkg:cargo/composite@1.0.0",
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
            },
            {
                "purl": "pkg:cargo/exception@1.0.0",
                "licenses": [{"expression": "GPL-2.0-only WITH Classpath-exception-2.0"}],
            },
            {
                "purl": "pkg:cargo/custom@1.0.0",
                "licenses": [{"expression": "LicenseRef-Proprietary"}],
            },
            {
                "purl": "pkg:generic/non-cargo@1.0.0",
                "licenses": [{"expression": "MIT"}],
            },
            {
                "purl": "pkg:cargo/disallowed@1.0.0",
                "licenses": [{"expression": "BSD-3-Clause"}],
            },
            {
                "purl": "pkg:cargo/malformed@1.0.0",
                "licenses": [{"expression": "MIT", "unexpected": True}],
            },
            {
                "purl": "pkg:cargo/existing@1.0.0",
                "licenses": [
                    {"license": {"id": "MIT", "acknowledgement": "declared"}},
                    {"license": {"id": "MIT", "acknowledgement": "concluded"}},
                ],
            },
        ]
        original = json.loads(json.dumps(components))
        misleading_allowlist = {
            "MIT",
            "MIT OR Apache-2.0",
            "GPL-2.0-only WITH Classpath-exception-2.0",
            "LicenseRef-Proprietary",
        }
        for component in components:
            conclude_allowed_cargo_license(component, misleading_allowlist)
        self.assertEqual(components, original)

    def test_license_conversion_is_idempotent(self) -> None:
        # Re-running the shared contract must not duplicate or rewrite the two
        # acknowledgement-bearing license objects produced on the first run.
        component = {
            "purl": "pkg:cargo/example@1.0.0",
            "licenses": [{"expression": "MIT"}],
        }
        conclude_allowed_cargo_license(component, {"MIT"})
        after_first = json.loads(json.dumps(component))
        conclude_allowed_cargo_license(component, {"MIT"})
        self.assertEqual(component, after_first)

    def test_distribution_reference_requires_exact_unqualified_cargo_purl(self) -> None:
        # Only a registry-shaped Cargo identity maps exactly to crates.io;
        # qualifiers and fragments can describe local or alternate sources.
        exact = {
            "purl": "pkg:cargo/example%20crate@1.0.0%2Bbuild",
            "externalReferences": [],
        }
        ensure_cargo_distribution_reference(exact)
        ensure_cargo_distribution_reference(exact)
        self.assertEqual(
            exact["externalReferences"],
            [
                {
                    "type": "distribution",
                    "url": (
                        "https://crates.io/api/v1/crates/"
                        "example%20crate/1.0.0%2Bbuild/download"
                    ),
                }
            ],
        )

        ineligible = [
            "pkg:cargo/local@1.0.0?download_url=file://.",
            "pkg:cargo/qualified@1.0.0?repository_url=https://example.test",
            "pkg:cargo/fragmented@1.0.0#target",
            "pkg:npm/example@1.0.0",
            "not-a-purl",
        ]
        for purl in ineligible:
            with self.subTest(purl=purl):
                component = {"purl": purl}
                ensure_cargo_distribution_reference(component)
                self.assertNotIn("externalReferences", component)
                self.assertIsNone(cargo_download_url(purl))

    def test_cli_rewrites_with_allowlist_gated_conclusions(self) -> None:
        # The workflow-facing CLI must apply the same policy to files in place
        # after cargo-deny has successfully checked the named deny.toml.
        directory = tempfile.TemporaryDirectory(prefix="sbom-postprocess-")
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "input.cdx.json"
        path.write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
        result = main(
            [
                "--cargo-toml",
                str(ROOT / "Cargo.toml"),
                "--conclude-allowed-cargo-licenses",
                "--deny-policy",
                str(ROOT / "deny.toml"),
                str(path),
            ]
        )
        transformed = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(result, 0)
        self.assertEqual(transformed["specVersion"], "1.6")
        self.assertEqual(
            transformed["metadata"]["component"]["licenses"][1]["license"][
                "acknowledgement"
            ],
            "concluded",
        )
        self.assertNotIn("compositions", transformed)


if __name__ == "__main__":
    unittest.main()
