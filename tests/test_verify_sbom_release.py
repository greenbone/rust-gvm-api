"""Release-verifier tests for the published SBOM evidence contract."""

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.verify_sbom_release import VerificationError, verify_archive


class VerifySbomReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory(prefix="verify-sbom-release-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.archive = self.root / "rust-gvm-api-sbom.tar.gz"
        self.checksum = self.root / "rust-gvm-api-sbom.tar.gz.sha256"
        self.packages = ["one", "two"]
        self.members = self.valid_members()

    def json_sbom(self, version: str = "1.6") -> bytes:
        return json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": version,
                "metadata": {"component": {"version": "0.8.2"}},
            }
        ).encode()

    def xml_sbom(self, version: str = "1.6") -> bytes:
        return (
            f'<bom xmlns="http://cyclonedx.org/schema/bom/{version}" specVersion="{version}">'
            "<metadata><component><version>0.8.2</version></component></metadata></bom>"
        ).encode()

    def valid_members(self) -> dict[str, bytes]:
        members = {}
        for package in self.packages:
            members[f"{package}.cdx.json"] = self.json_sbom()
            members[f"{package}.cdx.xml"] = self.xml_sbom()
        members["sbomqs-results.json"] = json.dumps(
            {
                "files": [
                    {
                        "file_name": f"sbom-artifacts/{package}.cdx.json",
                        "sbom_quality_score": 8.3,
                    }
                    for package in self.packages
                ]
            }
        ).encode()
        return members

    def write_bundle(self) -> None:
        with tarfile.open(self.archive, "w:gz") as bundle:
            for name, payload in self.members.items():
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                bundle.addfile(info, io.BytesIO(payload))
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.checksum.write_text(f"{digest}  {self.archive.name}\n", encoding="utf-8")

    def verify(self) -> None:
        self.write_bundle()
        verify_archive(self.archive, self.checksum, self.packages, "0.8.2", 8.3)

    def test_complete_archive_and_checksum_satisfy_release_contract(self) -> None:
        # A release is publishable only with every inventoried JSON/XML pair,
        # the complete score report, and a checksum naming the archive.
        self.verify()

    def test_missing_format_or_unexpected_file_fails_closed(self) -> None:
        # Partial document sets and unrelated files must not be mistaken for a
        # complete release SBOM or smuggle test fixtures into the archive.
        del self.members["two.cdx.xml"]
        self.members["untracked.cdx.xml"] = self.xml_sbom()
        with self.assertRaisesRegex(VerificationError, "inventory mismatch"):
            self.verify()

    def test_oversized_archive_member_is_rejected_before_xml_parsing(self) -> None:
        # Bounding every member limits parser resource use even when a release
        # archive is malicious or corrupted before verification.
        self.members["one.cdx.xml"] = self.xml_sbom() + b" " * 64
        with patch("scripts.verify_sbom_release.MAX_ARCHIVE_MEMBER_BYTES", 64):
            with self.assertRaisesRegex(VerificationError, "must not exceed 64 bytes"):
                self.verify()

    def test_every_json_document_must_be_cyclonedx_1_6(self) -> None:
        # The postprocessed JSON shipped to users cannot silently remain on the
        # old schema while the workflow advertises a 1.6 toolchain.
        self.members["one.cdx.json"] = self.json_sbom("1.5")
        with self.assertRaisesRegex(VerificationError, "not CycloneDX 1.6 JSON"):
            self.verify()

    def test_every_xml_document_must_be_cyclonedx_1_6(self) -> None:
        # Generator-native XML remains supported for compatibility, but every
        # archived document must identify the required 1.6 namespace.
        self.members["one.cdx.xml"] = self.xml_sbom("1.5")
        with self.assertRaisesRegex(VerificationError, "not CycloneDX 1.6 XML"):
            self.verify()

    def test_quality_report_must_cover_exact_json_set_at_score_floor(self) -> None:
        # Scoring one file twice or accepting a below-floor file would let the
        # archive diverge from the JSON set that passed Security CI.
        self.members["sbomqs-results.json"] = json.dumps(
            {
                "files": [
                    {"file_name": "one.cdx.json", "sbom_quality_score": 8.29},
                    {"file_name": "one.cdx.json", "sbom_quality_score": 9.0},
                ]
            }
        ).encode()
        with self.assertRaisesRegex(VerificationError, "below 8.3"):
            self.verify()

    def test_embedded_signature_and_complete_composition_claim_are_rejected(self) -> None:
        # Release checksums and external attestations are distinct evidence; the
        # SBOM must not invent an embedded signature or overstate completeness.
        cases = (
            (
                "signature",
                {"algorithm": "RS256", "value": "not-evidence"},
                "embedded signature",
            ),
            ("compositions", [{"aggregate": "complete"}], "complete composition"),
        )
        for field, value, message in cases:
            with self.subTest(field=field):
                self.members = self.valid_members()
                document = json.loads(self.members["one.cdx.json"])
                document[field] = value
                self.members["one.cdx.json"] = json.dumps(document).encode()
                with self.assertRaisesRegex(VerificationError, message):
                    self.verify()

    def test_checksum_mismatch_blocks_publication(self) -> None:
        # The separately published checksum must authenticate the exact archive
        # that the verifier inspected and the release job subsequently uploads.
        self.write_bundle()
        self.checksum.write_text(f"{'0' * 64}  {self.archive.name}\n", encoding="utf-8")
        with self.assertRaisesRegex(VerificationError, "does not match"):
            verify_archive(self.archive, self.checksum, self.packages, "0.8.2", 8.3)

    def test_invalid_score_threshold_cannot_disable_release_gate(self) -> None:
        # NaN compares false to every score, so it must be rejected explicitly
        # instead of accidentally allowing every below-policy document.
        self.write_bundle()
        with self.assertRaisesRegex(VerificationError, "between 0 and 10"):
            verify_archive(
                self.archive,
                self.checksum,
                self.packages,
                "0.8.2",
                float("nan"),
            )


if __name__ == "__main__":
    unittest.main()
