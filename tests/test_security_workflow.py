"""Policy tests keep the required Security aggregate deterministic and fail closed."""

import re
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github" / "workflows"
WORKFLOW = ROOT / ".github" / "workflows" / "security.yml"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release-publish.yml"
SBOM_CONTRACT = ROOT / "scripts" / "generate-sboms.sh"
PYTHON_SECURITY_REQUIREMENTS = ROOT / "requirements-security.txt"
SETUP_RUST_ACTION = (
    "greenbone/actions/setup-rust@d6d4c9500cb4e83f8a516ec1d40b04bcc720bd22"
)
BLOCKED_ACTIONS = (
    "dtolnay/rust-toolchain@",
    "Swatinem/rust-cache@",
    "EmbarkStudios/cargo-deny-action@",
    "taiki-e/install-action@",
)
REQUIRED_JOBS = (
    "cargo-audit",
    "cargo-machete",
    "cargo-vet",
    "security-policy",
    "sbom-quality",
    "cargo-geiger-report",
    "cargo-geiger-workspace-gate",
    "semgrep",
)


def source() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def workflow_sources() -> dict[str, str]:
    return {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(WORKFLOW_DIR.glob("*.yml"))
    }


def aggregate_needs(workflow: str) -> tuple[str, ...]:
    match = re.search(
        r"(?ms)^  security:\n.*?^    needs:\n(?P<needs>(?:      - .+\n)+).*?^    runs-on:",
        workflow,
    )
    if match is None:
        raise AssertionError("Security aggregate needs block not found")
    return tuple(re.findall(r"(?m)^      - ([a-z0-9-]+)$", match.group("needs")))


class SecurityWorkflowTests(unittest.TestCase):
    def test_all_protected_lane_and_manual_triggers_are_present(self) -> None:
        workflow = source()
        self.assertIn("merge_group:", workflow)
        self.assertEqual(workflow.count("branches: [main, next]"), 2)
        self.assertIn("schedule:", workflow)
        self.assertIn("workflow_dispatch:", workflow)

    def test_every_required_job_is_fail_closed_in_aggregate(self) -> None:
        workflow = source()
        self.assertEqual(aggregate_needs(workflow), REQUIRED_JOBS)
        for job in REQUIRED_JOBS:
            variable = job.upper().replace("-", "_")
            with self.subTest(job=job):
                self.assertIn(f'test "${variable}_RESULT" = success', workflow)

    def test_release_token_is_confined_to_release_write_workflows(self) -> None:
        workflows = workflow_sources()
        token_users = {
            name
            for name, workflow in workflows.items()
            if "secrets.RELEASE_TOKEN" in workflow
        }

        self.assertEqual(token_users, {"release-prepare.yml", "release-tag.yml"})
        for name, workflow in workflows.items():
            with self.subTest(workflow=name):
                self.assertNotIn(
                    "Configure git credentials for private deps", workflow
                )
                self.assertNotIn("git config --global url.", workflow)

    def test_external_actions_and_cargo_tools_are_pinned(self) -> None:
        workflows = workflow_sources()
        all_workflows = "\n".join(workflows.values())
        uses = re.findall(r"(?m)^\s+uses: ([^\s]+)|^\s+- uses: ([^\s]+)", all_workflows)
        uses = [direct or named for direct, named in uses]
        self.assertTrue(uses)
        for action in uses:
            with self.subTest(action=action):
                self.assertRegex(action, r"@[0-9a-f]{40}$")
        for blocked in BLOCKED_ACTIONS:
            with self.subTest(blocked=blocked):
                self.assertNotIn(blocked, all_workflows)

        setup_count = all_workflows.count(f"uses: {SETUP_RUST_ACTION}")
        cache_keys = re.findall(r"(?m)^\s+cache-key: (.+)$", all_workflows)
        self.assertGreater(setup_count, 0)
        self.assertEqual(len(cache_keys), setup_count)
        self.assertEqual(len(cache_keys), len(set(cache_keys)))
        for cache_key in cache_keys:
            with self.subTest(cache_key=cache_key):
                self.assertIn("${{ runner.os }}", cache_key)
                self.assertIn("${{ runner.arch }}", cache_key)
                self.assertIn("${{ hashFiles('**/Cargo.lock') }}", cache_key)

        expected_installs = (
            'cargo install cargo-deny --version "${CARGO_DENY_VERSION}" --locked',
            'cargo install cargo-llvm-cov --version "${CARGO_LLVM_COV_VERSION}" --locked',
            'cargo install cargo-audit --version "${CARGO_AUDIT_VERSION}" --locked',
            'cargo install cargo-machete --version "${CARGO_MACHETE_VERSION}" --locked',
            'cargo install cargo-vet --version "${CARGO_VET_VERSION}" --locked',
            'cargo install cargo-cyclonedx --version "${CARGO_CYCLONEDX_VERSION}" --locked',
            'cargo install cargo-deny --version "${CARGO_DENY_VERSION}" --locked',
            'cargo install cargo-geiger --version "${CARGO_GEIGER_VERSION}" --locked',
            'cargo install cargo-geiger --version "${CARGO_GEIGER_VERSION}" --locked',
            'cargo install cargo-cyclonedx --version "${CARGO_CYCLONEDX_VERSION}" --locked',
            'cargo install cargo-deny --version "${CARGO_DENY_VERSION}" --locked',
        )
        installs = re.findall(r"(?m)^\s+run: (cargo install .+)$", all_workflows)
        self.assertCountEqual(installs, expected_installs)
        for install in installs:
            with self.subTest(install=install):
                self.assertRegex(
                    install,
                    r'^cargo install cargo-[a-z0-9-]+ --version "\$\{CARGO_[A-Z0-9_]+_VERSION\}" --locked$',
                )

        workflow = source()
        for value in (
            'CARGO_AUDIT_VERSION: "0.22.2"',
            'CARGO_CYCLONEDX_VERSION: "0.5.10"',
            'CARGO_DENY_VERSION: "0.20.2"',
            'CARGO_GEIGER_VERSION: "0.13.0"',
            'CARGO_MACHETE_VERSION: "0.9.2"',
            'CARGO_VET_VERSION: "0.10.2"',
            'CYCLONEDX_CLI_VERSION: "0.33.1"',
            'SBOMQS_VERSION: "v2.1.4"',
            'SBOM_QUALITY_THRESHOLD: "8.3"',
            "semgrep/semgrep:1.176.1@sha256:",
        ):
            self.assertIn(value, workflow)

        ci = workflows["ci.yml"]
        self.assertIn('CARGO_DENY_VERSION: "0.20.2"', ci)
        self.assertIn('CARGO_LLVM_COV_VERSION: "0.9.1"', ci)
        self.assertIn("RUSTUP_TOOLCHAIN: ${{ matrix.rust }}", ci)
        self.assertIn('RUSTUP_TOOLCHAIN: "1.89.0"', ci)
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn('CARGO_CYCLONEDX_VERSION: "0.5.10"', release)
        self.assertIn('CARGO_DENY_VERSION: "0.20.2"', release)
        self.assertIn('CYCLONEDX_CLI_VERSION: "0.33.1"', release)
        self.assertIn('SBOMQS_VERSION: "v2.1.4"', release)
        self.assertIn('SBOM_QUALITY_THRESHOLD: "8.3"', release)
        self.assertIn(
            'cargo install cargo-cyclonedx --version "${CARGO_CYCLONEDX_VERSION}" --locked',
            release,
        )

    def test_security_and_release_execute_the_same_sbom_contract(self) -> None:
        # Keeping the complete command sequence in one script prevents a tagged
        # release from silently bypassing Security's enrichment or score floor.
        security = source()
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        command = (
            "./scripts/generate-sboms.sh sbom-artifacts "
            "sbom-artifacts/sbomqs-results.json"
        )
        self.assertEqual(security.count(command), 1)
        self.assertEqual(release.count(command), 1)
        for workflow in (security, release):
            workflow_name = "security" if workflow == security else "release"
            with self.subTest(workflow=workflow_name):
                self.assertNotIn("cargo cyclonedx --format", workflow)
                self.assertNotIn("scripts/sbom_postprocess.py", workflow)
                self.assertNotIn("sbomqs score", workflow)

    def test_shared_sbom_contract_is_fail_closed_and_inventory_scoped(self) -> None:
        # Generation must use locked all-feature inputs, both 1.6 formats, the
        # committed inventory, deny-gated conclusions, schema checks, and 8.3 scoring.
        contract = SBOM_CONTRACT.read_text(encoding="utf-8")
        required = (
            "cargo metadata --locked --all-features",
            "cargo cyclonedx --format json --all --all-features --target all --spec-version 1.6",
            "cargo cyclonedx --format xml --all --all-features --target all --spec-version 1.6",
            "scripts/collect_workspace_sboms.py",
            "--format json",
            "--format xml",
            "--remove-sources",
            "cargo deny --config deny.toml --locked check licenses",
            "--conclude-allowed-cargo-licenses",
            "--deny-policy deny.toml",
            "--input-version v1_6",
            "--fail-on-errors",
            "sbomqs score --json",
            "scripts/check_sbom_quality.py",
            "cargo-cyclonedx does not match pinned version",
            "cargo-deny does not match pinned version",
            "CycloneDX CLI does not match pinned version",
            "sbomqs does not match pinned version",
        )
        for fragment in required:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, contract)
        self.assertLess(
            contract.index("cargo deny --config deny.toml --locked check licenses"),
            contract.index("python3 scripts/sbom_postprocess.py"),
        )
        self.assertNotIn("--declare-dependency-complete", contract)
        self.assertNotIn("find ", contract)

    def test_schema_validator_download_is_version_and_checksum_pinned(self) -> None:
        # Schema validation is a release gate, so changing either official CLI
        # binary requires an explicit version-and-digest policy update in both lanes.
        security = source()
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        pins = (
            'CYCLONEDX_CLI_VERSION: "0.33.1"',
            'CYCLONEDX_CLI_LINUX_X64_SHA256: "bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746"',
            'CYCLONEDX_CLI_LINUX_ARM64_SHA256: "b2e9fdf9665ef49868a2ec012171c6e785dcd69745bc5869e53e4f4bfb096a5f"',
        )
        for workflow in (security, release):
            for pin in pins:
                with self.subTest(pin=pin):
                    self.assertIn(pin, workflow)
            self.assertIn("./scripts/install-cyclonedx-cli.sh", workflow)

    def test_release_packages_and_verifies_the_exact_scored_documents(self) -> None:
        # The quality report and all validated JSON/XML files enter one checked
        # archive before the archive and its checksum can be uploaded.
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        package = release.index("tar czf ../rust-gvm-api-sbom.tar.gz")
        verify = release.index("python3 -B scripts/verify_sbom_release.py")
        upload = release.index('gh release upload "${RELEASE_TAG}" rust-gvm-api-sbom.tar.gz')
        self.assertLess(package, verify)
        self.assertLess(verify, upload)
        self.assertIn("*.cdx.json *.cdx.xml sbomqs-results.json", release)
        self.assertIn("sha256sum rust-gvm-api-sbom.tar.gz", release)

    def test_xml_parser_dependency_is_hash_pinned_before_each_verifier_use(self) -> None:
        # Both the policy tests and tagged-release verifier parse untrusted XML;
        # they must install the same immutable defusedxml wheel first.
        requirements = PYTHON_SECURITY_REQUIREMENTS.read_text(encoding="utf-8")
        self.assertEqual(
            requirements.strip(),
            "# Safe XML parsing for release evidence. The hash pins the universal "
            "PyPI wheel.\n"
            "defusedxml==0.7.1 \\\n"
            "    --hash=sha256:"
            "a352e7e428770286cc899e2542b6cdaedb2b4953ff269a210103ec58f6198a61",
        )
        install = (
            "python3 -m pip install --require-hashes --no-deps "
            "-r requirements-security.txt"
        )
        security = source()
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertLess(
            security.index(install),
            security.index("tests.test_verify_sbom_release"),
        )
        self.assertLess(
            release.index(install),
            release.index("python3 -B scripts/verify_sbom_release.py"),
        )

    def test_shadow_evidence_write_permission_is_confined_to_trusted_persistence_job(self) -> None:
        # Durable evidence needs one branch writer, but untrusted PR and merge
        # executions must never inherit that permission or enter its condition.
        workflow = (WORKFLOW_DIR / "nightly-e2e.yml").read_text(encoding="utf-8")
        persistence = workflow.split(
            "  persist-direct-openvasd-shadow-evidence:", 1
        )[1].split("  direct-openvasd-main-candidate-gate:", 1)[0]
        self.assertEqual(workflow.count("contents: write"), 1)
        self.assertIn("actions: read", persistence)
        self.assertIn("contents: write", persistence)
        self.assertIn("github.event_name == 'push'", persistence)
        self.assertIn("github.event_name == 'schedule'", persistence)
        self.assertIn("github.event_name == 'workflow_dispatch'", persistence)
        self.assertNotIn("pull_request", persistence)
        self.assertNotIn("merge_group", persistence)
        self.assertIn("ref: e2e-shadow-evidence", persistence)
        self.assertIn("persist-credentials: false", persistence)

    def test_networked_jobs_use_hardened_runner_and_evidence_is_retained(self) -> None:
        workflow = source()
        self.assertEqual(workflow.count("step-security/harden-runner@"), len(REQUIRED_JOBS))
        self.assertEqual(workflow.count("egress-policy: audit"), len(REQUIRED_JOBS))
        self.assertIn("name: sbom-quality-evidence", workflow)
        self.assertIn("name: cargo-geiger-report", workflow)
        self.assertGreaterEqual(workflow.count("if-no-files-found: error"), 2)

    def test_vet_baseline_uses_exact_versions_and_review_imports(self) -> None:
        config = tomllib.loads(
            (ROOT / "supply-chain" / "config.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(set(config["imports"]), {"google", "mozilla", "rust-gvm"})
        exemptions = config.get("exemptions", {})
        self.assertTrue(exemptions)
        for crate, entries in exemptions.items():
            for entry in entries:
                with self.subTest(crate=crate, entry=entry):
                    self.assertIsInstance(entry.get("version"), str)
                    self.assertNotIn("*", entry["version"])
                    self.assertIn(entry.get("criteria"), {"safe-to-run", "safe-to-deploy"})


if __name__ == "__main__":
    unittest.main()
