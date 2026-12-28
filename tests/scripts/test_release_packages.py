from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from subprocess import CalledProcessError
from zipfile import ZipFile

from check_pentest_evidence import verify as verify_evidence
from verify_registry import payload, signature_check
from release_gates import required
from release_packages import PREVIEW_NOTICE, check_signature, is_preview_tag, verify


class EngagementTests(unittest.TestCase):
    def test_checksums_cover_only_the_selected_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "pentest-report-2025-01-01.pdf"
            findings = root / "pentest-findings-2025-01-01.json"
            retest = root / "pentest-retest-2025-01-02.pdf"
            manifest = root / "pentest-manifest-2025-01-01.sha256"
            report.write_bytes(b"%PDF-1.7")
            retest.write_bytes(b"%PDF-1.7")
            findings.write_bytes(b'{"engagement":{"date":"2025-01-01","assessor":"fixture"}}')
            files = (report, findings, retest)
            lines = [f"{sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in files]
            manifest.write_text("\n".join(lines), encoding="utf-8")
            verify_evidence(*files)
            manifest.write_text("\n".join(lines[:-1]), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_evidence(*files)
            manifest.write_text("\n".join(lines), encoding="utf-8")
            retest.write_bytes(b"%PDF-changed")
            with self.assertRaises(ValueError):
                verify_evidence(*files)


class ReleasePackagesTests(unittest.TestCase):
    @patch("release_packages.subprocess.check_output")
    @patch("release_packages.subprocess.run")
    def test_invalid_signature_stops_verification(self, run, output):
        run.side_effect = CalledProcessError(1, "sn")
        with self.assertRaises(CalledProcessError):
            check_signature("sn", b"invalid", b"key")
        self.assertTrue(run.call_args.kwargs["check"])
        self.assertIn("-vf", run.call_args.args[0])
        output.assert_not_called()

    @patch("release_packages.subprocess.check_output", return_value="Public key token is 0000000000000000")
    @patch("release_packages.subprocess.run")
    def test_wrong_signer(self, run, output):
        with self.assertRaisesRegex(ValueError, "signing key"):
            check_signature("sn", b"fixture", b"key")

    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.feed = Path(root.name)
        self.src = self.feed / "src"
        for i in range(15):
            project = self.src / f"Sentinel.{i}"
            project.mkdir(parents=True)
            (project / f"{project.name}.csproj").touch()
            if i:
                self.pack(i)

    def pack(self, index, version="1.0.0", assembly=True, frameworks=("net10.0", "net11.0"),
             readme=PREVIEW_NOTICE):
        project = f"Sentinel.{index}"
        package = f"NikaNats.{project}"
        path = self.feed / f"{package}.{version}.nupkg"
        with ZipFile(path, "w") as bundle:
            bundle.writestr(f"{package}.nuspec", f'<package xmlns="urn:test"><metadata>'
                            f"<id>{package}</id><version>{version}</version></metadata></package>")
            bundle.writestr("README.md", readme)
            if assembly:
                for framework in frameworks:
                    bundle.writestr(f"lib/{framework}/{project}.dll", b"fixture")
        return path

    def test_complete_branch_and_tag(self):
        self.pack(0)
        for ref in ("refs/heads/release/1", "refs/tags/v1.0.0"):
            self.assertEqual(verify(self.feed, ref, self.src), "1.0.0")

    def test_registry_signature_only_is_ignored(self):
        archive = self.pack(0)
        original = payload(archive)
        with ZipFile(archive, "a") as package:
            package.writestr(".signature.p7s", b"repository")
        self.assertEqual(original, payload(archive))
        with ZipFile(archive, "a") as package:
            package.writestr("buildTransitive/Unexpected.targets", b"changed")
        self.assertNotEqual(original, payload(archive))

    def test_every_target_framework_is_required(self):
        self.pack(0, frameworks=("net11.0",))
        with self.assertRaisesRegex(ValueError, "Missing assembly"):
            verify(self.feed, "refs/tags/v1.0.0", self.src)

    def test_unexpected_target_framework(self):
        self.pack(0, frameworks=("net9.0", "net10.0", "net11.0"))
        with self.assertRaisesRegex(ValueError, "Unexpected assembly"):
            verify(self.feed, "refs/tags/v1.0.0", self.src)

    def test_wrong_tag(self):
        self.pack(0)
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(self.feed, "refs/tags/v1.0.1", self.src)

    def test_missing_package(self):
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            verify(self.feed, "refs/heads/release/1", self.src)

    def test_mixed_versions(self):
        self.pack(0, "1.0.1")
        with self.assertRaisesRegex(ValueError, "mixed"):
            verify(self.feed, "refs/heads/release/1", self.src)

    def test_prerelease(self):
        self.pack(0, "1.0.0-rc.1")
        with self.assertRaisesRegex(ValueError, "stable"):
            verify(self.feed, "refs/heads/release/1", self.src)

    def repack(self, version, readme=PREVIEW_NOTICE):
        for archive in self.feed.glob("*.nupkg"):
            archive.unlink()
        for i in range(15):
            self.pack(i, version, readme=readme)

    def test_preview_needs_its_own_tag(self):
        self.repack("1.0.0-preview.2")
        self.assertEqual(verify(self.feed, "refs/tags/v1.0.0-preview.2", self.src), "1.0.0-preview.2")
        for ref in ("refs/tags/v1.0.0", "refs/tags/v1.0.0-preview.1", "refs/heads/release/1"):
            with self.subTest(ref), self.assertRaises(ValueError):
                verify(self.feed, ref, self.src)

    def test_preview_packages_never_publish_from_a_release_branch(self):
        self.repack("1.0.0-preview.1")
        for ref in ("refs/heads/release/1.0.0-preview.1", "refs/heads/release/v1.0.0-preview.1"):
            with self.subTest(ref), self.assertRaises(ValueError):
                verify(self.feed, ref, self.src)

    def test_only_preview_tags_skip_the_author_signature(self):
        env = {"SIGNER_SHA256": "a" * 64}
        pinned = ["--all", "--certificate-fingerprint", "a" * 64]
        for ref in ("refs/tags/v1.0.0", "refs/heads/release/1.0.0", "refs/heads/release/1.0.0-preview.1"):
            for registry in ("github", "nuget"):
                with self.subTest(ref=ref, registry=registry):
                    self.assertEqual(signature_check(ref, registry, env), pinned)
        self.assertEqual(signature_check("refs/tags/v1.0.0-preview.1", "nuget", {}), ["--all"])
        self.assertIsNone(signature_check("refs/tags/v1.0.0-preview.1", "github", {}))
        workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/security-pipeline.yml").read_text(encoding="utf-8")
        step = workflow.split("- name: Author-sign stable packages", 1)[1].split("- name:", 1)[0]
        self.assertIn("is_preview_tag", step)
        self.assertLess(step.index("is_preview_tag"), step.index("dotnet nuget sign"))
        # The revocation demo gates the packages of every release, signed or not, before anything is pushed.
        self.assertLess(workflow.index("samples/demo/revocation.py ./artifacts/nuget"), workflow.index("dotnet nuget push"))

    def test_workflow_applies_the_gate_list_of_the_ref_and_limits_nuget_org_to_tags(self):
        workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/security-pipeline.yml").read_text(encoding="utf-8")
        self.assertIn('python3 tests/scripts/release_gates.py "$GITHUB_REF"', workflow)
        self.assertIn('python3 tests/scripts/release_packages.py ./artifacts/nuget "$GITHUB_REF"', workflow)
        step = workflow.split("- name: Publish to NuGet.org", 1)[1].split("- name:", 1)[0]
        self.assertIn("if: startsWith(github.ref, 'refs/tags/v')", step)

    def test_preview_tag_cannot_release_a_stable_version(self):
        self.repack("1.0.0")
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(self.feed, "refs/tags/v1.0.0-preview.1", self.src)

    def test_preview_states_the_missing_assessment(self):
        self.repack("1.0.0-preview.1", readme="# Package")
        with self.assertRaisesRegex(ValueError, "preview notice"):
            verify(self.feed, "refs/tags/v1.0.0-preview.1", self.src)

    def test_only_preview_tags_skip_release_checks(self):
        always = {"chaos-gate.yml", "contract-validation.yml", "migration-gate.yml"}
        every = always | {"pentest-gate.yml", "fapi-conformance-gate.yml", "dast-release-gate.yml", "sre-load-gate.yml"}
        self.assertEqual(set(required("refs/tags/v1.0.0-preview.1")), always)
        for ref in ("refs/tags/v1.0.0", "refs/heads/release/1", "refs/heads/release/v1.0.0-preview.1",
                    "refs/tags/v1.0.0-rc.1", "refs/tags/v1.0.0-preview", "refs/tags/v1.0.0-preview.0",
                    "refs/tags/v1.0.0-preview.1\n", "refs/tags/v1.0.0-preview.1.2", "refs/tags/1.0.0-preview.1"):
            with self.subTest(ref):
                self.assertFalse(is_preview_tag(ref))
                self.assertEqual(set(required(ref)), every)

    def test_every_published_readme_has_the_notice(self):
        src = Path(__file__).resolve().parents[2] / "src"
        readmes = [src / "README.nuget.md", *(src / "nuget").glob("*.md")]
        self.assertEqual(len(readmes), 15)
        for readme in readmes:
            with self.subTest(readme.name):
                self.assertIn(PREVIEW_NOTICE, readme.read_text(encoding="utf-8"))

    def test_missing_assembly(self):
        self.pack(0, assembly=False)
        with self.assertRaisesRegex(ValueError, "Missing assembly"):
            verify(self.feed, "refs/heads/release/1", self.src)

    def test_renamed_package(self):
        self.pack(0).rename(self.feed / "other.nupkg")
        with self.assertRaisesRegex(ValueError, "Filename"):
            verify(self.feed, "refs/heads/release/1", self.src)


if __name__ == "__main__":
    unittest.main()
