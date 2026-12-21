from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from subprocess import CalledProcessError
from zipfile import ZipFile

from check_pentest_evidence import verify as verify_evidence
from verify_registry import payload
from release_packages import check_signature, verify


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

    def pack(self, index, version="1.0.0", assembly=True, frameworks=("net10.0", "net11.0")):
        project = f"Sentinel.{index}"
        package = f"NikaNats.{project}"
        path = self.feed / f"{package}.{version}.nupkg"
        with ZipFile(path, "w") as bundle:
            bundle.writestr(f"{package}.nuspec", f'<package xmlns="urn:test"><metadata>'
                            f"<id>{package}</id><version>{version}</version></metadata></package>")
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
