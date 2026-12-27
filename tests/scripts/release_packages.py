"""Validate the release feed before either registry receives a package."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree
from zipfile import ZipFile


FRAMEWORKS = ("net10.0", "net11.0")
STABLE = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"
PREVIEW = STABLE + r"-preview\.[1-9][0-9]*"
PREVIEW_NOTICE = "have had no independent penetration test. Do not use them in production."


def is_preview_tag(ref):
    return re.fullmatch("refs/tags/v" + PREVIEW, ref) is not None


def check_signature(sn, assembly, public_key):
    # Strong-name tokens are the reversed low eight bytes of SHA-1 by definition.
    token = hashlib.sha1(public_key, usedforsecurity=False).digest()[-8:][::-1].hex()
    with TemporaryDirectory() as tmp:
        dll = Path(tmp) / "package.dll"
        dll.write_bytes(assembly)
        subprocess.run([sn, "-q", "-vf", dll], check=True)
        output = subprocess.check_output([sn, "-T", dll], text=True)
        if not re.search(rf"\b{token}\b", output, re.IGNORECASE):
            raise ValueError("Assembly signing key differs from Sentinel.public.snk")


def verify(feed, ref, src, *, sn=None):
    expected = {p.stem for p in src.glob("*/*.csproj")}
    if len(expected) != 15:
        raise ValueError("Expected 15 distinct Sentinel projects")
    versions = set()
    for archive in feed.glob("*.nupkg"):
        with ZipFile(archive) as bundle:
            spec, = (name for name in bundle.namelist() if name.endswith(".nuspec"))
            metadata = ElementTree.fromstring(bundle.read(spec)).find("{*}metadata")
            if metadata is None:
                raise ValueError(f"Missing metadata in {archive.name}")
            package = metadata.findtext("{*}id", "")
            version = metadata.findtext("{*}version", "")
            project = package.removeprefix("NikaNats.")
            if project not in expected or package != f"NikaNats.{project}":
                raise ValueError(f"Unexpected or duplicate package {package}")
            if archive.name != f"{package}.{version}.nupkg":
                raise ValueError(f"Filename disagrees with manifest in {archive.name}")
            if is_preview_tag(ref):
                if ref != f"refs/tags/v{version}":
                    raise ValueError(f"Preview tag {ref} does not match {version}")
                if PREVIEW_NOTICE not in bundle.read("README.md").decode("utf-8-sig"):
                    raise ValueError(f"Missing preview notice in the README of {package}")
            elif not re.fullmatch(STABLE, version):
                raise ValueError(f"Expected stable major.minor.patch version, got {version}")
            assemblies = [f"lib/{framework}/{project}.dll" for framework in FRAMEWORKS]
            packed = [name for name in bundle.namelist() if name.endswith(".dll")]
            if any(packed.count(dll) != 1 for dll in assemblies):
                raise ValueError(f"Missing assembly for {project}")
            if len(packed) != len(assemblies):
                raise ValueError(f"Unexpected assembly for {project}")
            if sn:
                for dll in assemblies:
                    check_signature(sn, bundle.read(dll), (src.parent / "build/signing/Sentinel.public.snk").read_bytes())
            expected.remove(project)
            versions.add(version)
    if expected or len(versions) != 1:
        raise ValueError(f"Incomplete or mixed release. Missing {sorted(expected)}, versions {sorted(versions)}")
    version, = versions
    if ref != f"refs/tags/v{version}" and not ref.startswith("refs/heads/release/"):
        raise ValueError(f"Ref {ref} does not match release {version}")
    return version


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("feed", type=Path)
    parser.add_argument("ref")
    parser.add_argument("--sn", default="sn", help="Strong Name tool executable")
    args = parser.parse_args()
    if not args.sn.strip():
        parser.error("Strong Name tool required")
    print("Verified 15 strong-named packages for release", verify(args.feed, args.ref, Path("src"), sn=args.sn))
