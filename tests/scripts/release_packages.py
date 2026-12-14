"""Validate the release feed before either registry receives a package."""
from pathlib import Path
import re
import sys
from xml.etree import ElementTree
from zipfile import ZipFile


def verify(feed, ref, src):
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
            if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
                raise ValueError(f"Expected stable major.minor.patch version, got {version}")
            if f"lib/net10.0/{project}.dll" not in bundle.namelist():
                raise ValueError(f"Missing assembly for {project}")
            expected.remove(project)
            versions.add(version)
    if expected or len(versions) != 1:
        raise ValueError(f"Incomplete or mixed release. Missing {sorted(expected)}, versions {sorted(versions)}")
    version, = versions
    if ref != f"refs/tags/v{version}" and not ref.startswith("refs/heads/release/"):
        raise ValueError(f"Ref {ref} does not match release {version}")
    return version


if __name__ == "__main__":
    print("Verified 15 packages for release", verify(Path(sys.argv[1]), sys.argv[2], Path("src")))
