"""Reacquire a complete release from one registry before running its Quick Start."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape
from zipfile import ZipFile

from release_packages import is_preview_tag, verify


def payload(path):
    with ZipFile(path) as package:
        names = package.namelist()
        if len(names) != len(set(names)):
            raise ValueError(f"Duplicate archive entries in {path.name}")
        # NuGet.org adds a repository signature to the submitted archive.
        return {name: hashlib.sha256(package.read(name)).digest()
                for name in names if name != ".signature.p7s"}


def signature_check(ref, registry, env):
    """Arguments for `dotnet nuget verify` on a downloaded package, or None when it carries no signature."""
    if not is_preview_tag(ref):
        return ["--all", "--certificate-fingerprint", env["SIGNER_SHA256"]]
    # A preview has no author signature. NuGet.org adds its repository signature; GitHub Packages adds none.
    return ["--all"] if registry == "nuget" else None


def acquire(feed, registry, root, version):
    env = dict(os.environ, NUGET_PACKAGES=str(root / "cache"))
    source = "https://api.nuget.org/v3/index.json"
    if registry == "github":
        source = "https://nuget.pkg.github.com/NikaNats/index.json"
        env["NuGetPackageSourceCredentials_registry"] = (
            f"Username={env['GITHUB_ACTOR']};Password={env.pop('GH_TOKEN')};ValidAuthenticationTypes=Basic")
    return download(feed, root, version, env, source)


def download(feed, root, version, env, source):
    (root / "NuGet.Config").write_text(
        f'<configuration><packageSources><clear/><add key="registry" value="{escape(source)}"/>'
        '</packageSources></configuration>', encoding="utf-8")
    packages = {p.name.removesuffix(f".{version}.nupkg"): p for p in feed.glob("*.nupkg")}
    template, = (feed / "templates").glob("*.nupkg")
    if template.name != f"NikaNats.Sentinel.Templates.{version}.nupkg":
        raise ValueError("Unexpected template version")
    packages["NikaNats.Sentinel.Templates"] = template
    items = "".join(f'<PackageDownload Include="{name}" Version="[{version}]" />' for name in packages)
    (root / "Download.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net11.0</TargetFramework>'
        f'</PropertyGroup><ItemGroup>{items}</ItemGroup></Project>', encoding="utf-8")
    for attempt in range(11):
        result = subprocess.run(["dotnet", "restore", "--configfile", "NuGet.Config", "--no-http-cache"],
                                cwd=root, env=env, timeout=180)
        if result.returncode == 0:
            break
        if attempt == 10 or not source.startswith("https://"):
            result.check_returncode()
        time.sleep(60)

    restored = root / "verified"
    restored.mkdir()
    for name, original in packages.items():
        archive = root / "cache" / name.lower() / version / original.name.lower()
        if payload(archive) != payload(original):
            raise ValueError(f"Published content differs from build for {name} {version}")
        target = restored / original.relative_to(feed)
        target.parent.mkdir(exist_ok=True)
        shutil.copyfile(archive, target)
    return restored


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("feed", type=Path)
    parser.add_argument("registry", choices=["github", "nuget"])
    args = parser.parse_args()
    version = verify(args.feed, os.environ["GITHUB_REF"], Path("src"))
    with tempfile.TemporaryDirectory() as tmp:
        restored = acquire(args.feed, args.registry, Path(tmp), version)
        env = dict(os.environ)
        env.pop("GH_TOKEN", None)
        check = signature_check(env["GITHUB_REF"], args.registry, env)
        for package in sorted(restored.rglob("*.nupkg")) if check else []:
            subprocess.run(["dotnet", "nuget", "verify", str(package), *check], env=env, check=True, timeout=120)
        subprocess.run([sys.executable, str(Path(__file__).with_name("verify-nuget-consumer.py")),
                        str(restored)], env=env, check=True)
        subprocess.run([sys.executable, "templates/verify.py", str(restored)], env=env, check=True)
