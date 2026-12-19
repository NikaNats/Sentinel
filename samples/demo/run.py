"""Build a clean NuGet consumer and run it on an isolated disposable network."""
from provision import provision
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
repo = here.parents[1]
openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"


def run(*args, timeout=420):
    subprocess.run(args, cwd=root, env=env, timeout=timeout, check=True)


with tempfile.TemporaryDirectory(prefix="sentinel-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, DOTNET_CLI_HOME=tmp, NUGET_PACKAGES=str(root / "packages"))
    feed = root / "feed"
    if sys.argv[1:]:
        feed.mkdir()
        for package in Path(sys.argv[1]).glob("NikaNats.Sentinel.*.nupkg"):
            shutil.copy(package, feed)
    else:
        subprocess.run(["dotnet", "pack", "Sentinel.slnx", "-c", "Release", "-o", feed,
                        "-p:SkipGetBuildVersion=true", "-p:NBGV_Disable=true"], cwd=repo, check=True)
    archive, = feed.glob("NikaNats.Sentinel.AspNetCore.*.nupkg")
    version = archive.name[len("NikaNats.Sentinel.AspNetCore."):-6]
    (root / "NuGet.Config").write_text("""<configuration>
      <packageSources><clear/><add key="feed" value="./feed"/>
      <add key="public" value="https://api.nuget.org/v3/index.json"/></packageSources>
      <packageSourceMapping>
        <packageSource key="feed"><package pattern="NikaNats.Sentinel.*"/></packageSource>
        <packageSource key="public"><package pattern="*"/></packageSource>
      </packageSourceMapping></configuration>""")
    run("dotnet", "new", "install", repo / "templates/api")
    run("dotnet", "new", "sentinel-api", "-n", "DemoApi", "-o", "DemoApi", "--packageVersion", version)
    run("dotnet", "publish", "DemoApi", "-c", "Release", "-o", "published")
    probe = root / "Probe"
    probe.mkdir()
    shutil.copy(root / "DemoApi/DemoApi.csproj", probe / "Probe.csproj")
    shutil.copy(here / "Client.cs", probe)
    shutil.copy(here.parent / "DpopClient/DpopGet.cs", probe)
    run("dotnet", "publish", "Probe", "-c", "Release", "-o", "probe")
    provision(root, run, openssl)
    shutil.copy(root / "api/settings.json", root / "published/appsettings.json")
    shutil.copy(here / "compose.yaml", root)
    compose = ["docker", "compose", "-p", "demo" + secrets.token_hex(6)]
    try:
        run(*compose, "up", "-d", "api", "issuer")
        run(*compose, "run", "--rm", "--no-deps", "client")
    finally:
        run(*compose, "down", "-v", "--timeout", "5")
