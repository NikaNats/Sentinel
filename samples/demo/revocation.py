"""Measure how fast a Keycloak logout reaches three API replicas, and what outages do.

Needs the same tools as run.py (.NET SDK, Docker Compose v2, OpenSSL, NuGet.org). Usage:

    python samples/demo/revocation.py [PACKAGE_DIRECTORY] [--trials N] [--results DIRECTORY]

Without a package directory the packages are built from this checkout. Everything is disposable: a private CA,
a development Keycloak realm with synthetic users, a Redis with a generated password. Docker exposes no ports.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from provision import provision

here = Path(__file__).resolve().parent
repo = here.parents[1]
openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
arguments = argparse.ArgumentParser()
arguments.add_argument("packages", nargs="?")
arguments.add_argument("--trials", type=int, default=100)
arguments.add_argument("--results", default="revocation-results")
options = arguments.parse_args()
results = Path(options.results).resolve()


def run(*args, timeout=900):
    subprocess.run(args, cwd=root, env=env, timeout=timeout, check=True)


with tempfile.TemporaryDirectory(prefix="sentinel-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, DOTNET_CLI_HOME=tmp, NUGET_PACKAGES=str(root / "packages"))
    feed = root / "feed"
    if options.packages:
        feed.mkdir()
        for package in Path(options.packages).glob("NikaNats.Sentinel.*.nupkg"):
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
    # The template does not receive logout tokens. This is the one line the README tells an adopter to add.
    program = root / "DemoApi/Program.cs"
    text = program.read_text()
    assert "app.Run();" in text
    program.write_text(text.replace("app.Run();", "app.MapSentinelBackchannelLogout();\napp.Run();"))
    run("dotnet", "publish", "DemoApi", "-c", "Release", "-o", "published")
    probe = root / "Probe"
    probe.mkdir()
    shutil.copy(root / "DemoApi/DemoApi.csproj", probe / "Probe.csproj")
    shutil.copy(here / "Revocation.cs", probe)
    shutil.copy(here.parent / "DpopClient/DpopGet.cs", probe)
    run("dotnet", "publish", "Probe", "-c", "Release", "-o", "probe")
    provision(root, run, openssl, hosts=("issuer", "api1", "api2", "api3", "cache"))

    # Realm changes for this scenario: two users, an admin service account, and back-channel logout for the
    # browser client, delivered to api1 only so that the other replicas can only learn about it through Redis.
    realm_file = root / "issuer/demo-realm.json"
    realm = json.loads(realm_file.read_text())
    password = (root / "client/password").read_text()
    admin_secret = secrets.token_hex(32)
    (root / "client/admin-secret").write_text(admin_secret)
    realm["accessTokenLifespan"] = 900
    browser = next(c for c in realm["clients"] if c["clientId"] == "browser")
    browser["attributes"].update({
        "backchannel.logout.url": "https://api1:8443/v1/auth/backchannel-logout",
        "backchannel.logout.session.required": "true",
        "backchannel.logout.revoke.offline.tokens": "false"})
    realm["clients"].append(dict(clientId="admin", secret=admin_secret, serviceAccountsEnabled=True,
                                 standardFlowEnabled=False, directAccessGrantsEnabled=False))
    for name in ("alice", "bob"):
        realm["users"].append(dict(username=name, firstName=name.title(), lastName="Demo",
            email=f"{name}@example.test", emailVerified=True, enabled=True,
            credentials=[dict(type="password", value=password, temporary=False)]))
    realm["users"].append(dict(username="service-account-admin", enabled=True, serviceAccountClientId="admin",
        clientRoles={"realm-management": ["manage-users", "view-users"]}))
    realm_file.write_text(json.dumps(realm))

    settings_file = root / "api/settings.json"
    settings = json.loads(settings_file.read_text())
    # Keycloak addresses the logout token to the browser client, which holds the session.
    settings["Sentinel"]["Logout"] = {"Audience": "browser"}
    settings_file.write_text(json.dumps(settings))
    shutil.copy(settings_file, root / "published/appsettings.json")
    out = root / "out"
    out.mkdir()
    out.chmod(0o777)
    shutil.copy(here / "compose.revocation.yaml", root / "compose.yaml")
    compose = ["docker", "compose", "-p", "rev" + secrets.token_hex(6)]

    def client(*mode):
        run(*compose, "run", "--rm", "--no-deps", "client", "dotnet", "/app/Probe.dll", *mode, timeout=1800)

    failed = False
    try:
        run(*compose, "up", "-d", "api1", "api2", "api3", "issuer")
        try:
            client("trials", str(options.trials))
        except subprocess.CalledProcessError:
            failed = True  # failed trials stay in results.json
        # Outages. These record what happens; they do not assert that it is good.
        for step in (
            lambda: client("prepare"),
            lambda: run(*compose, "stop", "cache"),
            lambda: client("probe", "redis-down"),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery"),
            lambda: client("receiver-prepare"),
            lambda: run(*compose, "stop", "api1"),
            lambda: client("receiver-logout"),
            lambda: run(*compose, "start", "api1"),
            lambda: client("probe", "receiver-restarted"),
        ):
            try:
                step()
            except subprocess.CalledProcessError:
                failed = True
    finally:
        subprocess.run([*compose, "logs", "--no-color", "issuer", "api1"], cwd=root, env=env, check=False,
                       stdout=open(root / "out/containers.log", "w"), stderr=subprocess.STDOUT)
        run(*compose, "down", "-v", "--timeout", "5")
        results.mkdir(parents=True, exist_ok=True)
        for item in out.iterdir():
            if item.name != "state.json":  # keeps session tokens out of the published results
                shutil.copy(item, results / item.name)
    raise SystemExit(1 if failed else 0)
