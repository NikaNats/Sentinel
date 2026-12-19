"""Build a clean NuGet consumer and run it on an isolated disposable network."""
import base64
import json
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


def provision():
    run(openssl, "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1",
        "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Disposable Demo CA",
        "-addext", "basicConstraints=critical,CA:TRUE")
    for host in ("issuer", "api", "cache"):
        folder = root / host
        folder.mkdir()
        (root / "extensions").write_text(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n")
        run(openssl, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", folder / "key.pem",
            "-out", "request", "-subj", f"/CN={host}")
        run(openssl, "x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-days", "1", "-extfile", "extensions", "-out", folder / "cert.pem")
        (folder / "key.pem").chmod(0o644)  # private temp parent, different container UIDs
    secret = secrets.token_hex(32)
    (root / "client").mkdir()
    (root / "client/secret").write_text(secret)
    realm = dict(realm="demo", enabled=True, defaultSignatureAlgorithm="PS256", clients=[dict(
        clientId="probe", secret=secret, serviceAccountsEnabled=True, standardFlowEnabled=False,
        directAccessGrantsEnabled=False, attributes={"dpop.bound.access.tokens": "true",
        "access.token.signed.response.alg": "PS256", "client_credentials.use_refresh_token": "true"},
        protocolMappers=[dict(name="api", protocol="openid-connect", protocolMapper="oidc-audience-mapper",
                              config={"included.custom.audience": "api", "access.token.claim": "true"})])])
    (root / "issuer/demo-realm.json").write_text(json.dumps(realm))
    password = secrets.token_hex(32)
    (root / "cache/redis.conf").write_text(
        "port 0\ntls-port 6379\ntls-auth-clients no\ntls-cert-file /cache/cert.pem\n"
        f"tls-key-file /cache/key.pem\ntls-ca-cert-file /cache/cert.pem\nrequirepass {password}\n")
    (root / "published/appsettings.json").write_text(json.dumps({"Sentinel": dict(
        Authority="https://issuer:8443/realms/demo", Audience="api",
        PrivacyPepper=base64.b64encode(secrets.token_bytes(32)).decode(),
        Redis=dict(EndPoint="cache:6379", Password=password, UseSsl=True, KeyPrefix="demo:"))}))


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
    provision()
    shutil.copy(here / "compose.yaml", root)
    compose = ["docker", "compose", "-p", "demo" + secrets.token_hex(6)]
    try:
        run(*compose, "up", "-d", "api", "issuer")
        run(*compose, "run", "--rm", "--no-deps", "client")
    finally:
        run(*compose, "down", "-v", "--timeout", "5")
