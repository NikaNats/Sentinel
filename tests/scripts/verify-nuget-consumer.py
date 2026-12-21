"""Build and start the packaged quick start in isolated .NET 10 and .NET 11 consumers."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape
from zipfile import ZipFile

feed = Path(sys.argv[1]).resolve(strict=True)
frameworks = ("net10.0", "net11.0")
package = "NikaNats.Sentinel.AspNetCore"
archive, = feed.glob(f"{package}.*.nupkg")
version = archive.name[len(package) + 1:-len(".nupkg")]
with ZipFile(archive) as bundle:
    docs = bundle.read("README.md").decode("utf-8-sig").replace("\r\n", "\n")
    sample = docs.split("## Minimal host", 1)[1].split("\n## ", 1)[0]


def snippet(language):
    block, = re.findall(rf"```{language}\n(.*?)\n```", sample, re.S)
    quickstart = Path(__file__).resolve().parents[2] / "samples" / "Sentinel.Sample.QuickStart"
    source = quickstart / {"json": "appsettings.json", "csharp": "Program.cs"}[language]
    if source.read_text(encoding="utf-8-sig").strip() != block.strip():
        raise ValueError(f"{source} differs from the packaged Quick Start")
    return block


def verify_consumers(work, env):
    """Exercise every direct dependency in isolation and the full set together."""
    src = Path(__file__).resolve().parents[2] / "src"
    names = sorted(p.stem for p in src.glob("*/*.csproj"))
    if len(names) != 15 or len(list(feed.glob("*.nupkg"))) != len(names):
        raise ValueError("Expected a complete feed of 15 packages")
    examples = {}
    for name in names:
        if name == "Sentinel.AspNetCore":
            continue  # The HTTPS host below exercises this package separately.
        with ZipFile(feed / f"NikaNats.{name}.{version}.nupkg") as bundle:
            readme = bundle.read("README.md").decode("utf-8-sig").replace("\r\n", "\n")
        if not readme.startswith(f"# NikaNats.{name}\n"):
            raise ValueError(f"Incorrect README for {name}")
        examples[name], = re.findall(r"```csharp\n(.*?)\n```", readme, re.S)
    projects = []
    for name in [*names, "Combined"]:
        folder = work / name
        folder.mkdir()
        projects.append(f'<Project Path="{name}/{name}.csproj" />')
        dependencies = names if name == "Combined" else [name]
        references = "".join(
            f'<PackageReference Include="NikaNats.{dep}" Version="[{version}]" />'
            for dep in dependencies)
        (folder / f"{name}.csproj").write_text(f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFrameworks>{";".join(frameworks)}</TargetFrameworks>
    <OutputType>Exe</OutputType>
    <AssemblyName>Consumer.{name}</AssemblyName>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <NuGetAuditMode>all</NuGetAuditMode>
  </PropertyGroup>
  <ItemGroup>{references}</ItemGroup>
</Project>""", encoding="utf-8")
        (folder / "Program.cs").write_text("""
using System.Reflection;
""" + examples.get(name, "using System;") + """

foreach (string name in args)
{
    var assembly = Assembly.Load(name);
    foreach (var dependency in assembly.GetReferencedAssemblies())
        Assembly.Load(dependency);
    Console.WriteLine($"{name}: {assembly.GetTypes().Length} types loaded");
}
""", encoding="utf-8")
    (work / "Consumers.slnx").write_text(
        "<Solution>" + "".join(projects) + "</Solution>", encoding="utf-8")
    subprocess.run(["dotnet", "build", "Consumers.slnx", "-c", "Release", "--nologo",
                    f"-p:RestoreConfigFile={work / 'NuGet.Config'}"], cwd=work, env=env,
                   check=True, timeout=360)
    for name in names:
        filename = f"NikaNats.{name}.{version}.nupkg"
        cached = work / "packages" / f"nikanats.{name.lower()}" / version.lower() / filename.lower()
        if cached.read_bytes() != (feed / filename).read_bytes():
            raise ValueError(f"Unexpected package contents for {name}")
    for framework in frameworks:
        for name in [*names, "Combined"]:
            dll = work / name / "bin/Release" / framework / f"Consumer.{name}.dll"
            dependencies = names if name == "Combined" else [name]
            subprocess.run(["dotnet", str(dll), *dependencies], cwd=dll.parent, env=env,
                           check=True, timeout=30)


with tempfile.TemporaryDirectory(prefix="sentinel-consumer-") as directory:
    work = Path(directory)
    root = work / "quickstart"
    root.mkdir()
    env = dict(os.environ, NUGET_PACKAGES=str(work / "packages"),
               ASPNETCORE_ENVIRONMENT="Production", DOTNET_ENVIRONMENT="Production",
               Sentinel__PrivacyPepper=base64.b64encode(secrets.token_bytes(32)).decode(),
               Sentinel__Redis__Password=secrets.token_hex(32))

    def run(*args):
        subprocess.run(["dotnet", *args], cwd=root, env=env, check=True, timeout=240)

    (work / "NuGet.Config").write_text(f"""<configuration>
  <packageSources>
    <clear />
    <add key="local" value="{escape(str(feed))}" />
    <add key="nuget" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="local"><package pattern="NikaNats.Sentinel.*" /></packageSource>
    <packageSource key="nuget"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>""", encoding="utf-8")
    verify_consumers(work, env)
    (root / "Consumer.csproj").write_text(f"""<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFrameworks>{";".join(frameworks)}</TargetFrameworks>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <JsonSerializerIsReflectionEnabledByDefault>false</JsonSerializerIsReflectionEnabledByDefault>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="{package}" Version="[{version}]" />
  </ItemGroup>
</Project>""", encoding="utf-8")
    config = json.loads(snippet("json"))
    (root / "appsettings.json").write_text(json.dumps(config), encoding="utf-8")
    program = snippet("csharp")
    if not program.endswith("app.Run();"):
        raise ValueError("Expected the quick start to end with app.Run()")
    repo = Path(__file__).resolve().parents[2]
    shutil.copy(repo / "samples/DpopClient/DpopGet.cs", root)
    shutil.copy(repo / "tests/scripts/consumer/Probe.cs", root)
    program = program.replace("var app = builder.Build();",
                              "using var probe = new Probe(builder);\nawait using var app = builder.Build();")
    program = program.removesuffix("app.Run();") + "await probe.RunAsync(app);"
    (root / "Program.cs").write_text(program, encoding="utf-8")
    run("restore", "--configfile", str(work / "NuGet.Config"))
    run("build", "-c", "Release", "--no-restore", "--nologo")

    fixture = root / "redis"
    fixture.mkdir()
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-keyout", "key.pem", "-out", "cert.pem", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1"], cwd=fixture, check=True,
                   stderr=subprocess.DEVNULL)
    cert = fixture / "cert.pem"
    env["SSL_CERT_FILE"] = str(cert)
    env["FixtureFingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest().upper()
    env["Logging__LogLevel__Default"] = "Warning"
    (fixture / "redis.conf").write_text(
        "port 0\ntls-port 6379\ntls-auth-clients no\ntls-cert-file /fixture/cert.pem\n"
        "tls-key-file /fixture/key.pem\ntls-ca-cert-file /fixture/cert.pem\n"
        "requirepass " + env["Sentinel__Redis__Password"] + "\n", encoding="ascii")
    user = ["--user", str(os.getuid())] if hasattr(os, "getuid") else []
    container = subprocess.check_output([
        "docker", "run", "--rm", "-d", *user, "-p", "127.0.0.1::6379",
        "-v", f"{fixture}:/fixture:ro", "redis:7.4-alpine", "redis-server", "/fixture/redis.conf"
    ], text=True).strip()
    try:
        endpoint = subprocess.check_output(["docker", "port", container, "6379/tcp"], text=True).strip()
        if not re.fullmatch(r"127\.0\.0\.1:[0-9]+", endpoint):
            raise ValueError("Expected isolated loopback Redis")
        env["Sentinel__Redis__EndPoint"] = endpoint
        if "--linux" in sys.argv[2:]:
            env["Sentinel__Redis__EndPoint"] = "127.0.0.1:6379"
            env["SSL_CERT_FILE"] = "/cert.pem"
            keys = ["Sentinel__Redis__EndPoint", "Sentinel__Redis__Password", "Sentinel__PrivacyPepper",
                    "SSL_CERT_FILE", "Logging__LogLevel__Default"]
            for framework in frameworks:
                subprocess.run(["docker", "run", "--rm", "--network", f"container:{container}",
                                "-v", f"{root / 'bin/Release' / framework}:/app:ro", "-w", "/app",
                                "-v", f"{cert}:/cert.pem:ro", *[f"--env={k}" for k in keys],
                                f"mcr.microsoft.com/dotnet/aspnet:{framework.removeprefix('net')}",
                                "dotnet", "Consumer.dll"], env=env, check=True, timeout=120)
        else:
            for framework in frameworks:
                run(f"bin/Release/{framework}/Consumer.dll")
    finally:
        subprocess.run(["docker", "rm", "-f", container], check=True)
    print(f"Verified {package} {version} on {' and '.join(frameworks)} from {feed}")
