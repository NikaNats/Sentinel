"""Build and start the packaged quick start in an isolated .NET 10 consumer."""
import base64
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape
from zipfile import ZipFile

feed = Path(sys.argv[1]).resolve(strict=True)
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


with tempfile.TemporaryDirectory(prefix="sentinel-consumer-") as directory:
    root = Path(directory)
    env = dict(os.environ, NUGET_PACKAGES=str(root / "packages"),
               ASPNETCORE_ENVIRONMENT="Production", DOTNET_ENVIRONMENT="Production",
               Sentinel__PrivacyPepper=base64.b64encode(secrets.token_bytes(32)).decode(),
               Sentinel__Redis__Password=secrets.token_hex(32))

    def run(*args):
        subprocess.run(["dotnet", *args], cwd=root, env=env, check=True, timeout=240)

    (root / "NuGet.Config").write_text(f"""<configuration>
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
    (root / "Consumer.csproj").write_text(f"""<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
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
    program = program.removesuffix("app.Run();") + """
app.Urls.Clear();
app.Urls.Add("http://127.0.0.1:0");
await app.StartAsync();
try
{
    using var client = new HttpClient();
    using var response = await client.GetAsync(app.Urls.Single() + "/private");
    if (response.StatusCode != System.Net.HttpStatusCode.BadRequest)
        throw new InvalidOperationException("Plain HTTP was not rejected.");
}
finally
{
    await app.StopAsync();
    await app.DisposeAsync();
}
"""
    (root / "Program.cs").write_text(program, encoding="utf-8")
    run("restore", "--configfile", "NuGet.Config")
    run("build", "-c", "Release", "--no-restore", "--nologo")
    run("bin/Release/net10.0/Consumer.dll")
    print(f"Verified {package} {version} from {feed}")
