"""Create a version-matched template without changing the 15 library contracts."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
feed = Path(sys.argv[1]).resolve()
lib, = feed.glob("NikaNats.Sentinel.AspNetCore.*.nupkg")
version = lib.name[len("NikaNats.Sentinel.AspNetCore."):-6]
target = feed / "templates"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    shutil.copy(here.parent / "global.json", root)
    api = root / "content/api"
    demo = api / "demo"
    demo.mkdir(parents=True)
    for file in ["Program.cs", "appsettings.json", "SentinelStarter.csproj"]:
        shutil.copy(here / "api" / file, api)
    for profile in ["Production", "Development"]:
        settings = {"Sentinel": {"Redis": {"UseSsl": True, "KeyPrefix": f"{profile.lower()}:"}},
                    "Logging": {"LogLevel": {"Default": "Information", "Microsoft.AspNetCore": "Warning"}}}
        (api / f"appsettings.{profile}.json").write_text(json.dumps(settings, indent=2))
    config = ".template.config/template.json"
    (api / config).parent.mkdir()
    metadata = json.loads((here / "api" / config).read_text())
    param = metadata["symbols"]["packageVersion"]
    param["defaultValue"] = param["replaces"] = version
    (api / config).write_text(json.dumps(metadata))
    project = api / "SentinelStarter.csproj"
    project.write_text(project.read_text().replace("[1.0.0]", f"[{version}]"))
    shutil.copy(project, demo / "Probe.csproj")
    for file in ["demo/Client.cs", "demo/provision.py", "DpopClient/DpopGet.cs"]:
        shutil.copy(here.parent / "samples" / file, demo)
    shutil.copy(here / "Dockerfile", demo)
    shutil.copy(here / "compose.yaml", api)
    shutil.copy(here / "README.md", api)
    (api / ".dockerignore").write_text("*\n!Program.cs\n!SentinelStarter.csproj\n!appsettings.json\n!appsettings.Production.json\n!appsettings.Development.json\n!demo/\ndemo/*\n!demo/*.cs\n!demo/Probe.csproj\n!demo/Dockerfile\n!NuGet.Config\n**/obj/\n**/bin/\n")
    (api / "NuGet.Config").write_text('<configuration><packageSources><clear/><add key="public" value="https://api.nuget.org/v3/index.json"/></packageSources></configuration>')
    (root / "Templates.csproj").write_text(f"""<Project Sdk="Microsoft.NET.Sdk">
      <PropertyGroup>
        <TargetFramework>net10.0</TargetFramework>
        <NoDefaultExcludes>true</NoDefaultExcludes>
        <PackageType>Template</PackageType>
        <PackageId>NikaNats.Sentinel.Templates</PackageId>
        <PackageVersion>{version}</PackageVersion>
        <Authors>NikaNats</Authors>
        <Description>Sentinel DPoP API with an isolated Keycloak demo</Description>
        <PackageLicenseExpression>Apache-2.0</PackageLicenseExpression>
        <PackageReadmeFile>README.md</PackageReadmeFile>
        <IncludeBuildOutput>false</IncludeBuildOutput>
        <EnableDefaultItems>false</EnableDefaultItems>
        <SuppressDependenciesWhenPacking>true</SuppressDependenciesWhenPacking>
      </PropertyGroup>
      <ItemGroup>
        <Content Include="content/**/*" Pack="true" PackagePath="content/" />
        <None Include="content/api/README.md" Pack="true" PackagePath="/" />
      </ItemGroup>
    </Project>""")
    subprocess.run(["dotnet", "pack", "-c", "Release", "-o", target], cwd=root, check=True)
