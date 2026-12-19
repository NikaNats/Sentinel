"""Install the packaged template in a private hive and test its Compose project."""
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

feed = Path(sys.argv[1]).resolve()
library, = feed.glob("NikaNats.Sentinel.AspNetCore.*.nupkg")
version = library.name[len("NikaNats.Sentinel.AspNetCore."):-6]
package, = (feed / "templates").glob("*.nupkg")
if package.name != f"NikaNats.Sentinel.Templates.{version}.nupkg":
    raise ValueError("Template must match the library release")
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    app = root / "MySecureApi"
    env = dict(os.environ, DOTNET_CLI_HOME=tmp, NUGET_PACKAGES=str(root / "packages"))
    shutil.copy(Path(__file__).resolve().parents[1] / "global.json", root)

    def run(*args, cwd=root):
        subprocess.run(args, cwd=cwd, env=env, check=True, timeout=600)

    run("dotnet", "new", "install", package)
    run("dotnet", "new", "sentinel-api", "-n", app.name)
    if f'Version="[{version}]"' not in (app / "MySecureApi.csproj").read_text():
        raise ValueError("Template selected a different version")
    (app / "feed").mkdir()
    for file in feed.glob("*.nupkg"):
        shutil.copy(file, app / "feed")
    with (app / ".dockerignore").open("a") as ignore:
        ignore.write("!feed/\n!feed/*.nupkg\n")
    (app / "NuGet.Config").write_text("""<configuration>
      <packageSources><clear/><add key="feed" value="./feed"/>
      <add key="public" value="https://api.nuget.org/v3/index.json"/></packageSources>
      <packageSourceMapping>
        <packageSource key="feed"><package pattern="NikaNats.Sentinel.*"/></packageSource>
        <packageSource key="public"><package pattern="*"/></packageSource>
      </packageSourceMapping></configuration>""")
    compose = ["docker", "compose", "-p", "starter" + secrets.token_hex(6)]
    try:
        run(*compose, "up", "--build", "--wait", "--wait-timeout", "120", "api", "issuer", cwd=app)
        run(*compose, "run", "--build", "--rm", "--no-deps", "client", cwd=app)
    finally:
        run(*compose, "down", "-v", "--rmi", "local", cwd=app)
