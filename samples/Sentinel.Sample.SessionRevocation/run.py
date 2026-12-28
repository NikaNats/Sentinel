"""One administrator ends one of a user's two sessions; only that session stops working, on all three replicas.

    python samples/Sentinel.Sample.SessionRevocation/run.py            start the environment and run the scenario
    python samples/Sentinel.Sample.SessionRevocation/run.py scenario   run the scenario again
    python samples/Sentinel.Sample.SessionRevocation/run.py down       remove the environment

Needs the .NET 11 SDK, Docker Compose v2 (Linux containers), OpenSSL and access to NuGet.org. The environment is
disposable: a private CA valid for one day, a Keycloak realm with synthetic users, a Redis with a generated password,
everything under .run next to this file. Docker exposes no ports.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys

here = Path(__file__).resolve().parent
repo = here.parents[1]
state = here / ".run"
sys.path.insert(0, str(repo / "samples/demo"))
from provision import provision  # noqa: E402  (the same throwaway CA, realm and secrets as the other demos)

PROJECT = "sentinel-session-revocation"
compose = ["docker", "compose", "-p", PROJECT, "--project-directory", str(state), "-f", str(here / "compose.yaml")]


def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd or state, check=True, timeout=900)


def down():
    if state.exists():
        run(*compose, "down", "-v", "--timeout", "5")
        shutil.rmtree(state)


def scenario():
    return subprocess.run([*compose, "run", "--rm", "--no-deps", "client"], cwd=state, timeout=400).returncode


def up():
    down()  # start clean: the certificates are valid for one day
    state.mkdir()
    state.chmod(0o700)  # keys and passwords inside are readable by the container users, not by other host users
    for project, output in (("Api", "published"), ("Client", "client-app")):
        run("dotnet", "publish", str(here / project), "-c", "Release", "-o", str(state / output),
            "-p:SkipGetBuildVersion=true", "-p:NBGV_Disable=true", cwd=repo)
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    (state / "api").mkdir()
    provision(state, run, openssl, hosts=("issuer", "api1", "api2", "api3", "cache", "logout"),
              revocation=True, logout_host="logout")
    shutil.copy(state / "api/settings.json", state / "published/appsettings.json")
    # Revocations must survive a Redis crash: write every command to the append-only file.
    with open(state / "cache/redis.conf", "a") as conf:
        conf.write("appendonly yes\nappendfsync always\n")
    shutil.copy(here / "nginx.conf", state / "logout/nginx.conf")
    run(*compose, "up", "-d", "api1", "api2", "api3", "logout", "issuer")


arguments = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
arguments.add_argument("command", nargs="?", choices=("up", "scenario", "down"), default="up")
command = arguments.parse_args().command
if command == "down":
    down()
    sys.exit(0)
if command == "up":
    up()
elif not state.exists():
    sys.exit("The environment is not running. Start it with: python run.py")
code = scenario()
print("\nThe environment is still running. Run 'run.py scenario' to repeat, 'run.py down' to remove it.")
sys.exit(code)
