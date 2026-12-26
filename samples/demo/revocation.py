"""Measure how fast a Keycloak logout reaches three API replicas, and what outages do.

Needs the same tools as run.py (.NET SDK, Docker Compose v2, OpenSSL, NuGet.org). Usage:

    python samples/demo/revocation.py [PACKAGE_DIRECTORY] [--trials N] [--results DIRECTORY]

Without a package directory the packages are built from this checkout. Everything is disposable: a private CA,
a development Keycloak realm with synthetic users, a Redis with a generated password. Docker exposes no ports.
"""
import argparse
import json
import os
import re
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


# What each profile is allowed to claim. A supported profile must finish every trial without a failure.
# An experimental profile must finish every trial too, but its failures are reported, not hidden.
TIERS = {"single": "supported", "all-sid": "experimental", "all-by-session": "experimental", "all-subject": "supported"}
OUTAGE_FILES = ("outage-prepare", "outage-redis-down", "outage-redis-recovery", "outage-prepare-crash",
                "outage-redis-crash", "outage-redis-aof-start", "outage-prepare-aof", "outage-redis-aof-crash",
                "outage-receiver-prepare", "outage-receiver-down", "outage-receiver-restarted")


def verify(out, trials):
    """Checks that every expected result exists and is complete. Returns False when the run proves nothing."""
    ok = True
    status = {}
    for profile, tier in TIERS.items():
        path = out / f"results-{profile}.json"
        try:
            summary = json.loads(path.read_text())["summary"]["summary"]
            done, bad = int(summary["Trials"]), int(summary["Failed"])
        except (OSError, ValueError, KeyError, TypeError):
            status[profile] = dict(tier=tier, result="MISSING", trials=0, failed=0)
            ok = False
            continue
        if done != trials:
            result = "INCOMPLETE"
            ok = False
        elif bad == 0:
            result = "PASSED"
        elif tier == "supported":
            result = "FAILED"
            ok = False
        else:
            result = "FAILED (experimental, not supported)"
        status[profile] = dict(tier=tier, result=result, trials=done, failed=bad)
    missing = [name for name in OUTAGE_FILES if not (out / f"{name}.json").exists()]
    if missing:
        ok = False
    status["outages"] = dict(missing=missing)
    (out / "status.json").write_text(json.dumps(status, indent=2))
    for profile, row in status.items():
        print("STATUS", profile, row)
    return ok


def correlate(out, log_text):
    """For every session that stayed valid, say whether the receiver ever logged the logout for it."""
    stored = set(re.findall(r"Session reference ([0-9a-f]{8})", log_text))
    for profile in TIERS:
        try:
            trials = json.loads((out / f"results-{profile}.json").read_text())["trials"]
        except (OSError, ValueError, KeyError):
            continue
        rows = []
        for trial in trials:
            for token in trial.get("Tokens", []):
                if any(m is None for m in token["RevokedMs"]):
                    rows.append(dict(trial=trial["N"], token=token["Name"], listIndex=token["ListIndex"],
                                     sessionRef=token["SessionRef"], receiverStoredIt=token["SessionRef"] in stored))
        summary = dict(missed=len(rows), receiverStoredIt=sum(r["receiverStoredIt"] for r in rows),
                       receiverNeverSawIt=sum(not r["receiverStoredIt"] for r in rows),
                       missedAtListIndex={str(i): sum(r["listIndex"] == i for r in rows) for i in (0, 1)})
        (out / f"correlation-{profile}.json").write_text(json.dumps(dict(summary=summary, rows=rows), indent=2))
        print("CORRELATION", profile, summary)


def enable_aof(root):
    with open(root / "cache/redis.conf", "a") as conf:
        conf.write("appendonly yes\nappendfsync always\n")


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
    program.write_text("using Sentinel.AspNetCore.Endpoints;\n" +
                       text.replace("app.Run();", "app.MapSentinelBackchannelLogout();\napp.Run();"))
    run("dotnet", "publish", "DemoApi", "-c", "Release", "-o", "published")
    probe = root / "Probe"
    probe.mkdir()
    shutil.copy(root / "DemoApi/DemoApi.csproj", probe / "Probe.csproj")
    shutil.copy(here / "Revocation.cs", probe)
    shutil.copy(here.parent / "DpopClient/DpopGet.cs", probe)
    run("dotnet", "publish", "Probe", "-c", "Release", "-o", "probe")
    (root / "api").mkdir()  # settings.json for all replicas; each replica has its own certificate folder
    provision(root, run, openssl, hosts=("issuer", "api1", "api2", "api3", "cache"), revocation=True)
    shutil.copy(root / "api/settings.json", root / "published/appsettings.json")
    out = root / "out"
    out.mkdir()
    out.chmod(0o777)
    shutil.copy(here / "compose.revocation.yaml", root / "compose.yaml")
    compose = ["docker", "compose", "-p", "rev" + secrets.token_hex(6)]

    def client(*mode):
        run(*compose, "run", "--rm", "--no-deps", "client", "dotnet", "/app/Probe.dll", *mode, timeout=2400)

    failed = False
    try:
        run(*compose, "up", "-d", "api1", "api2", "api3", "issuer")
        # single: the admin ends one session by id. all-sid: the admin logs the user out everywhere and Keycloak sends
        # session-specific tokens. all-subject: the same, with tokens that name only the user. Failed trials stay in
        # the results of every profile. The exit code follows single and all-subject. all-sid is reported as a finding.
        for profile in TIERS:
            try:
                client("trials", str(options.trials), profile)
            except subprocess.CalledProcessError:
                if TIERS[profile] == "experimental":
                    print(f"Profile {profile} is experimental and had failed trials. See results-{profile}.json.")
                else:
                    failed = True
        # Outages. These record what happens; they do not assert that it is good.
        for step in (
            lambda: client("prepare"),
            lambda: run(*compose, "stop", "cache"),
            lambda: client("probe", "redis-down"),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery"),
            # A hard kill: no graceful shutdown, so Redis cannot write a final snapshot first.
            lambda: client("prepare", "prepare-crash"),
            lambda: run(*compose, "kill", "cache"),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery", "redis-crash"),
            # The same kill with the append-only file on and written on every command.
            lambda: run(*compose, "stop", "cache"),
            lambda: enable_aof(root),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery", "redis-aof-start"),
            lambda: client("prepare", "prepare-aof"),
            lambda: run(*compose, "kill", "cache"),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery", "redis-aof-crash"),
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
        failed = not verify(out, options.trials) or failed
    finally:
        subprocess.run([*compose, "logs", "--no-color", "issuer", "api1"], cwd=root, env=env, check=False,
                       stdout=open(root / "out/containers.log", "w"), stderr=subprocess.STDOUT)
        # The artifact is not always reachable, so show what matters for a missed logout in the job log too.
        keep = ("logout", "backchannel", "back-channel", "revocation", "blacklist", "warn", "fail", "error")
        shown = [line.rstrip() for line in (root / "out/containers.log").read_text(errors="replace").splitlines()
                 if any(word in line.lower() for word in keep) and not line.lstrip().startswith(("at ", "..."))
                 and "Authorization failed" not in line and "Request starting" not in line
                 and "Executing endpoint" not in line and "Executed endpoint" not in line]
        text = (root / "out/containers.log").read_text(errors="replace")
        print("--- delivery counts for the whole run ---")
        print("Keycloak sent logout requests (debug lines):", text.count("backchannel logout to: browser"))
        print("api1 answered requests:", text.count("Request finished HTTP/1.1 POST https://api1:8443/v1/auth/backchannel-logout"))
        print("api1 stored a revocation:", text.count("Session blacklisted via backchannel logout"),
              "and for the whole user:", text.count("All tokens of the subject revoked"))
        print("api1 rejected a token:", text.count("Invalid backchannel logout token received"))
        correlate(out, text)
        print("--- issuer and api1 lines about logout ---")
        print("\n".join(line[:300] for line in shown[:600]))
        run(*compose, "down", "-v", "--timeout", "5")
        results.mkdir(parents=True, exist_ok=True)
        for item in out.iterdir():
            if item.name != "state.json":  # keeps session tokens out of the published results
                shutil.copy(item, results / item.name)
    raise SystemExit(1 if failed else 0)
