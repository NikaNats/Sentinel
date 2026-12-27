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
arguments.add_argument("--crashes", type=int, default=20, help="hard Redis kills with the append-only file")
arguments.add_argument("--results", default="revocation-results")
options = arguments.parse_args()
results = Path(options.results).resolve()


def run(*args, timeout=900):
    subprocess.run(args, cwd=root, env=env, timeout=timeout, check=True)


# What each profile is allowed to claim. A supported profile must finish every trial without a failure.
# An experimental profile must finish every trial too, but its failures are reported, not hidden.
TIERS = {"single": "supported", "all-sid": "experimental", "all-by-session": "supported", "all-subject": "supported"}
CRASHES = options.crashes
OUTAGE_FILES = ("outage-prepare", "outage-redis-down", "outage-redis-recovery", "outage-prepare-crash",
                "outage-redis-crash", "outage-redis-aof-start", "outage-live-prepare",
                "outage-receiver-one-down", "outage-receiver-one-down-return", "outage-receiver-all-down",
                "outage-receiver-all-down-return", "outage-receiver-all-down-recovery", "outage-prepare-empty",
                "outage-empty-store-return", "outage-empty-store-recovery"
                ) + tuple(f"outage-aof-crash-{n}" for n in range(1, CRASHES + 1))


def check_outages(out):
    """The recovery claims that the docs make. Returns (rows, ok). Observations without a claim are not checked."""
    def load(name):
        try:
            return json.loads((out / f"outage-{name}.json").read_text())
        except (OSError, ValueError):
            return {}
    rows, ok = {}, True
    crashes = [load(f"aof-crash-{n}") for n in range(1, CRASHES + 1)]
    kept = sum(bool(c.get("AliceStillRevoked")) for c in crashes)
    ready = sorted(c["BobAcceptedAgainAfterMs"] for c in crashes if c.get("BobAcceptedAgainAfterMs") is not None)
    rows["redisKillWithAppendOnlyFile"] = dict(kills=len(crashes), revocationKept=kept,
        trafficReadyMsMedian=ready[len(ready) // 2] if ready else None, trafficReadyMsMax=ready[-1] if ready else None)
    ok = ok and kept == CRASHES
    one = load("receiver-one-down")
    back = load("receiver-one-down-return")
    rows["oneReceiverDown"] = dict(revokedOnReplicasUp=one.get("RevokedOnReplicasThatWereUp"),
        otherUserServed=one.get("BobOnReplicasThatWereUp"), returnedReplicaRefusesRevoked=back.get("AliceOldTokenStillRevoked"),
        returnedReadyAfterMs=back.get("ReadyAfterMs"))
    ok = ok and one.get("RevokedOnReplicasThatWereUp") is True and all(x == 200 for x in one.get("BobOnReplicasThatWereUp", [0])) \
        and back.get("AliceOldTokenStillRevoked") is True
    lost = load("receiver-all-down-return")
    fix = load("receiver-all-down-recovery")
    rows["allReceiversDown"] = dict(oldTokenStillAcceptedAfterReturn=lost.get("AliceOldTokenStillRevoked") is False,
        operatorRevokedOldToken=fix.get("OldTokenRevoked"), otherUserServed=fix.get("OtherUserServed"),
        laterLoginServed=fix.get("LaterLoginServed"))
    ok = ok and fix.get("OldTokenRevoked") is True and fix.get("OtherUserServed") is True and fix.get("LaterLoginServed") is True
    empty = load("empty-store-return")
    fix = load("empty-store-recovery")
    rows["redisReturnsEmpty"] = dict(oldTokenAcceptedAgain=empty.get("AliceOldTokenStillRevoked") is False,
        operatorRevokedOldToken=fix.get("OldTokenRevoked"), otherUserServed=fix.get("OtherUserServed"),
        laterLoginServed=fix.get("LaterLoginServed"))
    ok = ok and fix.get("OldTokenRevoked") is True and fix.get("OtherUserServed") is True and fix.get("LaterLoginServed") is True
    return rows, ok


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
    rows, outages_ok = check_outages(out)
    ok = ok and outages_ok
    status["outages"] = dict(missing=missing, checks=rows, claimsHold=outages_ok)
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
    # The operator endpoint is demo-only and open inside this disposable network. It stands for the tool that an
    # operator writes around ISubjectRevocationStore to revoke a user after a logout was lost.
    operator = """app.MapSentinelBackchannelLogout();
app.MapPost("/demo/operator/revoke", async (string sub, long before,
    Sentinel.Security.Abstractions.Session.ISubjectRevocationStore store) =>
{
    await store.RevokeTokensIssuedBeforeAsync(sub, DateTimeOffset.FromUnixTimeSeconds(before), DateTimeOffset.UtcNow.AddHours(8));
    return Results.NoContent();
}).AllowAnonymous();
app.Run();"""
    program.write_text("using Sentinel.AspNetCore.Endpoints;\n" + text.replace("app.Run();", operator))
    run("dotnet", "publish", "DemoApi", "-c", "Release", "-o", "published")
    probe = root / "Probe"
    probe.mkdir()
    shutil.copy(root / "DemoApi/DemoApi.csproj", probe / "Probe.csproj")
    shutil.copy(here / "Revocation.cs", probe)
    shutil.copy(here.parent / "DpopClient/DpopGet.cs", probe)
    run("dotnet", "publish", "Probe", "-c", "Release", "-o", "probe")
    (root / "api").mkdir()  # settings.json for all replicas; each replica has its own certificate folder
    provision(root, run, openssl, hosts=("issuer", "api1", "api2", "api3", "cache", "logout"), revocation=True, logout_host="logout")
    shutil.copy(root / "api/settings.json", root / "published/appsettings.json")
    out = root / "out"
    out.mkdir()
    out.chmod(0o777)
    # One address for Keycloak's logout delivery. A replica that does not answer is skipped for a few seconds.
    (root / "logout/nginx.conf").write_text("""events {}
http {
  upstream receivers {
    server api1:8443 max_fails=1 fail_timeout=3s;
    server api2:8443 max_fails=1 fail_timeout=3s;
    server api3:8443 max_fails=1 fail_timeout=3s;
  }
  server {
    listen 8443 ssl;
    ssl_certificate /gw/cert.pem;
    ssl_certificate_key /gw/key.pem;
    location / {
      proxy_pass https://receivers;
      proxy_ssl_verify off;  # disposable internal network; the replicas present the demo CA's certificates
      proxy_connect_timeout 2s;
      proxy_next_upstream error timeout http_502 http_503 http_504;
    }
  }
}
""")
    shutil.copy(here / "compose.revocation.yaml", root / "compose.yaml")
    compose = ["docker", "compose", "-p", "rev" + secrets.token_hex(6)]

    def client(*mode):
        run(*compose, "run", "--rm", "--no-deps", "client", "dotnet", "/app/Probe.dll", *mode, timeout=2400)

    failed = False
    try:
        run(*compose, "up", "-d", "api1", "api2", "api3", "logout", "issuer")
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
        # Outages. These record what happens; they do not assert that it is good, except where noted in verify().
        crashes = options.crashes
        steps = [
            # Redis stopped cleanly and started again.
            lambda: client("prepare", "prepare"),
            lambda: run(*compose, "stop", "cache"),
            lambda: client("probe", "redis-down"),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery", "redis-recovery"),
            # A hard kill with the default snapshot-only settings.
            lambda: client("prepare", "prepare-crash"),
            lambda: run(*compose, "kill", "cache"),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery", "redis-crash"),
            # The supported Redis setting: append-only file, written on every command.
            lambda: run(*compose, "stop", "cache"),
            lambda: enable_aof(root),
            lambda: run(*compose, "start", "cache"),
            lambda: client("poll-recovery", "redis-aof-start"),
        ]
        for n in range(1, crashes + 1):
            steps += [
                lambda n=n: client("prepare", f"aof-crash-{n}-prepare"),
                lambda: run(*compose, "kill", "cache"),
                lambda: run(*compose, "start", "cache"),
                lambda n=n: client("poll-recovery", f"aof-crash-{n}"),
            ]
        steps += [
            # One receiver down. Keycloak delivers to the shared address, which skips the dead replica.
            lambda: client("live-prepare"),
            lambda: run(*compose, "stop", "api1"),
            lambda: client("logout-during", "receiver-one-down", "api2,api3"),
            lambda: run(*compose, "start", "api1"),
            lambda: client("after-return", "receiver-one-down-return"),
            # Every receiver down: the logout is lost. The operator recovers it.
            lambda: client("live-prepare"),
            lambda: run(*compose, "stop", "api1", "api2", "api3"),
            lambda: client("logout-during", "receiver-all-down"),
            lambda: run(*compose, "start", "api1", "api2", "api3"),
            lambda: client("after-return", "receiver-all-down-return"),
            lambda: client("operator-revoke", "receiver-all-down-recovery"),
            # Redis comes back empty: every revocation is gone until the operator replays it.
            lambda: client("prepare", "prepare-empty"),
            lambda: run(*compose, "rm", "--stop", "--force", "--volumes", "cache"),
            lambda: run(*compose, "up", "-d", "cache"),
            lambda: client("after-return", "empty-store-return"),
            lambda: client("operator-revoke", "empty-store-recovery"),
        ]
        for step in steps:
            try:
                step()
            except subprocess.CalledProcessError:
                failed = True
        failed = not verify(out, options.trials) or failed
    finally:
        subprocess.run([*compose, "logs", "--no-color", "issuer", "api1", "api2", "api3", "logout"], cwd=root, env=env, check=False,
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
        print("receivers answered requests:", len(re.findall(r"Request finished HTTP/1\.[01] POST \S*/v1/auth/backchannel-logout", text)))
        print("receivers stored a revocation:", text.count("Session blacklisted via backchannel logout"),
              "and for the whole user:", text.count("All tokens of the subject revoked"))
        print("receivers rejected a token:", text.count("Invalid backchannel logout token received"))
        print("Keycloak delivery failures logged:", len(re.findall(r"KC-SERVICES\d+.*(?:logout|Logout)", text)))
        print("--- signal for a lost logout: gateway answers 502 and Keycloak warnings about delivery ---")
        gateway = [l for l in text.splitlines() if l.startswith("logout-1") and re.search(r'" 50[0-9] ', l)]
        issuer_lines = [l for l in text.splitlines() if l.startswith("issuer-1") and
                        re.search(r"WARN|ERROR|KC-SERVICES", l) and re.search(r"logout|Logout|backchannel", l)]
        print("gateway 5xx answers:", len(gateway))
        print("\n".join(l[:300] for l in (gateway[:5] + issuer_lines[:15])))
        correlate(out, text)
        print("--- issuer and api1 lines about logout ---")
        print("\n".join(line[:300] for line in shown[:600]))
        run(*compose, "down", "-v", "--timeout", "5")
        results.mkdir(parents=True, exist_ok=True)
        for item in out.iterdir():
            if item.name != "state.json":  # keeps session tokens out of the published results
                shutil.copy(item, results / item.name)
    raise SystemExit(1 if failed else 0)
