"""Restore real EF schemas into an isolated, empty PostgreSQL instance."""

from pathlib import Path
import subprocess
import time
import contextlib


def docker(*args, data=None):
    return subprocess.run(
        ["docker", *args], input=data, stdout=subprocess.PIPE, check=True, timeout=90
    ).stdout


@contextlib.contextmanager
def db():
    container = (
        docker(
            "run",
            "-d",
            "--network",
            "none",
            "--tmpfs",
            "/var/lib/postgresql/data",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            "postgres@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67",
        )
        .decode()
        .strip()
    )
    try:
        for _ in range(60):
            if (
                subprocess.call(
                    [
                        "docker",
                        "exec",
                        container,
                        "pg_isready",
                        "-q",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                    ]
                )
                == 0
            ):
                break
            time.sleep(1)
        else:
            raise TimeoutError()
        yield lambda *args, data=None: docker(
            "exec", "-i", "-u", "postgres", container, *args, data=data
        )
    finally:
        docker("rm", "-f", "-v", container)


tables = ["dpop_nonce_store", "jti_replay_cache", "session_blacklist"]


def sql(run, query):
    return run("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", data=query.encode())


def snapshot(run):
    return sql(
        run,
        'select * from "__EFMigrationsHistory" order by 1;'
        + "".join(f"select * from security_cache.{t} order by id;" for t in tables)
        + "select indexdef from pg_indexes where schemaname='security_cache' order by indexname;",
    )


with db() as run:
    for project in ["Infrastructure", "EntityFrameworkCore"]:
        sql(
            run,
            Path(f"artifacts/Sentinel.{project}.sql").read_text(encoding="utf-8-sig"),
        )
    for t in tables:
        nonce = "'test'," if t == tables[0] else ""
        sql(
            run,
            f"insert into security_cache.{t} select i::text,{nonce}now()+interval '1 hour',now() from generate_series(1,1000) i;",
        )
    expected = snapshot(run)
    if len(expected.splitlines()) < 3008:
        raise ValueError("missing rows or indexes")
    backup = run("pg_dump", "-Fc", "postgres")
    sql(run, "truncate security_cache.session_blacklist;")
    if snapshot(run) == expected:
        raise ValueError("control failed")
start = time.monotonic()
with db() as run:
    run("pg_restore", "-e", "-1", "-d", "postgres", data=backup)
    if snapshot(run) != expected:
        raise ValueError("restore mismatch")
    print(
        "Verified 3000 rows, 2 migration entries, 6 indexes on clean server in",
        time.monotonic() - start,
        "s",
    )
