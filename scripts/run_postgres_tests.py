"""Run isolated PostgreSQL 17 integration tests using Docker Compose v2.

Invoke from any directory with python scripts/run_postgres_tests.py. Requires a
working Docker engine and Compose, and image/package access for the first build.
No permanent credentials or public database port are created.
"""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]


def run() -> int:
    env = os.environ.copy()
    # Passwords are disposable and used only on the private test network.
    env["AEGIS_TEST_ADMIN_PASSWORD"] = secrets.token_urlsafe(32)
    env["AEGIS_TEST_RUNTIME_PASSWORD"] = secrets.token_urlsafe(32)
    project = f"aegis-test-{uuid4().hex}"
    try:
        engine = subprocess.run(["docker", "compose", "version"], check=False)
    except FileNotFoundError:
        print("Docker CLI is unavailable; PostgreSQL integration tests were not run.", file=sys.stderr)
        return 2
    if engine.returncode:
        print("Docker Compose v2 is unavailable; PostgreSQL tests were not run.", file=sys.stderr)
        return 2

    # An empty env file prevents project-local .env configuration from affecting the fixture.
    # The unique project name scopes every created container, network and volume.
    with tempfile.TemporaryDirectory(prefix="aegis-compose-") as tmp:
        envfile = Path(tmp) / "empty.env"
        envfile.write_text("", encoding="utf-8")
        base = ["docker", "compose", "--project-directory", str(ROOT),
                "--env-file", str(envfile), "-p", project, "-f", str(ROOT / "compose.yaml")]

        def compose(*args: str, capture: bool = False) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [*base, *args], cwd=ROOT, env=env, check=True, text=True,
                capture_output=capture,
            )

        def wait_ready() -> None:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                probe = subprocess.run(
                    [*base, "exec", "-T", "db", "pg_isready", "-q", "-h", "127.0.0.1",
                     "-U", "postgres", "-d", "aegis_test"],
                    cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                if probe.returncode == 0:
                    return
                time.sleep(1)
            raise RuntimeError("PostgreSQL did not become ready within 90 seconds")

        def postmaster_start() -> str:
            # Socket connection is inside the private DB container. No password is printed.
            result = compose("exec", "-T", "db", "psql", "-X", "-U", "postgres",
                             "-d", "aegis_test", "-Atc",
                             "SELECT extract(epoch FROM pg_postmaster_start_time())", capture=True)
            value = result.stdout.strip()
            if not value or not value.replace(".", "", 1).isdigit():
                raise RuntimeError("Could not determine PostgreSQL postmaster start time")
            return value

        status = 0
        try:
            compose("build", "test")
            compose("up", "-d", "db")
            wait_ready()
            compose("run", "--rm", "--no-deps", "-T", "test", "python", "-m",
                    "scripts.postgres_test_setup")
            # P01 must prove physical process restart, rather than just reconnecting.
            before = postmaster_start()
            compose("restart", "-t", "15", "db")
            wait_ready()
            after = postmaster_start()
            if before == after:
                raise RuntimeError("P01: database process restart was not observed")
            compose("run", "--rm", "--no-deps", "-T", "-e", f"AEGIS_TEST_POSTMASTER_BEFORE={before}", "test")
        except KeyboardInterrupt:
            print("PostgreSQL test run interrupted.", file=sys.stderr)
            status = 130
        except (subprocess.CalledProcessError, RuntimeError) as exc:
            print(f"PostgreSQL test harness failed: {exc}", file=sys.stderr)
            status = 1
        finally:
            # This cleanup can affect only the randomly selected test project.
            try:
                compose("down", "--volumes", "--remove-orphans", "--rmi", "local")
            except subprocess.CalledProcessError:
                print(f"Test-project cleanup failed ({project}); remove only this project manually.",
                      file=sys.stderr)
                status = status or 1
        return status


if __name__ == "__main__":
    raise SystemExit(run())
