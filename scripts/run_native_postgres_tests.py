"""Optional isolated PostgreSQL 17 test path when Docker is unavailable.

Requires trusted, locally installed PostgreSQL 17 executables and Python API
test dependencies. Starts only a temporary loopback listener with generated
SCRAM credentials (never connects to a caller-provided DSN).
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def run(bin_dir: Path, share_dir: Path | None) -> int:
    import psycopg
    from psycopg.conninfo import make_conninfo

    # Import only after a trusted Python environment has been prepared.
    sys.path.insert(0, str(ROOT))
    from scripts import postgres_test_setup as fixture

    def binary(name: str) -> str:
        return str(bin_dir / name)

    version = subprocess.run([binary("postgres"), "--version"], check=True,
                             capture_output=True, text=True).stdout
    if not version.startswith("postgres (PostgreSQL) 17."):
        raise RuntimeError("Native fixture requires PostgreSQL 17.")

    # This standalone process must not inherit another deployment's PG service,
    # port, SSL configuration, etc. Only temporary generated values are used.
    for key in tuple(os.environ):
        if key.startswith("PG"):
            os.environ.pop(key)

    with tempfile.TemporaryDirectory(prefix="aegis-native17-") as tmp:
        root = Path(tmp)
        data = root / "data"
        pwfile = root / "pw"
        admin_password = secrets.token_urlsafe(32)
        pwfile.write_text(admin_password + "\n", encoding="utf-8")
        pwfile.chmod(0o600)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        def command(*args: str) -> None:
            # Logs stay private; no generated password is ever printed.
            subprocess.run([binary(args[0]), *args[1:]], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        args = ["initdb", "-D", str(data), "-U", "postgres", "--no-locale",
                "-E", "UTF8", "--auth-local=scram-sha-256",
                "--auth-host=scram-sha-256", "--pwfile", str(pwfile)]
        if share_dir is not None:
            args.extend(["-L", str(share_dir)])
        command(*args)
        pwfile.unlink()
        with (data / "postgresql.conf").open("a", encoding="utf-8") as config:
            config.write(
                f"\nlisten_addresses = '127.0.0.1'\nport = {port}\n"
                "unix_socket_directories = ''\n"
            )
        os.environ.update(
            PGPORT=str(port),
            AEGIS_TEST_INTEGRATION="1",
            AEGIS_TEST_ADMIN_PASSWORD=admin_password,
            AEGIS_TEST_RUNTIME_PASSWORD=secrets.token_urlsafe(32),
        )
        fixture.DB_HOST = "127.0.0.1"

        def control(action: str, *options: str) -> None:
            command("pg_ctl", "-D", str(data), "-w", "-t", "30", action, *options)

        def postmaster_start():
            with psycopg.connect(fixture.fixture_dsn(admin=True)) as conn:
                return conn.execute("SELECT extract(epoch FROM pg_postmaster_start_time())").fetchone()[0]

        try:
            control("start", "-l", str(root / "server.log"))
            dsn = make_conninfo(host="127.0.0.1", port=port, dbname="postgres",
                                user="postgres", password=admin_password, connect_timeout=5)
            with psycopg.connect(dsn, autocommit=True) as conn:
                conn.execute("CREATE DATABASE aegis_test")
            fixture.setup()
            before = postmaster_start()
            control("restart", "-m", "fast", "-l", str(root / "server.log"))
            if postmaster_start() <= before:
                raise RuntimeError("Physical PostgreSQL process restart was not observed.")
            os.environ["AEGIS_TEST_POSTMASTER_BEFORE"] = str(before)
            print(version.strip(), flush=True)
            print("Native isolated loopback fixture; physical database restart confirmed.", flush=True)
            suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_*postgres.py")
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            return 0 if result.wasSuccessful() else 1
        finally:
            # Only our uniquely named temporary data directory can be stopped.
            if (data / "postmaster.pid").exists():
                control("stop", "-m", "fast")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path, help="Trusted PostgreSQL 17 bin directory")
    parser.add_argument("--share-dir", type=Path, help="Optional matching PostgreSQL share directory")
    args = parser.parse_args()
    try:
        return run(args.bin_dir.resolve(), args.share_dir.resolve() if args.share_dir else None)
    except Exception:
        print("Native PostgreSQL fixture failed; no integration pass claimed.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
