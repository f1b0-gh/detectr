"""Run a test command with the disposable server from the locked crates.io client."""

import json
import os
import subprocess
import sys
from pathlib import Path


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: python3 scripts/antalya-fixture.py COMMAND [ARG ...]")
    manifest = Path(__file__).resolve().parents[1] / "Cargo.toml"
    graph = json.loads(
        subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--locked",
                "--offline",
                "--format-version",
                "1",
                "--manifest-path",
                manifest,
            ]
        )
    )
    clients = [p for p in graph["packages"] if p["name"] == "antalya-rs"]
    if (
        len(clients) != 1
        or clients[0]["source"]
        != "registry+https://github.com/rust-lang/crates.io-index"
    ):
        raise SystemExit("expected one locked crates.io antalya-rs package")
    fixture = Path(clients[0]["manifest_path"]).parent / "scripts/fixture.py"
    os.execv(sys.executable, [sys.executable, "-B", str(fixture), *sys.argv[1:]])


if __name__ == "__main__":
    main()
