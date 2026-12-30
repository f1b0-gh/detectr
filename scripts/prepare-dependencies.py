"""Prepare the pinned public RSigma tree for the crates.io Antalya client."""

import argparse
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/f1b0-gh/rsigma-antalya.git"
REVISION = "0eefa57d35a04a8565d7069f29c7472963c34155"


def check_registry_client(integration):
    # The runner and Detectr exchange typed client requests and receipts.
    # Check that they share a crates.io pin even in CI without the private inputs.
    def client(package):
        with (package / "Cargo.toml").open("rb") as manifest:
            return tomllib.load(manifest)["dependencies"]["antalya-rs"]

    direct = client(ROOT)
    runner = client(integration / "rsigma-antalya-runner")
    if direct != {**runner, "optional": True} or set(runner) != {
        "version",
        "features",
        "default-features",
    }:
        raise ValueError(
            "the runner must use Detectr's crates.io antalya-rs dependency"
        )


def prepare(source, upstream):
    local = ROOT / "local"
    if local.is_symlink():
        raise ValueError(f"linked dependency parent: {local}")
    local.mkdir(mode=0o700, exist_ok=True)
    target = local / "dependencies"
    if target.exists() or target.is_symlink():
        raise FileExistsError(
            f"preserving existing {target}, use a fresh checkout to prepare again"
        )

    # Stage beside the final path. A failed fetch or patch never
    # exposes a half-prepared set of path dependencies to Cargo.
    with tempfile.TemporaryDirectory(dir=local, prefix=".prepare-") as directory:
        stage = Path(directory)
        integration = stage / "rsigma-antalya"
        subprocess.run(["git", "init", "-q", integration], check=True)

        def git(*args):
            subprocess.run(["git", "-C", integration, *args], check=True)

        git("fetch", "--quiet", "--depth=1", "--no-tags", source, REVISION)
        git("checkout", "--quiet", "--detach", REVISION)
        command = [sys.executable, integration / "scripts/upstream.py", "prepare"]
        if upstream:
            command.extend(["--source", upstream])
        subprocess.run(command, check=True)

        git("apply", "--whitespace=error", ROOT / "scripts/rsigma-antalya-0.3.patch")
        check_registry_client(integration)
        if target.exists() or target.is_symlink():
            raise FileExistsError(target)
        stage.rename(target)
    print(f"Prepared {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="local rsigma-antalya Git checkout")
    parser.add_argument(
        "--upstream", type=Path, help="local timescale/rsigma Git checkout"
    )
    args = parser.parse_args()
    try:
        prepare(args.source.resolve() if args.source else REPOSITORY, args.upstream)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"prepare-dependencies: {error}\n")


if __name__ == "__main__":
    main()
