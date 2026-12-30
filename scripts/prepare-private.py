"""Install or verify the committed private inputs used by the Detectr worker."""

import argparse
import subprocess
import tempfile
from pathlib import Path

PARENT = Path(__file__).resolve().parents[2]
TARGET = PARENT / "detectr-inputs"
# Enrichr resolves the Commons parser relative to its own checkout.
PINS = {
    "enrichr": "01aba6ea8aa2b8ddbb629652b5abe560747f2bbf",
    "lo-next/lo-commons": "ac560d69c667fee9d9c0a12e1ef8eada38ffc1d0",
    "lo-next/promise": "4d01b358fcaa5339bc260559ef823fc5abfa9749",
}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()


def verify(root):
    for path, revision in PINS.items():
        repo = root / path
        if (
            repo.resolve(strict=True) != repo
            or not (repo / ".git").is_dir()
            or git(repo, "rev-parse", "HEAD") != revision
            or git(repo, "status", "--porcelain", "--ignored", "--untracked-files=all")
        ):
            raise ValueError(f"expected a clean checkout of {revision} at {repo}")


def source(path, from_siblings):
    if not from_siblings:
        return f"https://github.com/f1b0-gh/{Path(path).name}.git"
    repo = PARENT / path
    if (repo / ".jj").is_dir():
        return subprocess.check_output(
            ["jj", "--ignore-working-copy", "-R", repo, "git", "root"], text=True
        ).strip()
    return repo


def prepare(from_siblings):
    if TARGET.exists() or TARGET.is_symlink():
        verify(TARGET)
        return
    with tempfile.TemporaryDirectory(dir=PARENT, prefix=".detectr-inputs-") as tmp:
        stage = Path(tmp)
        for path, revision in PINS.items():
            repo = stage / path
            repo.mkdir(parents=True)
            git(repo, "init", "--quiet")
            git(
                repo,
                "fetch",
                "--quiet",
                "--no-tags",
                "--depth=1",
                source(path, from_siblings),
                revision,
            )
            git(repo, "checkout", "--quiet", "--detach", revision)
        verify(stage)
        if TARGET.exists() or TARGET.is_symlink():
            raise FileExistsError(TARGET)
        stage.rename(TARGET)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify without fetching")
    mode.add_argument(
        "--from-siblings", action="store_true", help="use local Git or Jujutsu objects"
    )
    args = parser.parse_args()
    try:
        if args.check:
            verify(TARGET)
        else:
            prepare(args.from_siblings)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"prepare-private: {error}\n")
    print(f"Verified private inputs at {TARGET}")


if __name__ == "__main__":
    main()
