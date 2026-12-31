"""Runs external scanners. Never through a shell; always with a time limit."""
import contextlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

from . import targets
from .schema import CheckSkipped

# Scanners must not inherit database, AI or cloud credentials.
SECRET_ENV = ("DATABASE_URL", "CELERY_", "OPENAI_", "AWS_", "NVD_", "POSTGRES_")


def available(name: str) -> str | None:
    return shutil.which(name)


def run(name: str, *args: str, ok: tuple[int, ...] = (0, 1), nothing: int | None = None, timeout: int = 900) -> str:
    """ok: exit codes of a normal run. nothing: exit code for "no files I understand"."""
    exe = available(name)
    if not exe:
        raise CheckSkipped(f"{name} is not installed")
    env = {k: v for k, v in os.environ.items() if not k.startswith(SECRET_ENV)} | {"PYTHONUTF8": "1"}
    with tempfile.TemporaryDirectory() as cwd:  # not the scanned directory: tools load config files from there
        p = subprocess.run([exe, *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                           check=False, timeout=timeout, cwd=cwd, env=env, stdin=subprocess.DEVNULL)
    if p.returncode == nothing and nothing is not None:
        raise CheckSkipped(f"{name} found nothing it can scan")
    # a crash can share exit code 1 with "findings"; silence must never count as a clean result
    if p.returncode not in ok or (p.returncode and not p.stdout.strip()):
        raise RuntimeError(f"{name} exited with {p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout


def run_json(name: str, *args: str, **kw):
    out = run(name, *args, **kw)
    if not out.strip():
        raise RuntimeError(f"{name} produced no output")
    return json.loads(out)


@contextlib.contextmanager
def checkout(target: str) -> Iterator[Path]:
    """A directory to scan: the path itself, or a temporary shallow clone of a git URL."""
    if not targets.is_git_url(target):
        yield targets.check_path(target, local=True)
        return
    targets.web_url(target)
    # ignore_cleanup_errors: git marks its object files read-only, which Windows refuses to delete
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        dest = Path(d) / "repo"
        env = {k: v for k, v in os.environ.items() if not k.startswith(SECRET_ENV)}
        env |= {"GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https", "GIT_LFS_SKIP_SMUDGE": "1"}
        p = subprocess.run(
            ["git", "-c", "http.followRedirects=false", "-c", "core.symlinks=false", "-c", "credential.helper=",
             "clone", "--quiet", "--depth", "1", "--no-recurse-submodules", "--", target, str(dest)],
            check=False, capture_output=True, text=True, timeout=300, env=env, stdin=subprocess.DEVNULL)
        if p.returncode:
            raise targets.TargetError(f"git clone failed: {p.stderr.strip()[-300:]}")
        yield dest


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor", ".next",
             ".terraform", "target"}
MAX_FILE = 1_000_000


def files(root: Path) -> Iterator[tuple[str, str]]:
    """(relative posix path, text) of every readable text file. Symlinks are skipped: they can leave the root."""
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(base, d)))
        for n in sorted(names):
            p = Path(base, n)
            try:
                if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_FILE:
                    continue
                raw = p.read_bytes()
            except OSError:
                continue
            if b"\0" not in raw:
                yield p.relative_to(root).as_posix(), raw.decode("utf-8", "replace")
