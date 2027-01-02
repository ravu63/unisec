"""Runs external scanners. Never through a shell; always with a time limit."""
import contextlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

from . import targets
from .schema import CheckSkipped

# Scanners must not inherit database, AI or cloud credentials.
SECRET_ENV = ("DATABASE_URL", "CELERY_", "OPENAI_", "AWS_", "NVD_", "POSTGRES_", "UNISEC_WEBHOOK", "UNISEC_SMTP", "UNISEC_MAIL")


os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"  # Windows: never start a program that lies in the current folder, which may be a stranger's


def available(name: str) -> str | None:
    return shutil.which(name)


def limited(command: list[str], timeout: int, **kw) -> subprocess.CompletedProcess:
    """Output goes to files: on Windows, helpers of a program stopped at its time limit keep a pipe open, and Python waits for them without an end."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.run(command, stdout=out, stderr=err, stdin=subprocess.DEVNULL, check=False, timeout=timeout, **kw)
        for f in (out, err):
            f.seek(0)
        return subprocess.CompletedProcess(command, p.returncode, *(f.read().decode("utf-8", "replace").replace("\r\n", "\n") for f in (out, err)))


def run(name: str, *args: str, ok: tuple[int, ...] = (0, 1), nothing: int | None = None, timeout: int = 900) -> str:
    """ok: exit codes of a normal run. nothing: exit code for "no files I understand"."""
    exe = available(name)
    if not exe:
        raise CheckSkipped(f"{name} is not installed")
    env = {k: v for k, v in os.environ.items() if not k.startswith(SECRET_ENV)} | {"PYTHONUTF8": "1"}
    with tempfile.TemporaryDirectory() as cwd:  # not the scanned directory: tools load config files from there
        p = limited([exe, *args], timeout, cwd=cwd, env=env)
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
def checkout(target: str, history: bool = False) -> Iterator[Path]:
    """A directory to scan: the path itself, or a temporary clone of a git URL (its latest commit, or everything)."""
    if not targets.is_git_url(target):
        yield targets.check_path(target, local=True)
        return
    targets.web_url(target)
    # ignore_cleanup_errors: git marks its object files read-only, which Windows refuses to delete
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        env = {k: v for k, v in os.environ.items() if not k.startswith(SECRET_ENV)}
        env |= {"GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https", "GIT_LFS_SKIP_SMUDGE": "1"}
        # a repository too large to download whole is still scanned, without its history
        for depth in ([[]] if history else []) + [["--depth", "1"]]:
            dest, problem = Path(d) / f"repo{len(depth)}", "took too long"
            with contextlib.suppress(subprocess.TimeoutExpired):
                p = limited(
                    ["git", "-c", "http.followRedirects=false", "-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "core.autocrlf=false", "-c", "credential.helper=",
                     "clone", "--quiet", *depth, "--no-recurse-submodules", "--", target, str(dest)], 300, env=env)
                if not p.returncode:
                    break
                problem = p.stderr.strip()[-300:]
            shutil.rmtree(dest, ignore_errors=True)
        else:
            raise targets.TargetError(f"git clone failed: {problem}")
        yield dest


PROTOCOL = "https"


@contextlib.contextmanager
def git_files(url: str, choose: Callable[[dict[str, str]], list[str]]) -> Iterator[tuple[str, dict[str, str], Callable[[str], str]]]:
    """(commit or tag, path -> fingerprint, function that gets the text of a fingerprint) of a repository, without downloading its files.

    choose: receives the tags, and returns commits and tags to try. The first is empty if none of them exists.
    """
    targets.web_url(url)
    env = {k: v for k, v in os.environ.items() if not k.startswith((*SECRET_ENV, "GIT_"))}
    env |= {"GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": PROTOCOL, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        def git(*args: str, timeout: int = 180) -> subprocess.CompletedProcess:
            try:
                return limited(["git", "-C", d, "-c", "credential.helper=", *args], timeout, env=env)
            except subprocess.TimeoutExpired as e:
                raise RuntimeError("the source took too long") from e

        def must(*args: str) -> str:
            p = git(*args)
            if p.returncode:
                raise RuntimeError(f"the source could not be read: {p.stderr.strip()[-200:]}")
            return p.stdout
        must("init", "--quiet", "--bare", "--template=", d)
        for key, value in (("remote.origin.url", url), ("remote.origin.promisor", "true"), ("remote.origin.partialclonefilter", "blob:none"), ("extensions.partialclone", "origin"), ("core.repositoryformatversion", "1")):
            must("config", key, value)
        tags = {name: commit for commit, _, name in (x.partition("\t") for x in must("ls-remote", "--tags", "origin").splitlines())}
        for ref in choose(tags):
            p = git("fetch", "--quiet", "--depth", "1", "--filter=blob:none", "--no-tags", "origin", ref)
            if not p.returncode:
                listed = (x.partition("\t") for x in must("ls-tree", "-r", "-z", "FETCH_HEAD").split("\0") if x)
                yield ref, {path: what.split(" ")[2] for what, _, path in listed}, lambda blob: must("cat-file", "blob", blob)
                return
            if not re.search(r"not our ref|couldn't find remote ref|unadvertised", p.stderr):
                raise RuntimeError(f"the source could not be read: {p.stderr.strip()[-200:]}")
        yield "", {}, must


@contextlib.contextmanager
def borrowed(root: Path) -> Iterator[tuple[str, dict]]:
    """(git directory, environment) of an empty repository of ours that borrows the objects of the one in root.

    Git runs programs named in a repository's own configuration, and refuses repositories of other users. Here it
    sees neither.
    """
    git = root / ".git"
    if git.is_symlink() or not git.is_dir():
        raise CheckSkipped("not the top directory of a Git repository")
    if (git / "shallow").exists():
        raise CheckSkipped("only the latest commit was downloaded")
    env = {k: v for k, v in os.environ.items() if not k.startswith((*SECRET_ENV, "GIT_"))}
    env |= {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
    kind = "sha256" if any(len(t) == 64 for t in _tips(git)) else "sha1"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        subprocess.run(["git", "init", "--quiet", "--bare", "--template=", f"--object-format={kind}", d], check=True,
                       capture_output=True, timeout=60, env=env, stdin=subprocess.DEVNULL)
        Path(d, "objects", "info").mkdir(exist_ok=True)
        Path(d, "objects", "info", "alternates").write_text((git / "objects").resolve().as_posix() + "\n", "utf-8", newline="\n")
        yield d, env


def _tips(git: Path) -> set[str]:
    refs = [p for p in (git / "refs").rglob("*") if p.is_file()] + [git / "HEAD", git / "packed-refs"]
    tips = {m for p in refs if p.is_file()
            for m in re.findall(r"^(?:[0-9a-f]{64}|[0-9a-f]{40})\b", p.read_text("utf-8", "replace"), re.MULTILINE)}
    if not tips:
        raise CheckSkipped("the Git repository has no commits")
    return tips


def merge_base(root: Path, base: str) -> tuple[str, str]:
    """(commit where this work left base, current commit)"""
    def git(*args):
        # reading references runs no programs; safe.directory: the files may belong to another user, as in a container
        p = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(root), *args], capture_output=True, text=True,
                           check=False, timeout=60, stdin=subprocess.DEVNULL)
        if p.returncode:
            raise targets.TargetError(f"Cannot compare with {base}: {p.stderr.strip()[-200:] or 'no common commit'}. "
                                      "The whole history is needed (fetch-depth: 0 in GitHub Actions)")
        return p.stdout.strip()
    head = git("rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD^{commit}")
    return git("merge-base", git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{base}^{{commit}}"), head), head


@contextlib.contextmanager
def tree(root: Path, commit: str) -> Iterator[Path]:
    """The files of a commit in a temporary directory."""
    with borrowed(root) as (d, env), tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as out:
        for args in (["read-tree", commit], ["checkout-index", "--all", "--force"]):
            subprocess.run(["git", "--git-dir", d, "--work-tree", out, "-c", "core.symlinks=false", "-c", "core.bare=false", *args],
                           check=True, capture_output=True, timeout=300, env=env, cwd=out, stdin=subprocess.DEVNULL)
        yield Path(out).resolve()


def git_log(root: Path, tips: set[str] | None = None, timeout: int = 900) -> Iterator[str]:
    """Every change up to the given commits, or of every branch, newest first: "commit <id> <date>" lines followed by
    diffs without context."""
    with borrowed(root) as (d, env), tempfile.TemporaryFile("w+", encoding="utf-8") as err:
        tips = tips or _tips(root / ".git")
        p = subprocess.Popen(  # files above 1 MB count as binary, like in files()
            ["git", "--git-dir", d, "-c", "core.quotePath=false", "-c", f"core.bigFileThreshold={MAX_FILE}", "log", "--stdin",
             "-p", "-U1", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--diff-filter=AM",
             "--format=commit %h %as"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True, encoding="utf-8", errors="replace", env=env)
        timer = threading.Timer(timeout, p.kill)
        timer.start()
        try:
            p.stdin.write("\n".join(sorted(tips)) + "\n")
            p.stdin.close()
            for line in p.stdout:
                yield line.rstrip("\r\n")
            if p.wait():
                err.seek(0)
                raise RuntimeError(f"git log stopped with {p.returncode}: {err.read().strip()[-300:] or 'time limit'}")
        finally:
            timer.cancel()
            p.kill()
            p.wait()
            p.stdout.close()


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor", ".next",
             ".terraform", "target"}
MAX_FILE = 1_000_000


def files(root: Path, most: int = MAX_FILE) -> Iterator[tuple[str, str]]:
    """(relative posix path, text) of every readable text file. Symlinks are skipped: they can leave the root."""
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(base, d)))
        for n in sorted(names):
            p = Path(base, n)
            try:
                if p.is_symlink() or not p.is_file() or p.stat().st_size > most:
                    continue
                raw = p.read_bytes()
            except OSError:
                continue
            if b"\0" not in raw:
                yield p.relative_to(root).as_posix(), raw.decode("utf-8", "replace")
