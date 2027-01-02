"""Can this npm or PyPI package be trusted? Reads what would really be installed, and compares it with its public source.

Nothing is installed or run. The source is compared by the fingerprints of its files, so only those are downloaded.
"""
import base64
import bz2
import contextlib
import gzip
import hashlib
import lzma
import re
import sys
import tarfile
import tempfile
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlsplit

import httpx
from packaging.markers import Marker

from .. import intel, targets, tools
from ..schema import CheckPartial, CheckSkipped, Finding
from . import starts, trust
from .starts import SCRIPTS, as_map
from .trust import clean

MAX_DOWNLOAD = 150_000_000
MAX_UNPACKED = 800_000_000
MAX_FILES = 60_000
MAX_READS = 300  # files of the source, each of which is one more download
# The address of the source comes from the package, so it must not lead anywhere
HOSTS = {"github.com", "gitlab.com", "codeberg.org", "bitbucket.org"}
ON_INSTALL = ("preinstall", "install", "postinstall")
# written by the tools that build a package
MADE = re.compile(r"(?i)(?:^|/)(?:PKG-INFO|METADATA|RECORD|WHEEL|INSTALLER|entry_points\.txt|top_level\.txt|setup\.cfg|package\.json|_?_?version_?_?\.py)$|\.(?:egg|dist)-info/")
BUILT = re.compile(r"(?i)(?:^|/)(?:dist|build|lib|esm|cjs|es|umd|out|bundles?|_?generated|vendor|_vendor)/|\.(?:min|bundle|prod|development|production)\.\w+$|\.d\.[cm]?ts$|_pb2(?:_grpc)?\.pyi?$")
PROGRAM = SCRIPTS | {".pth", ".gyp", ".gypi"}
# Lines that run nothing: a directive, a comment that is complete on its line and closes no earlier one, and a name with a fixed value
JS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}
BANNER = re.compile(r"""\A(?:\ufeff?#![^\r\n\u2028\u2029]*)?(?:\s+|/\*.*?\*/|//[^\r\n\u2028\u2029]*|(["'])use [a-z]+\1;?)+""", re.DOTALL)
QUIET_JS = re.compile(r"""\s*(?:(["'])use [a-z]+\1;?|//(?!.*\*/).*|/\*(?:(?!\*/).)*\*/)\s*""")
QUIET_PY = re.compile(r"""\s*#(?!.*(?:coding[:=]|\"{3}|'{3})).*""")
FIXED = r"""(?:"[\w.+: -]*"|'[\w.+: -]*'|[\d.]++|None)"""
NAMED = re.compile(rf"""(?i)\s*(?:(?:export|const|let|var)\s+)*(?:["']?[\w$.]*(?:version|commit|date)_*(?:tuple|id|info)?_*["']?\s*[:=]\s*)+(?:{FIXED}|\((?:{FIXED}|[,\s])*\))\s*[;,]?\s*""")
# The same in other forms, such as .version("1.0.0") or VERSION: string = "1.0.0", and a line inside a longer comment
_TEXT = r"""(?:"(?:[^"\\{/|&;`$<>]|/(?!/))*+"|'(?:[^'\\{/|&;`$<>]|/(?!/))*+')"""  # no address and no command
STAMP = re.compile(r"""^(?:(?:export|const|var|let|public|static|final|readonly|private|string|str)\s+)*["']?[\w.$-]*?(?:version|Version|VERSION|commit|Commit|COMMIT|(?<![a-z])date|Date|(?<!UP)DATE)"""
                   r"""(?:_?(?:info|tuple|id|hash|sha|time|str|string|number))?_*["']?(?:\s*:\s*[\w.]+)?\s*[=:(]\s*(?:\w*version\w*\s*=\s*)?"""
                   rf"""(?:{_TEXT}|[\w.+-]*\d|None|null|undefined|true|false|[(\[](?:[\d\s,.]|{_TEXT})*[)\]])\)?[\s;,]*$""")
QUIET_SH = re.compile(r"""\s*#(?!!)[^"'`$\\]*""")  # a quote could end a text that began above
SITE = re.compile(r"^(?:sdist|(?:system-)?wheel)/(?:src/|[^/]+\.data/(?:pure|plat)lib/)?(?:site|user)customize\.py$")  # Python imports these two at every start
REMARK = re.compile(r"\s*\*(?!/)[^()`=]*")

# What delvewheel, the usual tool for it, adds to wheels for Windows. Word for word, so that nothing can hide in it
DELVEWHEEL = re.compile(r"""# start delvewheel patch\r?\ndef (_delvewheel_patch_[\d_]+)\(\):\r?\n    import os\r?\n    (?:if os\.path\.isdir\(libs_dir := os\.path\.abspath\(os\.path\.join\(os\.path\.dirname\(__file__\), (?:os\.pardir, )+'[\w.-]+'\)\)|libs_dir = os\.path\.abspath\(os\.path\.join\(os\.path\.dirname\(__file__\), (?:os\.pardir, )+'[\w.-]+'\)\)\r?\n    if os\.path\.isdir\(libs_dir)\):\r?\n"""
                        r"""        os\.add_dll_directory\(libs_dir\)\s+\1\(\)\r?\ndel \1\r?\n# end delvewheel patch""")


@dataclass
class Package:
    ecosystem: str  # as OSV writes it
    name: str
    version: str
    published: str = ""
    source: str = ""  # git address
    folder: str = ""  # of the package in the source
    commit: str = ""
    needs: dict[str, str] = field(default_factory=dict)  # other packages that come with it, and which version
    publisher: str = ""
    proof: bool = False  # npm can prove from which source it was built
    files: list[tuple[str, str, str]] = field(default_factory=list)  # (address, checksum as "sha512:<hex>", folder for it)
    left: list[str] = field(default_factory=list)  # what was not looked at, and why


def _ask(c: httpx.Client, url: str) -> dict:
    r = c.get(url)
    if r.status_code == 404:
        raise targets.TargetError("This package or version does not exist in the registry")
    r.raise_for_status()
    return as_map(r.json())


def git_address(x) -> str:
    """The public address of a repository, from the many ways to write it, or nothing."""
    x = str(as_map(x).get("url") or "") if isinstance(x, dict) else x if isinstance(x, str) else ""
    if m := re.fullmatch(r"(?:(github|gitlab|bitbucket):)?([\w.-]+/[\w.-]+)", x):
        x = f"https://{m[1] or 'github'}.{'org' if m[1] == 'bitbucket' else 'com'}/{m[2]}"
    x = re.sub(r"^(?:git\+)?(?:ssh|git|https?)://(?:[\w-]+@)?|^git@", "", x.strip()).replace(":", "/", 1)
    m = re.match(r"(?i)(?:www\.)?([a-z.]+)/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/?#].*)?$", x)
    return f"https://{m[1].lower()}/{m[2]}/{m[3]}" if m and m[1].lower() in HOSTS and m[2].lower() not in ("sponsors", "orgs", "users", "apps", "marketplace") else ""


def npm(c: httpx.Client, name: str, version: str) -> Package:
    d = _ask(c, f"https://registry.npmjs.org/{quote(name, safe='@')}")
    version = version or str(as_map(d.get("dist-tags")).get("latest") or "")
    v = as_map(as_map(d.get("versions")).get(version))
    dist = as_map(v.get("dist"))
    if not dist.get("tarball"):
        raise targets.TargetError("This package or version does not exist in the registry")
    algorithm, _, value = str(dist.get("integrity") or "").split(" ")[0].partition("-")
    checksum = f"{algorithm}:{base64.b64decode(value).hex()}" if algorithm == "sha512" else f"sha1:{dist.get('shasum')}"
    repository = v.get("repository") or d.get("repository")
    commit = str(v.get("gitHead") or "")
    return Package("npm", name, version, str(as_map(d.get("time")).get(version) or "")[:10], git_address(repository), str(as_map(repository).get("directory") or "").strip("./"),
                   commit if re.fullmatch(r"[0-9a-f]{40}", commit) else "", {str(k): str(x) for k, x in {**as_map(v.get("dependencies")), **as_map(v.get("optionalDependencies"))}.items()},
                   str(as_map(v.get("_npmUser")).get("name") or ""), bool(as_map(dist.get("attestations"))), [(str(dist["tarball"]), checksum, "")])


def _only_extra(need: str) -> bool:
    """Whether pip installs this only if somebody asks for an extra. Every other condition counts as true: the computer can be any."""
    _, found, marker = need.partition(";")
    try:
        marker = re.sub(r'\b(?!extra\b)\w+ (?:[<>=!~]+|in|not in) "[^"]*"|"[^"]*" (?:[<>=!~]+|in|not in) (?!extra\b)\w+', 'extra == ""', str(Marker(marker)))
        return bool(found) and not Marker(marker).evaluate({"extra": ""})
    except (ValueError, RecursionError):  # not understood: better one too many
        return False


def pypi(c: httpx.Client, name: str, version: str) -> Package:
    d = _ask(c, f"https://pypi.org/pypi/{quote(name, safe='')}/{f'{quote(version, safe="")}/' if version else ''}json")
    info, urls = as_map(d.get("info")), [as_map(u) for u in d.get("urls") or []]
    links = as_map(info.get("project_urls"))
    # "Source" says more than "Tracker", which can also lead to the right place
    ranked = sorted(links, key=lambda k: not re.search(r"(?i)source|repo|code|git", k))
    source = next((a for a in [*(git_address(links[k]) for k in ranked), git_address(info.get("home_page"))] if a), "")
    # one for every system and one for this system, which pip prefers. Python 2 last
    here = {"win32": "win_amd64", "darwin": "macosx"}.get(sys.platform, "manylinux.*x86_64")
    wheels = sorted((u for u in urls if u.get("packagetype") == "bdist_wheel"), key=lambda u: (bool(re.search(r"-(?:py2|cp2\d)-", str(u.get("filename")))), not re.search(here, str(u.get("filename")))))
    general = [u for u in wheels if str(u.get("filename")).endswith("-none-any.whl")]
    special = [u for u in wheels if u not in general]
    chosen = [(u, "sdist") for u in urls if u.get("packagetype") == "sdist"][:1] + [(u, "wheel") for u in general[:1]] + [(u, "system-wheel") for u in special[:1]]
    if not chosen:
        raise targets.TargetError("This version has no files that can be checked")
    p = Package("PyPI", str(info.get("name") or name), str(info.get("version") or version), str(chosen[0][0].get("upload_time") or "")[:10], source,
                needs={m[0]: str(r) for r in info.get("requires_dist") or [] if not _only_extra(str(r)) and (m := re.match(r"[\w.-]+", str(r)))},
                files=[(str(u.get("url")), f"sha256:{as_map(u.get('digests')).get('sha256')}", folder) for u, folder in chosen])
    if len(urls) > len(chosen):
        p.left.append(f"{len(urls) - len(chosen)} other files of this version. pip may choose one of them on your computer")
    return p


def _download(c: httpx.Client, url: str, checksum: str, to) -> None:
    if urlsplit(url).scheme != "https" or urlsplit(url).hostname not in ("registry.npmjs.org", "files.pythonhosted.org"):
        raise targets.TargetError("The registry names an unexpected download address")
    algorithm, _, expected = checksum.partition(":")
    h, size = hashlib.new(algorithm), 0
    with c.stream("GET", url) as r:
        r.raise_for_status()
        for part in r.iter_bytes():
            size += len(part)
            if size > MAX_DOWNLOAD:
                raise targets.TargetError(f"The package is larger than {MAX_DOWNLOAD // 10**6} MB")
            h.update(part)
            to.write(part)
    if h.hexdigest() != expected:
        raise targets.TargetError("The download does not have the checksum that the registry names")
    to.seek(0)


class _Header(tarfile.TarInfo):
    def _proc_member(self, archive):
        if self.type in b"xgXLK" and self.size > 1_000_000:  # tarfile would read all of it into memory
            raise CheckSkipped("an entry has an enormous header")
        return super()._proc_member(archive)


class _Limited:
    """The unpacked archive, up to the size limit. Remembers what was read last, because tarfile says nothing when it stops early."""

    def __init__(self, f):
        self.f, self.last, self.tell = f, b"", f.tell

    def _check(self, size: int) -> None:
        if size > MAX_UNPACKED:
            raise CheckSkipped("too large when unpacked")

    def seek(self, to: int) -> int:
        self._check(to)
        return self.f.seek(to)

    def read(self, n: int) -> bytes:
        self.last = self.f.read(n)
        self._check(self.tell())
        return self.last


def _members(f, zipped: bool, top: bool) -> Iterator[tuple[str, str, object]]:
    """(name without the top folder, name in the archive, open file, or nothing for a link or a device)"""
    short = lambda name: re.sub(r"^(?:\./)*[^/]*/", "", name) if top else name  # package/, or name-1.0/
    if zipped:
        with zipfile.ZipFile(f) as z:
            for m in z.infolist():
                if not m.is_dir():
                    with z.open(m) as x:
                        yield short(m.filename), m.filename, x
        return
    f.seek(0)
    packed = {b"\x1f\x8b": gzip.open, b"BZ": bz2.open, b"\xfd7": lzma.open}.get(f.read(2))
    f.seek(0)
    raw = _Limited(packed(f) if packed else f)
    with tarfile.open(fileobj=raw, mode="r:", tarinfo=_Header) as t:
        for m in t:
            if not m.isdir():
                yield short(m.name), m.name, t.extractfile(m) if m.isreg() else None
        while raw.last:  # npm reads on after an empty or damaged header, and into the next part of a gzip file
            if raw.last.strip(b"\0"):
                raise CheckSkipped("it goes on after its end")
            raw.read(1_000_000)


ODD = re.compile(r"(?i)[\x00-\x1f:*?\"<>|\\]|[. ]$|^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)")


REST = "the rest of the archive ("


def unpack(f, to: Path, wheel: bool, left: list[str], zipped: bool = False) -> list[str]:
    """Writes the files below this folder and nowhere else. Returns what could not be written; an installer may be less careful."""
    blocked, seen, size = [], {}, 0
    try:
        for n, (name, whole, data) in enumerate(_members(f, zipped or wheel, not wheel)):
            parts = name.split("/")
            if n >= MAX_FILES:
                raise CheckSkipped("more files than can be checked")
            # the last one wins if a name comes twice, as with npm. Names that differ only in capitals are one file on Windows,
            # and names that differ only in the top folder are two files for some installers
            if data is None or any(p in ("", ".", "..", ".git") or ODD.search(p) for p in parts) or len(name) > 400 or seen.setdefault(name.lower(), whole) != whole:
                blocked.append(name + " (link)" * (data is None))
                continue
            there = to.joinpath(*parts)
            try:
                there.parent.mkdir(parents=True, exist_ok=True)
                out = open(there, "wb")  # noqa: SIM115 - closed below
            except OSError:  # such as a/b after a file a
                blocked.append(name)
                continue
            with out:
                while part := data.read(1_000_000):
                    size += len(part)
                    if size > MAX_UNPACKED:
                        raise CheckSkipped("too large when unpacked")
                    out.write(part)
    except (CheckSkipped, OSError, EOFError, ValueError, RuntimeError, NotImplementedError, tarfile.TarError, zipfile.BadZipFile, zlib.error, lzma.LZMAError) as e:
        blocked.append(f"{REST}{str(e)[:80]})")
    left += [f"{b} (not unpacked)" for b in blocked]
    return blocked


def _unseen(blocked: list[str]) -> str:
    """Something that could run was not unpacked. The target of a link is read under its own name."""
    return next((b for b in blocked if REST in b or PurePosixPath(b).suffix.lower() in PROGRAM or starts.MATTERS.search(re.sub(r"^(?:sdist|(?:system-)?wheel)/", "", b.removesuffix(" (link)")))), "")


def _tag(tags: dict[str, str], p: Package, plain: bool) -> str:
    """plain: also a tag without the name of the package, which can belong to another one of the same repository"""
    short = p.name.rpartition("/")[2]
    v = p.version
    own = (f"{p.name}@{v}", f"{short}@{v}", f"{short}-v{v}", f"{short}-{v}", f"{short}/v{v}", f"{short}/{v}", f"{short}_v{v}", f"{short}=={v}")
    for t in own + ((f"v{v}", v, f"release-{v}", f"release/{v}", f"v_{v}", f"rel_{v.replace('.', '_')}") if plain else ()):
        if f"refs/tags/{t}" in tags:
            return f"refs/tags/{t}"
    return ""


@contextlib.contextmanager
def opened(p: Package) -> Iterator[tuple[Package, Path, list[str]]]:
    """(package, folder with its files, what could not be unpacked)"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        blocked = []
        for url, checksum, folder in p.files:
            to = Path(d, "package", folder)
            to.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryFile() as f, intel.client() as c:
                for left in (2, 1, 0):  # large ones sometimes stop halfway
                    try:
                        _download(c, url, checksum, f)
                        break
                    except httpx.HTTPError as e:
                        if not left:
                            raise targets.TargetError(f"The package could not be downloaded: {type(e).__name__}. Try again later") from e
                        f.seek(0)
                        f.truncate()
                blocked += [f"{folder}/{b}".strip("/") for b in unpack(f, to, url.endswith(".whl"), p.left, p.ecosystem == "PyPI" and zipfile.is_zipfile(f))]
        yield p, Path(d, "package"), blocked


def find(target: str) -> Package:
    ecosystem, name, version = targets.package_name(target)
    try:
        with intel.client() as c:
            return (npm if ecosystem == "npm" else pypi)(c, name, version)
    except (httpx.HTTPError, ValueError, TypeError, AttributeError) as e:
        if isinstance(e, targets.TargetError):
            raise
        raise targets.TargetError(f"The registry did not answer as expected: {type(e).__name__}") from e


# --- the source -----------------------------------------------------------------------------------------------

def compare(p: Package, root: Path, found: list[Finding], started: set[str], plain: bool = True) -> list[Finding]:
    """What is in the package and not in its source. A difference is normal for built files, and worth a look for others."""
    if not p.source:
        return [_note("No public source is named", "The package names no source on GitHub, GitLab, Codeberg or Bitbucket, so nobody can compare it. That alone is no bad sign.", "")]
    # the tag first: the package itself names the commit, and a code host also serves the commits of copies under this address
    with tools.git_files(p.source, lambda tags: [x for x in (_tag(tags, p, plain), p.commit) if x]) as (ref, blobs, read):
        if not ref:
            return [_note("The source of this version was not found", "The source is public, but has no tag or commit for this version, so the package could not be compared with it.", p.source)]
        known, by_name, texts, unseen = set(blobs.values()), {}, {}, []
        for path in blobs:
            by_name.setdefault(path.rpartition("/")[2], []).append(path)

        def get(path: str) -> str | None:
            if blobs[path] not in texts:
                if len(texts) >= MAX_READS:
                    return None
                texts[blobs[path]] = read(blobs[path])
            return texts[blobs[path]]
        out, folder, theirs = _manifest(p, root, by_name, get, unseen)
        if plain and ref != p.commit and folder and theirs.get("version") != p.version and not str(theirs.get("version") or "0.0.0").startswith("0.0.0"):
            return compare(p, root, found, started, False)  # this tag is the release of another package
        same, changed, extra, made = 0, [], [], []
        for f in sorted(x for x in root.rglob("*") if x.is_file()):
            path = f.relative_to(root).as_posix()
            inside = re.sub(r"^(?:sdist|(?:system-)?wheel)/", "", path) if p.ecosystem == "PyPI" else path
            raw = f.read_bytes()
            if {_blob(raw), _blob(raw.replace(b"\r\n", b"\n"))} & known:
                same += 1
                continue
            exact = f"{p.folder if folder is None else folder}/{inside}".strip("/")
            there = [b for b in by_name.get(f.name, []) if b == exact or (not p.folder and f"/{b}".endswith(f"/{inside}"))]
            sure = exact in there and (folder is not None or len(there) == 1)
            there = sorted(there, key=lambda b: b.count("/"))[:5]  # shortcut: a deeper one is not compared, raise it if projects need that
            if MADE.search(inside) and not (there and f.suffix == ".py"):
                made.append(path)
            else:
                (changed if there else extra).append((path, [exact] if sure else there, sure and not BUILT.search(inside), raw))
        programs = [x for x in changed if not re.search(r"\.d\.[cm]?ts$", x[0]) and (PurePosixPath(x[0]).suffix.lower() in PROGRAM or x[3].startswith(b"#!"))]  # *.d.ts only describes types
        for path, there, sure, raw in sorted(programs, key=lambda x: (x[0] not in started, bool(BUILT.search(x[0])))):
            now = raw.decode("utf-8", "replace")
            if None in (was := [get(b) for b in there]):
                unseen.append(path)
                continue
            lines = set(now.splitlines())
            n = max(range(len(was)), key=lambda n: len(lines & set(was[n].splitlines())))  # several have this name: the most similar one
            line, built = _difference(was[n], now, PurePosixPath(path).suffix.lower())
            if line and not built:
                out.append(_sign("source-changed", "medium", "A program differs from its public source", path, f"The source of this version has it as {clean(there[n])}, with other content.", line))
            elif line and path in started:
                out.append(_sign("source-replaced", "medium" if sure else "low", "A program that starts by itself is another one in the public source", path, f"It has little in common with {clean(there[n])} in the source of this version. Some projects build such files.", line))
        new = {path for path, *_ in extra}
        out += [_sign("source-missing", "low", "A program that starts by itself is not in the public source", path, "It starts on installation, or with every start of Python (.pth). Nobody can read where it comes from. Some projects build such files.", "")
                for path in sorted(started & new)]
        for f in found:  # a sign weighs more if the public source does not show it
            if f.location.rpartition(":")[0] in new:
                f.description += " This file is not in the public source."
        others = sorted((path for path in new if PurePosixPath(path).suffix.lower() in PROGRAM), key=lambda x: (bool(BUILT.search(x)), x))
        name = ref.removeprefix("refs/tags/")
        text = f"{same} files are the same as in the source, {len(changed)} differ, and {len(extra)} are not there. Programs are often built from the source, so missing files alone are no bad sign."
        if p.commit == ref:
            name = name[:12]
            text += " No tag was found for this version. The package itself names the commit, which can also belong to a copy of the project by somebody else."
        lists = [f"Source: {p.source} at {name}", trust._list("Programs that are not in the source", [x for x in others if not BUILT.search(x)], 15), trust._list("The same, in folders for built files", [x for x in others if BUILT.search(x)], 15),
                 trust._list("Different", [c[0] for c in changed], 15), trust._list("Written by the tools that build a package, not compared line by line", made, 15),
                 "The package.json of this package was not found in the source, so the packages that it needs were not compared" if p.ecosystem == "npm" and folder is None else ""]
        out.append(_note("Compared only with a commit that the package itself names" if p.commit == ref else "Compared with the public source", text, "\n".join(x for x in lists if x)))
        if unseen:
            raise CheckPartial(f"{trust.UNFINISHED}: {len(unseen)} files were not compared with the source, such as {clean(unseen[0], 80)}", out)
        return out


def _blob(raw: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False).hexdigest()


def _number(m: re.Match) -> str:
    """A version number becomes 0.0.0. The address of a computer stays."""
    ip = re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", m[0]) and max(map(int, m[0].split("."))) < 256 and not m.string[max(0, m.start() - 1):m.start()].isalpha()
    return m[0] if ip or m.string.endswith("://", 0, m.start()) else "0.0.0"


def _difference(was: str, now: str, suffix: str) -> tuple[str, bool]:
    """(the lines that somebody added, or only the first if the file was built; whether most of the source is gone). A file that was built is different from beginning to end.
    The version number does not count, because many projects write it into their files."""
    def plain(s: str) -> list[str]:
        s = BANNER.sub("", s, count=1) if suffix in JS else DELVEWHEEL.sub("", s, count=1)
        return [re.sub(r"(?<!\d)\d++(?:\.\d+)+[\w.+-]*", _number, x.rstrip()) for x in s.splitlines() if x.strip()]
    old, new = plain(was), plain(now)
    quiet = QUIET_JS if suffix in JS else QUIET_PY if suffix in (".py", ".pyw") else QUIET_SH if suffix in (".sh", ".bash") else NAMED
    added = Counter(new) - Counter(old)
    built = len(set(old) & set(new)) < 0.8 * len(set(old))
    lines = (x for x in new if x in added and not quiet.fullmatch(x) and not NAMED.fullmatch(x) and not REMARK.fullmatch(x) and not (len(x) < 500 and STAMP.match(x.strip())))
    return next(lines, "") if built else "\n".join(lines), built


def _manifest(p: Package, root: Path, by_name: dict, get, unseen: list[str]) -> tuple[list[Finding], str | None, dict]:
    """(signs, folder of this package in the source or None, its package.json there)"""
    if p.ecosystem != "npm":
        return [], None, {}

    def parsed(text: str) -> dict:
        try:
            return as_map(starts.parse_json(text))
        except (ValueError, RecursionError):
            return {}

    def scripts(d: dict, gyp: bool) -> dict:
        s = {k: v for k, v in as_map(d.get("scripts")).items() if k in ON_INSTALL and isinstance(v, str)}
        return s if not gyp or "install" in s or "preinstall" in s else s | {"install": "node-gyp rebuild"}  # npm does this by itself
    try:
        own = parsed((root / "package.json").read_text("utf-8", "replace"))
    except OSError:
        own = {}
    mine, short = scripts(own, (root / "binding.gyp").is_file()), p.name.rpartition("/")[2]
    likely = sorted(by_name.get("package.json", []), key=lambda x: (x != f"{p.folder}/package.json".strip("/"), (x.split("/")[-2:-1] or [short])[0] != short, x.count("/")))
    for path in likely if mine else likely[:20]:
        if (text := get(path)) is None:
            unseen.append("package.json")
            return [], None, {}
        if (theirs := parsed(text)).get("name") == p.name:
            break
    else:
        return [_sign("source-other", "medium", "The named source does not contain this package", "package.json", "The package starts a program on installation, and no package of this name is in the source that it points to.", p.source)] if mine else [], None, {}
    shown = scripts(theirs, bool(by_name.get("binding.gyp")))
    # another script is mostly the same one after building: "node index.js" becomes "node dist/index.js"
    out = [_sign("source-install", "low" if k in shown else "high", "On installation something runs that the public source does not show", "package.json", f"The source of this version has {'another' if k in shown else 'no'} {k} script.", f"{k}: {v}")
           for k, v in mine.items() if shown.get(k) != v]
    needs = lambda d, *more: {x for k in ("dependencies", "optionalDependencies", *more) for x in as_map(d.get(k))}
    # packages for single systems, such as name-linux-x64, are often added while publishing
    if added := sorted(x for x in needs(own) - needs(theirs, "peerDependencies", "devDependencies") if short not in x or x in as_map(own.get("dependencies"))):
        out.append(_sign("source-needs", "low", "The package installs others that its public source does not name", "package.json", "Some build tools add such packages. Look at those that you do not know.", ", ".join(added)))
    return out, path.rpartition("/")[0], theirs


def _sign(rule: str, severity: str, title: str, path: str, desc: str, evidence: str) -> Finding:
    return Finding(rule_id=f"trust.{rule}", title=title, severity=severity, cwe="CWE-506", location=f"{clean(path, 1000)}:1", description=desc, evidence=clean(evidence), remediation=trust.LOOK,
                   dedup_key=f"trust|{rule}|{path}|{hashlib.sha256(evidence.encode('utf-8', 'replace')).hexdigest()[:16]}")


def _note(title: str, desc: str, evidence: str) -> Finding:
    return Finding(rule_id="source.overview", title=title, severity="info", location="whole package", description=desc, evidence=evidence,
                   remediation="Nothing to do. Use this to judge how well the package can be checked.", dedup_key="source|overview")


def started(repo: starts.Repo) -> set[str]:
    """Programs that run on installation, or with every start of Python"""
    return {t for s in repo.starts if s.when.startswith("npm") for t in starts.targets(repo, s)} | {
        x for x, text in repo.texts.items() if x in ("sdist/setup.py", "binding.gyp") or SITE.search(x) or x.endswith(".pth") and any(line.startswith(("import ", "import\t")) for line in text.removeprefix("\ufeff").splitlines())}


@contextlib.contextmanager
def checks(target: str):
    with opened(find(target)) as it:
        yield checks_of(*it)[1]


def checks_of(p: Package, root: Path, blocked: list[str], plain: Callable[[str], str] | None = None):
    """(what was read and its signs, the checks). plain: see trust.Report"""
    def look():
        repo, found = trust.scan(root, p.ecosystem, plain=plain)
        repo.blocked += blocked
        repo.unread += p.left
        if b := _unseen(blocked):
            repo.stopped = repo.stopped or f"part of the package could not be unpacked, such as {clean(b, 100)}"
        return repo, found
    looked = lru_cache(maxsize=1)(look)

    def source() -> list[Finding]:
        repo, found = looked()
        try:
            return compare(p, root, found, started(repo))
        except RuntimeError as e:
            if "could not read Username" not in str(e):  # Git asks for a login if a repository does not exist, or is private
                raise
            return [_note("The named source is not public", "The package could not be compared with it.", p.source)]

    def about() -> list[Finding]:
        f = trust.overview(looked()[0])
        f.location = "whole package"
        f.title = f"{clean(p.name)} {clean(p.version)}{f', published {p.published}' if p.published else ''}: what starts by itself, and what was not read"
        f.description = f.description.replace("the code of the packages it installs", f"the {len(p.needs)} packages that it installs in addition").replace("the repository is safe", "the package is safe")
        return [f]
    known = trust.checks_for(root, looked)
    return looked, {"trust": known["trust"], "source": source, "trust-overview": about, "ai-tokens": known["ai-tokens"],
           "malicious-packages": lambda: [f for f in intel.osv_lookup([(p.ecosystem, p.name, p.version, "the package itself")]) if f.rule_id.startswith("malicious.")]}


