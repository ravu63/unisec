"""Finished container images: outdated system packages. Reads the package list from the layers of the image, without Docker,
without running anything and without writing the image to disk."""
import contextlib
import hashlib
import http.client
import json
import posixpath
import re
import socket
import tarfile
import time
from collections.abc import Iterator
from datetime import date
from functools import lru_cache
from urllib.parse import urlencode, urljoin, urlsplit

from .. import components, intel, targets
from ..schema import CheckPartial, CheckSkipped, Component, Finding
from .web import UA, tls_context

INDEX = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
ACCEPT = ", ".join((*INDEX, "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"))
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
WANTED = re.compile(r"(?:etc|usr/lib)/os-release|var/lib/dpkg/status(?:\.d/[^/]+)?|usr/share/doc/[^/]+/copyright|(?:usr/)?lib/apk/db/installed")
MAX_IMAGE = 5_000_000_000
MAX_LIST = 50_000_000
MAX_JSON = 4_000_000
MAX_KEPT = 200_000_000  # of all files together
MAX_ENTRIES = 1_000_000
MINUTES = 20

# Last day with free security updates (Debian: including LTS), from endoflife.date. Older ones than listed have ended too.
# shortcut: a fixed table, add new releases once or twice a year; unisec says nothing about releases that are missing at the end
ENDS = {
    "debian": {"10": "2024-06-30", "11": "2026-08-31", "12": "2028-06-30", "13": "2030-06-30"},
    "ubuntu": {"20.04": "2025-05-31", "22.04": "2027-06-01", "22.10": "2023-07-20", "23.04": "2024-01-20", "23.10": "2024-07-12",
               "24.04": "2029-05-31", "24.10": "2025-07-10", "25.04": "2026-01-15", "25.10": "2026-07-09", "26.04": "2031-05-29",
               "26.10": "2027-07-15"},
    "alpine": {"3.17": "2024-11-22", "3.18": "2025-05-09", "3.19": "2025-11-01", "3.20": "2026-04-01", "3.21": "2026-11-01",
               "3.22": "2027-05-01", "3.23": "2027-11-01", "3.24": "2028-06-01", "3.25": "2028-11-01"},
}


def checks(target: str) -> dict:
    files = lru_cache(maxsize=1)(lambda: read(target))
    return {"system-age": lambda: age(target, files()), "system-packages": lambda: outdated(target, files()),
            "components": lambda: parts(target, files())}


# --- reading an image -----------------------------------------------------------------------------------------

class _Entry(tarfile.TarInfo):
    def _proc_member(self, tar):
        # tarfile reads these headers into memory whatever size they claim
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK) and self.size > MAX_JSON:
            raise ValueError("the image contains an unusable header")
        return super()._proc_member(tar)


def read(target: str) -> dict[str, bytes]:
    """The few files of the finished image that describe its system."""
    files: dict[str, bytes] = {}
    for layer in _archive(target) if target.endswith(".tar") else _registry(target):
        with tarfile.open(fileobj=layer, mode="r|*", tarinfo=_Entry) as tar:
            _apply(tar, files)
    return files


def _apply(tar: tarfile.TarFile, files: dict[str, bytes]) -> None:
    """Put one layer on top of the files of the layers below. Nothing is unpacked to disk."""
    gone, new, kept = [], {}, sum(map(len, files.values()))
    for n, m in enumerate(tar):
        tar.members = []  # tarfile remembers every entry otherwise
        if n > MAX_ENTRIES:
            raise ValueError("the image has too many files")
        name = posixpath.normpath("/" + m.name).lstrip("/")
        folder, base = posixpath.split(name)
        if base == ".wh..wh..opq":  # this layer replaces the whole directory
            gone.append(folder + "/" if folder else "")
        elif base.startswith(".wh."):  # this layer deletes one entry
            path = posixpath.join(folder, base[4:])
            gone += [path + "/"] + [path] * (path in files)
        elif WANTED.fullmatch(name) and m.isfile():
            kept += m.size
            if m.size > MAX_LIST or kept > MAX_KEPT:
                raise ValueError("the package lists of the image are too large")
            new[name] = tar.extractfile(m).read()
    for k in [k for k in files if any(k == g or (k.startswith(g) and g[-1:] in ("", "/")) for g in gone)]:
        del files[k]
    files |= new


def _archive(path: str) -> Iterator:
    """Layers of a file written by "docker save" or "podman save"."""
    with tarfile.open(targets.check_file(path, local=True)) as outer:
        def member(name):
            try:
                f = outer.extractfile(name)
            except KeyError:
                f = None
            if not f:
                raise targets.TargetError("This is not an image file. Create one with: docker save -o image.tar NAME")
            return f
        entry = json.loads(member("manifest.json").read(MAX_JSON))
        if len(entry) != 1:
            raise targets.TargetError("The file holds several images. Save one image per file")
        for name in entry[0]["Layers"]:
            yield member(name)


class _Limited:
    """A download that cannot go on forever. Small archives can unpack to enormous ones."""

    def __init__(self, r: http.client.HTTPResponse, end: float):
        self.r, self.end, self.hash = r, end, hashlib.sha256()

    def read(self, n: int) -> bytes:
        if time.monotonic() > self.end:
            raise TimeoutError(f"reading the image took more than {MINUTES} minutes")
        data = self.r.read(n)
        self.hash.update(data)
        return data

    def check(self, digest: str) -> None:
        """A download that broke off can look like a shorter archive."""
        while self.read(1 << 20):
            pass
        if f"sha256:{self.hash.hexdigest()}" != digest:
            raise ValueError("a part of the image did not arrive completely")


@contextlib.contextmanager
def _get(url: str, headers: dict, hops: int = 3) -> Iterator[http.client.HTTPResponse]:
    """Connects only to addresses approved by targets.resolve, also after a redirect to the registry's storage."""
    u = urlsplit(url)
    ip = targets.resolve(u.hostname or "")
    if u.scheme != "https" and not (u.scheme == "http" and ip in ("127.0.0.1", "::1")):
        raise targets.TargetError("The registry must use HTTPS")
    port = u.port or (443 if u.scheme == "https" else 80)
    conn = http.client.HTTPConnection(u.hostname, port, timeout=30)
    conn.sock = socket.create_connection((ip, port), 30)
    try:
        if u.scheme == "https":
            conn.sock = tls_context().wrap_socket(conn.sock, server_hostname=u.hostname)
        conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""), headers={"User-Agent": UA, "Connection": "close"} | headers)
        r = conn.getresponse()
        if r.status not in (301, 302, 303, 307, 308):
            yield r
            return
        there = urljoin(url, r.getheader("location") or "")
    finally:
        conn.close()
    if not hops:
        raise RuntimeError("the registry redirects too often")
    if urlsplit(there).netloc != u.netloc:  # the storage needs no token and must not learn it
        headers = {k: v for k, v in headers.items() if k != "Authorization"}
    with _get(there, headers, hops - 1) as r:
        yield r


def _token(challenge: str, repository: str) -> str:
    """Registries hand out a token for public images without a login."""
    parts = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    if not challenge.lower().startswith("bearer ") or "realm" not in parts:
        return ""
    query = urlencode({"service": parts.get("service", ""), "scope": f"repository:{repository}:pull"})
    with _get(f"{parts['realm']}?{query}", {}) as r:
        if r.status == 429 or r.status >= 500:  # an outage says nothing about the image
            raise RuntimeError(f"the registry hands out no access at the moment (HTTP {r.status}). Try again later")
        if r.status != 200:
            return ""
        d = json.loads(r.read(MAX_JSON))
    return str(d.get("token") or d.get("access_token") or "")


def _registry(target: str) -> Iterator:
    host, repository, version = targets.image_name(target)
    scheme = "http" if host.split(":")[0] in ("localhost", "127.0.0.1") else "https"
    base, headers, end = f"{scheme}://{host}/v2/{repository}", {"Accept": ACCEPT}, time.monotonic() + MINUTES * 60

    @contextlib.contextmanager
    def fetch(path: str) -> Iterator[http.client.HTTPResponse]:
        for attempt in range(2):
            with _get(f"{base}/{path}", headers) as r:
                # also in the middle of a large image: tokens live for a few minutes only
                if r.status == 401 and not attempt and (token := _token(r.getheader("www-authenticate") or "", repository)):
                    headers["Authorization"] = f"Bearer {token}"
                    continue
                if r.status in (401, 403, 404):
                    raise targets.TargetError("The image does not exist, or needs a login. For a private image, scan the file that "
                                              "docker save writes")
                if r.status != 200:
                    raise RuntimeError(f"the registry answered with HTTP {r.status}")
                yield r
                return

    def manifest(name: str) -> dict:
        with fetch(f"manifests/{name}") as r:
            raw = r.read(MAX_JSON)
        if DIGEST.fullmatch(name) and f"sha256:{hashlib.sha256(raw).hexdigest()}" != name:
            raise ValueError("the registry sent another image than the one that was asked for")
        return json.loads(raw)

    m = manifest(version)
    if m.get("mediaType") in INDEX or "manifests" in m:
        linux = [x for x in m["manifests"] if x.get("platform", {}).get("os") == "linux"]
        usual = [x for x in linux if x["platform"].get("architecture") == "amd64"]
        if not linux:
            raise targets.TargetError("The image has no Linux version")
        m = manifest(_digest((usual or linux)[0]))
    layers = m.get("layers")
    if not isinstance(layers, list):
        raise TypeError("the registry uses an old image format that unisec cannot read")
    if any("zstd" in str(x.get("mediaType")) for x in layers):
        raise ValueError("the image is packed with zstd, which unisec cannot read. Scan the file that docker save writes")
    if sum(x.get("size", 0) for x in layers) > MAX_IMAGE:
        raise ValueError("the image is larger than 5 GB")
    for x in layers:
        with fetch(f"blobs/{_digest(x)}") as r:
            layer = _Limited(r, end)
            yield layer
            layer.check(x["digest"])


def _digest(x: dict) -> str:
    if not DIGEST.fullmatch(str(x.get("digest"))):
        raise ValueError("the registry sent an unusable answer")
    return x["digest"]


# --- what is in it --------------------------------------------------------------------------------------------

def system(files: dict[str, bytes]) -> tuple[str, str]:
    """("debian", "12")"""
    text = (files.get("etc/os-release") or files.get("usr/lib/os-release") or b"").decode("utf-8", "replace")
    info = {k: v.strip("\"'") for k, v in re.findall(r"(?m)^(\w+)=(.*?)\s*$", text)}
    name, version = info.get("ID", ""), info.get("VERSION_ID", "")
    if name not in ENDS:
        raise CheckSkipped(f"this check knows Debian, Ubuntu and Alpine, and the image has {info.get('PRETTY_NAME') or 'no system that says its name'}"[:200])
    if not re.fullmatch(r"\d+(?:\.\d+)*", version):
        raise CheckSkipped(f"{info.get('PRETTY_NAME', name)} is a version in development"[:200])
    return name, ".".join(version.split(".")[:2]) if name == "alpine" else version


def ended(name: str, version: str) -> str | None:
    """Last day of support if it is over, or "" if only known to be long ago."""
    number = lambda v: tuple(map(int, v.split(".")))
    day = ENDS[name].get(version)
    if day is None:
        return "" if number(version) < max(map(number, ENDS[name])) else None
    return day if date.fromisoformat(day) < date.today() else None


def installed(files: dict[str, bytes]) -> Iterator[dict[str, str]]:
    """The entries of the package list, each with name, version, source, source_version and licence."""
    for path, raw in files.items():
        if path.endswith(("os-release", ".md5sums", "/copyright")):
            continue
        alpine = path.endswith("installed")
        for block in re.split(r"\n\s*\n", raw.decode("utf-8", "replace")):
            f = dict(re.findall(r"(?m)^([\w-]+):\s*(.*?)\s*$", block))
            name, version = (f.get("P"), f.get("V")) if alpine else (f.get("Package"), f.get("Version"))
            if not name or not version or not f.get("Status", "installed").endswith("installed") or "not-installed" in f.get("Status", ""):
                continue
            source, source_version = f.get("o", name) if alpine else f.get("Source", name), version
            if m := re.fullmatch(r"(\S+) \((.+)\)", source):  # built from another version of the source
                source, source_version = m.groups()
            yield {"name": name, "version": version, "source": source, "source_version": source_version,
                   "licence": f.get("L", "") if alpine else _copyright(files.get(f"usr/share/doc/{name}/copyright"))}


def _copyright(raw: bytes | None) -> str:
    """Names of the licences in a Debian copyright file. Older files are plain text without them."""
    names = re.findall(r"(?m)^License:[ \t]*(\S[^\n]{0,60}?)[ \t]*$", (raw or b"").decode("utf-8", "replace"))
    return ", ".join(dict.fromkeys(names))[:300]


def packages(files: dict[str, bytes]) -> dict[tuple[str, str], list[str]]:
    """(source package, its version) -> installed packages made from it. The vulnerability databases use the source names."""
    out: dict[tuple[str, str], list[str]] = {}
    for p in installed(files):
        if p["source"] != "linux":  # only headers: a container uses the kernel of its host
            out.setdefault((p["source"], p["source_version"]), []).append(p["name"])
    return out


def parts(target: str, files: dict[str, bytes]) -> list[Component]:
    name, _ = system(files)
    kind = "apk" if name == "alpine" else "deb"
    found = [Component(type=kind, system=name, name=p["name"], version=p["version"], licence=p["licence"], files=[_label(target)]) for p in installed(files)]
    if not found:
        raise CheckSkipped("the image has no package list")
    return components.merge(found)


def _label(target: str) -> str:
    return posixpath.basename(target.replace("\\", "/")) if target.endswith(".tar") else target


def age(target: str, files: dict[str, bytes]) -> list[Finding]:
    name, version = system(files)
    if (day := ended(name, version)) is None:
        return []
    return [Finding(rule_id="image.system", title=f"Image uses {name.capitalize()} {version}, which gets no more security updates",
                    severity="high", cwe="CWE-1104", location=_label(target), evidence=f"{name.capitalize()} {version}" + (f", supported until {day}" if day else ""),
                    description="New flaws in this system are no longer repaired, and often not even listed. A short list of outdated packages "
                                "therefore says little.",
                    remediation="Build the image on a supported version of the system.",
                    references=[f"https://endoflife.date/{'alpine-linux' if name == 'alpine' else name}"])]


def outdated(target: str, files: dict[str, bytes]) -> list[Finding]:
    name, version = system(files)
    found = packages(files)
    if not found:
        raise CheckSkipped("the image has no package list")
    ecosystem = {"alpine": f"Alpine:v{version}", "debian": f"Debian:{version}",
                 "ubuntu": f"Ubuntu:{version}{':LTS' if re.fullmatch(r'[0-9]?[02468][.]04', version) else ''}"}[name]
    old = ended(name, version) is not None
    out, open_ = intel.system_lookup(ecosystem, found, _label(target), old)
    if open_:
        out.append(Finding(rule_id="image.waiting", title="Known vulnerabilities without an update", severity="info", location=_label(target),
                           description=f"{open_} known vulnerabilities in the {len(found)} packages have no repaired version in {name.capitalize()} "
                                       f"{version} yet. Most are minor, or the system's makers decided not to repair them.",
                           remediation="Use a smaller base image, and leave out packages that the program does not need."))
    if old:
        raise CheckPartial(f"{name.capitalize()} {version} is no longer supported, so its flaws are not listed completely", out)
    return out
