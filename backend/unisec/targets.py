"""Decides what may be scanned. Every network connection a built-in check makes uses an IP approved here."""
import ipaddress
import os
import re
import socket
from pathlib import Path
from urllib.parse import urlsplit

from . import config

MAX_HOSTS = 16
MAX_PORTS = 1024
DEFAULT_PORTS = ("21,22,23,25,53,80,110,111,135,139,143,389,443,445,465,587,993,995,1433,1521,2049,2375,2379,3000,"
                 "3306,3389,5432,5601,5672,5900,5985,6379,6443,8000,8080,8443,8888,9000,9200,10250,11211,15672,27017")
# Cloud metadata services hand out credentials; some sit on addresses that look public or merely "shared".
NEVER = [ipaddress.ip_network(n) for n in (
    "169.254.0.0/16", "fe80::/10", "100.100.100.200/32", "168.63.129.16/32", "192.0.0.192/32", "fd00:ec2::/32",
    "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")]
HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9._:-]{1,253}$")


class TargetError(ValueError):
    pass


class NotFound(TargetError):
    """The registry answered, and does not have it"""


def check_ip(value: str) -> str:
    ip = ipaddress.ip_address(value.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_multicast or ip.is_unspecified or any(ip in n for n in NEVER if n.version == ip.version):
        raise TargetError(f"{ip} is never allowed as a target (metadata, link-local, multicast or tunnel address)")
    if not ip.is_global and not config.allow_private():
        raise TargetError(f"{ip} is not a public address. Set UNISEC_ALLOW_PRIVATE=1 to scan private networks")
    return str(ip)


def resolve(host: str) -> str:
    """Resolve once and approve every answer; callers connect to the returned IP, so DNS cannot change later."""
    if not HOST_RE.match(host):
        raise TargetError(f"Invalid host: {host!r}")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        raise TargetError(f"Cannot resolve {host}: {e}") from e
    ips = [check_ip(i[4][0]) for i in infos]
    return next((i for i in ips if ":" not in i), ips[0])


def network_hosts(target: str) -> list[tuple[str, str]]:
    """[(name shown in findings, IP to connect to)]"""
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError as e:
            raise TargetError(f"Invalid network range: {e}") from e
        if net.num_addresses > MAX_HOSTS:
            raise TargetError(f"Range too large: at most {MAX_HOSTS} addresses per asset")
        return [(str(ip), check_ip(str(ip))) for ip in (list(net.hosts()) or [net.network_address])]
    return [(target, resolve(target))]


def parse_ports(spec: str | None) -> list[int]:
    ports: set[int] = set()
    for part in (spec or DEFAULT_PORTS).split(","):
        m = re.fullmatch(r"\s*(\d{1,5})(?:-(\d{1,5}))?\s*", part)
        if not m:
            raise TargetError(f"Invalid port list: {part!r}")
        lo, hi = int(m[1]), int(m[2] or m[1])
        if not 1 <= lo <= hi <= 65535:
            raise TargetError(f"Invalid port range: {part!r}")
        ports.update(range(lo, hi + 1))
    if len(ports) > MAX_PORTS:
        raise TargetError(f"Too many ports: at most {MAX_PORTS}")
    return sorted(ports)


def web_url(target: str) -> tuple[str, str]:
    """(url, approved IP)"""
    try:
        u = urlsplit(target)
        port_ok = u.port is None or u.port > 0
    except ValueError as e:
        raise TargetError(f"Invalid URL: {e}") from e
    if u.scheme not in ("http", "https") or not u.hostname or not port_ok or re.search(r"[\s\x00-\x1f]", target):
        raise TargetError("Web targets must be http:// or https:// URLs")
    if u.username is not None or u.password is not None:
        raise TargetError("Do not put credentials in the URL")
    return target, resolve(u.hostname)


def is_git_url(target: str) -> bool:
    return target.startswith("https://")


def check_path(target: str, local: bool = False) -> Path:
    """local=True is the CLI, whose user already has the file access they are asking for."""
    path, root = Path(os.path.realpath(target)), config.scan_root()
    if root:
        if not path.is_relative_to(os.path.realpath(root)):
            raise TargetError("Path is outside UNISEC_SCAN_ROOT")
    elif not local:
        raise TargetError("Scanning server paths needs UNISEC_SCAN_ROOT. Use an https:// git URL instead")
    if not path.is_dir():
        raise TargetError("Target directory does not exist")
    return path


def check_file(target: str, local: bool = False) -> Path:
    path = Path(os.path.realpath(target))
    check_path(str(path.parent), local)
    if not path.is_file():
        raise TargetError("Target file does not exist")
    return path


def image_name(target: str) -> tuple[str, str, str]:
    """(registry, repository, tag or digest) of a name as Docker writes it"""
    part = r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*"
    m = re.fullmatch(rf"(?:((?=[^/]*[.:]|localhost/)[A-Za-z0-9][A-Za-z0-9.-]*(?::\d{{1,5}})?)/)?({part}(?:/{part})*)"
                     r"(?::([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?(?:@(sha256:[0-9a-f]{64}))?", target)
    if not m or len(target) > 500:
        raise TargetError("Images are written image:name:version, for example image:nginx:1.27, or image:/path/to/file.tar")
    host, repository, tag, digest = m.groups()
    if host in (None, "docker.io", "index.docker.io"):
        host, repository = "registry-1.docker.io", repository if "/" in repository else f"library/{repository}"
    return host, repository, digest or tag or "latest"


def package_name(target: str) -> tuple[str, str, str]:
    """(npm or pypi, name, version or nothing) of npm:name@1.0 or pypi:name==1.0"""
    m = re.fullmatch(r"(npm|pypi):((?:@[a-z0-9~_.-]+/)?[A-Za-z0-9~_.-]+)(?:(?:@|==)([A-Za-z0-9.!+_-]+))?", target.strip())
    if not m or len(target) > 300 or ".." in m[2] + (m[3] or "") or m[2].startswith("@") and m[1] == "pypi":
        raise TargetError("Packages are written npm:name, npm:name@1.0.0 or pypi:name==1.0.0")
    return m[1], m[2], m[3] or ""


def package_versions(target: str) -> list[str]:
    """One package, or the old and the new version of npm:name@1.0..2.0. Without the second one it means the latest."""
    m = re.fullmatch(r"(.+?)(@|==)([^@=]+?)\.{2,3}([^@=]*)", target.strip())
    both = [f"{m[1]}{m[2]}{m[3]}", f"{m[1]}{m[2]}{m[4]}" if m[4] else m[1]] if m else [target.strip()]
    for x in both:
        package_name(x)
    if m and m[3] == m[4]:
        raise TargetError("Write two different versions, such as npm:name@1.0.0..1.1.0")
    return both


def validate(kind: str, target: str, ports: str | None = None, local: bool = False) -> str:
    """Check a target when it is registered; returns the form to store."""
    target = target.strip()
    if ports and kind != "network":
        raise TargetError("Ports apply to network assets only")
    if kind == "web":
        return web_url(target)[0]
    if kind == "network":
        parse_ports(ports)
        network_hosts(target)
        return target
    if kind == "cloud" and target.startswith("aws:"):
        if not re.fullmatch(r"aws:\d{12}", target):
            raise TargetError("AWS targets are written aws:<12-digit account id>")
        return target
    if kind == "cloud" and target.startswith("image:"):
        name = target.removeprefix("image:").strip()
        if name.endswith(".tar"):
            return f"image:{check_file(name, local)}"
        resolve(image_name(name)[0].split(":")[0])
        return f"image:{name}"
    if is_git_url(target):
        return web_url(target)[0]
    return str(check_path(target, local))
