"""TCP discovery, service identification, CVE matching and a few harmless configuration probes."""
import contextlib
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import lru_cache

from defusedxml import ElementTree

from .. import intel, targets, tools
from ..schema import CheckSkipped, Finding

CONNECT_TIMEOUT = 1.5
WORKERS = 32  # deliberately modest


@dataclass(frozen=True)
class Service:
    host: str
    ip: str
    port: int
    name: str = ""
    version: str = ""
    cpe: str = ""  # CPE 2.3, only when the version is known

    @property
    def where(self) -> str:
        return f"{self.host}:{self.port}"


NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3", 111: "rpcbind",
         139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "microsoft-ds", 1433: "ms-sql-s",
         1521: "oracle", 2049: "nfs", 2375: "docker", 2379: "etcd", 3306: "mysql", 3389: "ms-wbt-server",
         5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5985: "winrm", 6379: "redis",
         6443: "kubernetes", 8080: "http", 9200: "elasticsearch", 10250: "kubelet", 11211: "memcached", 27017: "mongodb"}

# banner pattern -> (service, CPE vendor:product). Group 1 is the version.
BANNERS = [
    (r"SSH-[\d.]+-OpenSSH_(\d[\w.]*)", "ssh", "openbsd:openssh"),
    (r"SSH-[\d.]+-dropbear_(\d[\d.]*)", "ssh", "dropbear_ssh_project:dropbear_ssh"),
    (r"Server: nginx/(\d[\d.]*)", "http", "f5:nginx"),
    (r"Server: Apache/(\d[\d.]*)", "http", "apache:http_server"),
    (r"Server: Microsoft-IIS/(\d[\d.]*)", "http", "microsoft:internet_information_services"),
    (r"\(vsFTPd (\d[\d.]*)\)", "ftp", "vsftpd_project:vsftpd"),
    (r"ProFTPD (\d[\d.]*\w*)", "ftp", "proftpd:proftpd"),
    (r"ESMTP Exim (\d[\d.]*)", "smtp", "exim:exim"),
    (r"^SSH-", "ssh", ""), (r"^HTTP/\d", "http", ""), (r"^220[ -].*FTP", "ftp", ""), (r"^220[ -].*SMTP", "smtp", ""),
    (r"^\+OK", "pop3", ""), (r"^\* OK", "imap", ""), (r"mysql_native_password|MariaDB", "mysql", ""),
]


# nmap's name for a product -> the name NVD files its CVEs under. Without this, NVD answers "no CVEs".
NVD_NAMES = {
    "igor_sysoev:nginx": "f5:nginx", "vsftpd:vsftpd": "vsftpd_project:vsftpd", "mysql:mysql": "oracle:mysql",
    "redislabs:redis": "redis:redis", "mortbay:jetty": "eclipse:jetty", "elasticsearch:elasticsearch": "elastic:elasticsearch",
    "matt_johnston:dropbear_ssh_server": "dropbear_ssh_project:dropbear_ssh",
}


def identify(host: str, ip: str, port: int, banner: str) -> Service:
    for rx, name, product in BANNERS:
        if m := re.search(rx, banner, re.IGNORECASE | re.MULTILINE):
            version = m[1] if product else ""
            num = re.match(r"[\d.]*\d", version)
            cpe = f"cpe:2.3:a:{product}:{num[0]}:*:*:*:*:*:*:*" if num else ""
            return Service(host, ip, port, name, f"{product.split(':')[-1]} {version}".strip(), cpe)
    return Service(host, ip, port, NAMES.get(port, "unknown"))


def talk(ip: str, port: int, send: bytes = b"", timeout: float = CONNECT_TIMEOUT) -> str:
    with socket.create_connection((ip, port), timeout) as s:
        s.settimeout(timeout)
        data = b""
        with contextlib.suppress(TimeoutError):
            if send:
                s.sendall(send)
            data = s.recv(4096)
        return data.decode("latin-1")


def _probe(job: tuple[str, str, int]) -> Service | None:
    host, ip, port = job
    try:
        banner = talk(ip, port)
    except OSError:
        return None
    if not banner:
        with contextlib.suppress(OSError):
            banner = talk(ip, port, f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    return identify(host, ip, port, banner)


def discover(target: str, ports: str | None) -> list[Service]:
    hosts, plist = targets.network_hosts(target), targets.parse_ports(ports)
    if tools.available("nmap"):
        return nmap(hosts, plist)
    with ThreadPoolExecutor(WORKERS) as pool:
        return [s for s in pool.map(_probe, [(h, ip, p) for h, ip in hosts for p in plist]) if s]


def nmap(hosts: list[tuple[str, str]], ports: list[int]) -> list[Service]:
    names = {ip: h for h, ip in hosts}
    # -sT needs no privileges; light version probes; no NSE scripts; IPs only, so nmap does no DNS of its own
    v6 = ["-6"] if any(":" in ip for ip in names) else []
    xml = tools.run("nmap", *v6, "-sT", "-Pn", "-n", "-T3", "--max-retries", "2", "-sV", "--version-light",
                    "-p", ",".join(map(str, ports)), "-oX", "-", *names, ok=(0,), timeout=1800)
    return parse_nmap(xml, names)


def parse_nmap(xml: str, names: dict[str, str]) -> list[Service]:
    out = []
    for h in ElementTree.fromstring(xml).iter("host"):
        ip = next(a.get("addr") for a in h.iter("address") if a.get("addrtype") in ("ipv4", "ipv6"))
        for p in h.iter("port"):
            if p.find("state").get("state") != "open":
                continue
            s = p.find("service")
            get = (lambda k, s=s: s.get(k) or "") if s is not None else (lambda k: "")
            cpe = next((c.text for c in p.iter("cpe") if c.text.startswith("cpe:/a:") and c.text.count(":") >= 4), "")
            if cpe:
                vendor, product, version = cpe.split(":")[2:5]
                num = re.match(r"\d[\d.]*", version)
                name23 = NVD_NAMES.get(f"{vendor}:{product}", f"{vendor}:{product}")
                cpe = f"cpe:2.3:a:{name23}:{num[0].rstrip('.')}:*:*:*:*:*:*:*" if num else ""
            name = "https" if get("tunnel") == "ssl" and get("name") == "http" else get("name")
            port = int(p.get("portid"))
            out.append(Service(names.get(ip, ip), ip, port, name or NAMES.get(port, "unknown"),
                               f"{get('product')} {get('version')}".strip(), cpe))
    return out


@contextlib.contextmanager
def checks(target: str, ports: str | None = None):
    services = lru_cache(maxsize=1)(lambda: discover(target, ports))
    yield {
        "ports": lambda: open_ports(services()),
        "exposure": lambda: exposure(services()),
        "configuration": lambda: configuration(services()),
        "cve": lambda: cves(services()),
    }


def open_ports(services: list[Service]) -> list[Finding]:
    return [Finding(rule_id="network.port.open", title=f"Open port {s.port}/tcp ({s.name})", severity="info",
                    location=s.where, evidence=s.version, description=f"A {s.name} service accepts connections."
                    + (f" It reports itself as {s.version}." if s.version else ""),
                    remediation="Close the port if the service is not needed.") for s in services]


CLEARTEXT = {"telnet": "high", "ftp": "medium", "pop3": "low", "imap": "low"}
INTERNAL = {"mysql", "postgresql", "ms-sql-s", "oracle", "mongodb", "redis", "memcached", "elasticsearch", "etcd",
            "docker", "kubelet", "nfs", "rpcbind", "microsoft-ds", "netbios-ssn", "ms-wbt-server", "vnc", "winrm",
            "kibana"}


def exposure(services: list[Service]) -> list[Finding]:
    out = []
    for s in services:
        # nmap and the port table may disagree on the name; either is enough
        labels = {s.name, NAMES.get(s.port, "")} if s.name in ("unknown", "") else {s.name}
        for n in labels & CLEARTEXT.keys():
            out.append(Finding(rule_id="network.cleartext", title=f"Unencrypted {n} service", severity=CLEARTEXT[n],
                               cwe="CWE-319", location=s.where, description=f"{n} sends passwords in clear text.",
                               remediation="Replace it with an encrypted alternative such as SSH, SFTP or IMAPS."))
        if labels & INTERNAL:
            out.append(Finding(rule_id="network.internal-service", title=f"Internal service reachable: {s.name}",
                               severity="medium", cwe="CWE-668", location=s.where,
                               description=f"{s.name} is normally for internal use but accepts connections from here.",
                               remediation="Restrict the port with a firewall or bind the service to a private address."))
    return out


# port, request, reply that proves unauthenticated access, title. All requests only read.
PROBES = [
    ({6379}, "redis", b"PING\r\n", r"^\+PONG", "Redis accepts commands without a password"),
    ({11211}, "memcached", b"version\r\n", r"^VERSION ", "Memcached is open to anyone"),
    ({9200}, "elasticsearch", b"GET / HTTP/1.0\r\n\r\n", r'HTTP/1\.\d 200[\s\S]*"cluster_name"',
     "Elasticsearch answers without a login"),
    ({2375}, "docker", b"GET /version HTTP/1.0\r\n\r\n", r'HTTP/1\.\d 200[\s\S]*"ApiVersion"',
     "Docker API is open: full control of the host"),
    ({2379}, "etcd", b"GET /version HTTP/1.0\r\n\r\n", r'HTTP/1\.\d 200[\s\S]*"etcdserver"', "etcd answers without a login"),
]


def configuration(services: list[Service]) -> list[Finding]:
    out = []
    for s in services:
        for ports, name, request, proof, title in PROBES:
            if s.port not in ports and s.name != name:
                continue
            with contextlib.suppress(OSError):
                if re.search(proof, talk(s.ip, s.port, request, 3)):
                    out.append(Finding(
                        rule_id=f"network.noauth.{name}", title=title, severity="critical", cwe="CWE-306",
                        location=s.where, evidence="Service answered a read-only request without credentials",
                        description=f"Anyone who can reach this port can use {name}.",
                        remediation="Turn on authentication and restrict the port to trusted hosts."))
        if s.name == "ssh":
            with contextlib.suppress(OSError):
                if re.match(r"SSH-1\.(?!99)", talk(s.ip, s.port, timeout=3)):
                    out.append(Finding(rule_id="network.ssh.v1", title="Obsolete SSH protocol 1", severity="high",
                                       cwe="CWE-327", location=s.where, description="SSH protocol 1 is broken.",
                                       remediation="Allow protocol 2 only."))
    return out


def cves(services: list[Service]) -> list[Finding]:
    known = [(s.where, s.cpe) for s in services if s.cpe]
    if not known:
        raise CheckSkipped("no service reported a recognisable version")
    # NVD files Redis CVEs under two vendors, with no overlap
    known += [(w, c.replace(":redis:redis:", ":redislabs:redis:")) for w, c in known if ":redis:redis:" in c]
    return intel.nvd_lookup(known)
