"""Web checks. Safe by design: read requests to one host only, no payload that could change data."""
import contextlib
import http.client
import json
import re
import socket
import ssl
import tempfile
import time
from collections import Counter, deque
from dataclasses import dataclass, replace
from functools import lru_cache
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

import yaml

from .. import config, targets, tools
from ..schema import CheckPartial, CheckSkipped, Finding

TIMEOUT = 10
MAX_BODY = 500_000
MAX_PARAMS = 30
PAUSE = 0.05
NOT_NOW = (429, 502, 503, 504)
UA = "unisec/0.2 (authorised security scan)"


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: str

    def get(self, name: str) -> str:
        return ", ".join(v for k, v in self.headers if k.lower() == name)


class Client:
    """HTTP client that connects only to the IP address approved for this target."""

    def __init__(self, url: str):
        self.url, self.ip = targets.web_url(url)
        self.host = urlsplit(url).hostname

    def get(self, url: str, headers: dict | None = None, limit: int = MAX_BODY) -> Response:
        u = urlsplit(url)
        if u.hostname != self.host or u.scheme not in ("http", "https"):
            raise targets.TargetError("Refusing to leave the authorised host")
        time.sleep(PAUSE)
        port = u.port or (443 if u.scheme == "https" else 80)
        conn = http.client.HTTPConnection(self.host, port, timeout=TIMEOUT)
        conn.sock = socket.create_connection((self.ip, port), TIMEOUT)
        try:
            if u.scheme == "https":  # certificate problems are reported by the tls check, not fatal here
                conn.sock = tls_context(verify=False).wrap_socket(conn.sock, server_hostname=self.host)
            path = urlunsplit(("", "", u.path or "/", u.query, ""))
            conn.request("GET", path, headers={"Host": u.netloc, "User-Agent": UA, "Accept": "*/*",
                                               "Connection": "close"} | (headers or {}))
            r = conn.getresponse()
            return Response(url, r.status, r.getheaders(), r.read(limit).decode("utf-8", "replace"))
        finally:
            conn.close()

    def reach(self, url: str, headers: dict | None = None) -> Response:
        """Like get(), but an answer that only says "not now" is a failure. Otherwise an outage would look like a repair."""
        r = self.get(url, headers)
        if r.status in NOT_NOW:
            raise ConnectionError(f"the site answered with HTTP {r.status}")
        return r

    def follow(self, url: str) -> Response:
        r = self.get(url)
        for _ in range(4):
            nxt = urljoin(r.url, r.get("location")) if 300 <= r.status < 400 and r.get("location") else None
            if not nxt or urlsplit(nxt).hostname != self.host:
                break
            r = self.get(nxt)
        return r


def tls_context(verify: bool = True, only: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if only:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ctx.maximum_version = only
    return ctx


@contextlib.contextmanager
def checks(target: str, _ports: str | None = None):
    from . import api  # here, because it uses this module
    client = Client(target)

    @lru_cache(maxsize=1)
    def home() -> Response:
        r = client.follow(client.url)
        if r.status >= 500 or r.status in NOT_NOW:
            raise ConnectionError(f"the start page answered with HTTP {r.status}")
        return r
    site = lru_cache(maxsize=1)(lambda: Site(client, home()))
    yield {
        "headers": lambda: headers(home()),
        "transport": lambda: transport(client),
        "tls": lambda: tls(client),
        "technology": lambda: technology(home()),
        "exposed-files": lambda: exposed(client),
        "cors": lambda: cors(client, home().url),
        "pages": lambda: pages(site()),
        "input-handling": lambda: inputs(client, site()),
        "api": lambda: api.check(client, site()),
        "nuclei": lambda: nuclei(client),
    }


def _origin(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def headers(r: Response) -> list[Finding]:
    out, site = [], _origin(r.url)

    def add(rule, title, sev, cwe, desc, fix, evidence=""):
        out.append(Finding(rule_id=f"web.header.{rule}", title=title, severity=sev, cwe=cwe, description=desc,
                           remediation=fix, location=site, evidence=evidence,
                           references=["https://owasp.org/www-project-secure-headers/"]))

    csp = r.get("content-security-policy")
    if r.url.startswith("https:") and not r.get("strict-transport-security"):
        add("hsts", "HSTS header missing", "medium", "CWE-319",
            "Browsers may still use plain HTTP for this site, which allows downgrade attacks.",
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.")
    if not csp:
        add("csp", "Content-Security-Policy missing", "medium", "CWE-693",
            "Without a CSP the browser gives no second line of defence against cross-site scripting.",
            "Define a Content-Security-Policy that lists the allowed script sources.")
    elif re.search(r"(?:script-src|default-src)[^;]*'unsafe-(?:inline|eval)'", csp) and "'nonce-" not in csp:
        add("csp-unsafe", "Content-Security-Policy allows unsafe scripts", "low", "CWE-693",
            "The policy allows inline scripts or eval, which defeats most of its protection.",
            "Replace unsafe-inline and unsafe-eval with nonces or hashes.", csp[:300])
    if not r.get("x-frame-options") and "frame-ancestors" not in csp:
        add("clickjacking", "Page can be framed by other sites", "medium", "CWE-1021",
            "Another site can embed the page and trick users into clicking on it.",
            "Send Content-Security-Policy: frame-ancestors 'self'.")
    if r.get("x-content-type-options").lower() != "nosniff":
        add("nosniff", "X-Content-Type-Options missing", "low", "CWE-693",
            "Browsers may guess content types and run uploaded files as scripts.",
            "Send X-Content-Type-Options: nosniff.")
    if not r.get("referrer-policy"):
        add("referrer", "Referrer-Policy missing", "info", "CWE-200",
            "Full URLs may be sent to other sites, depending on the browser's default.",
            "Send Referrer-Policy: strict-origin-when-cross-origin.")
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        if re.search(r"\d+\.\d+", r.get(name)):
            add(f"version-{name}", f"Software version disclosed in {name} header", "low", "CWE-200",
                "Exact versions help attackers pick matching exploits.",
                f"Remove the version from the {name} header.", f"{name}: {r.get(name)}"[:200])
    for k, v in r.headers:
        if k.lower() != "set-cookie":
            continue
        name, attrs = v.split("=", 1)[0].strip(), v.lower()
        missing = [a for a, on in (("Secure", r.url.startswith("https:")), ("HttpOnly", True), ("SameSite", True))
                   if on and not re.search(rf";\s*{a.lower()}\b", attrs)]
        if missing:
            out.append(Finding(
                rule_id="web.cookie.flags", title=f"Cookie {name} lacks {', '.join(missing)}", cwe="CWE-1004",
                severity="medium" if re.search(r"sess|auth|token|sid", name, re.IGNORECASE) else "low", location=site,
                description="Cookies without these attributes are easier to steal or to misuse across sites.",
                remediation=f"Set {', '.join(missing)} on the cookie.", evidence=f"Set-Cookie: {name}=[redacted]",
                dedup_key=f"web.cookie|{site}|{name}"))
    return out


def transport(c: Client) -> list[Finding]:
    u = urlsplit(c.url)
    if u.scheme == "http":
        if c.follow(c.url).url.startswith("https:"):
            return []
    else:
        if u.port not in (None, 443):
            return []
        try:
            r = c.get(f"http://{u.netloc.split(':')[0]}/")
        except OSError:
            return []  # nothing on port 80
        if 300 <= r.status < 400 and r.get("location").startswith("https:"):
            return []
    return [Finding(rule_id="web.transport.http", title="Site is served over unencrypted HTTP", severity="high",
                    cwe="CWE-319", location=f"http://{u.netloc}",
                    description="Traffic, including passwords and cookies, can be read and changed in transit.",
                    remediation="Redirect all HTTP requests to HTTPS and enable HSTS.")]


def tls(c: Client) -> list[Finding]:
    u = urlsplit(c.url)
    if u.scheme != "https":
        raise CheckSkipped("target is not HTTPS")
    addr, loc, out = (c.ip, u.port or 443), f"{c.host}:{u.port or 443}", []
    socket.create_connection(addr, TIMEOUT).close()  # unreachable is an error, not "no weak protocols"

    def handshake(ctx):
        with socket.create_connection(addr, TIMEOUT) as s, ctx.wrap_socket(s, server_hostname=c.host) as t:
            return t.getpeercert()

    try:
        cert = handshake(tls_context())
        days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
        if days < 21:
            out.append(Finding(rule_id="web.tls.expiring", title="TLS certificate expires soon", severity="medium",
                               cwe="CWE-298", location=loc, evidence=f"Expires {cert['notAfter']}",
                               description=f"The certificate expires in {days} days.",
                               remediation="Renew it and automate renewal."))
    except ssl.SSLCertVerificationError as e:
        out.append(Finding(rule_id="web.tls.certificate", title="TLS certificate is not trusted", severity="high",
                           cwe="CWE-295", location=loc, evidence=e.verify_message,
                           description="Browsers will warn visitors, and users who ignore it can be intercepted.",
                           remediation="Install a valid certificate from a trusted authority for this host name."))
    for version, name in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        with contextlib.suppress(OSError, ValueError):  # refused: good
            handshake(tls_context(verify=False, only=version))
            out.append(Finding(rule_id=f"web.tls.{name[-3:]}", title=f"Obsolete protocol {name} accepted",
                               severity="medium", cwe="CWE-327", location=loc,
                               description=f"{name} is deprecated and has known weaknesses.",
                               remediation="Allow TLS 1.2 and 1.3 only.",
                               references=["https://www.rfc-editor.org/rfc/rfc8996"]))
    return out


TECH = {
    "WordPress": r"/wp-(?:content|includes)/", "Drupal": r"Drupal\.settings|/sites/default/files",
    "Next.js": r"/_next/static/", "React": r"data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js",
    "Angular": r"ng-version=", "Vue.js": r"data-v-[0-9a-f]{8}|vue(?:\.global)?(?:\.prod|\.min)?\.js",
    "jQuery": r"jquery[-.\d]*(?:\.min)?\.js", "Bootstrap": r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)",
    "Laravel": r"laravel_session", "Django": r"csrfmiddlewaretoken", "PHP": r"PHPSESSID|X-Powered-By: PHP",
    "ASP.NET": r"__VIEWSTATE|X-AspNet", "Java servlet": r"JSESSIONID", "Express": r"X-Powered-By: Express",
}


def technology(r: Response) -> list[Finding]:
    text = "\n".join(f"{k}: {v}" for k, v in r.headers) + "\n" + r.body
    found = sorted(t for t, rx in TECH.items() if re.search(rx, text, re.IGNORECASE))
    if r.get("server"):
        found.insert(0, r.get("server")[:80])
    return [Finding(rule_id="web.technology", title="Technologies identified", severity="info", location=_origin(r.url),
                    description="Detected from headers and page source: " + ", ".join(found),
                    remediation="Keep these components up to date.")] if found else []


# path, what the body must contain (so that catch-all pages do not count), title, severity
EXPOSED = [
    ("/.git/HEAD", r"\Aref: refs/", "Git repository exposed", "high"),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]+=", "Environment file exposed", "critical"),
    ("/.svn/entries", r"\A\d+\s*\n", "Subversion metadata exposed", "high"),
    ("/.DS_Store", r"Bud1", "macOS folder index exposed", "low"),
    ("/phpinfo.php", r"<title>phpinfo\(\)|PHP Version", "phpinfo page exposed", "medium"),
    ("/server-status", r"Apache Server Status", "Apache status page exposed", "medium"),
    ("/actuator/env", r"\"propertySources\"", "Spring Boot environment exposed", "high"),
    ("/actuator/heapdump", r"\AJAVA PROFILE", "Spring Boot heap dump exposed", "critical"),
    ("/debug/pprof/", r"Types of profiles available", "Go profiler exposed", "medium"),
    ("/backup.sql", r"(?i)(?:create table|insert into)", "Database backup exposed", "critical"),
    ("/swagger.json", r"\"(?:swagger|openapi)\"\s*:", "API description is public", "info"),
    ("/openapi.json", r"\"(?:swagger|openapi)\"\s*:", "API description is public", "info"),
]


def exposed(c: Client) -> list[Finding]:
    out, missing = [], []
    for path, must, title, sev in EXPOSED:
        r = c.get(_origin(c.url) + path)
        if r.status in NOT_NOW:
            missing.append(path)
        if r.status == 200 and re.search(must, r.body):
            out.append(Finding(rule_id="web.exposed", title=title, severity=sev, cwe="CWE-538", location=r.url,
                               description=f"{path} can be read by anyone.", evidence=f"HTTP 200 for {path}",
                               remediation="Block the path in the web server or remove the file. "
                                           "Replace any credential it contained."))
    return _finish([f"no proper answer for {', '.join(missing)}"[:300]] if missing else [], out)


def cors(c: Client, url: str) -> list[Finding]:
    origin = "https://unisec-check.invalid"
    r = c.reach(url, {"Origin": origin})
    if r.get("access-control-allow-origin") != origin:
        return []
    cred = r.get("access-control-allow-credentials").lower() == "true"
    return [Finding(rule_id="web.cors.reflect", title="CORS allows any origin", severity="high" if cred else "low",
                    cwe="CWE-942", location=url, evidence=f"Access-Control-Allow-Origin: {origin}",
                    description="The server echoes the caller's origin"
                                + (" and allows credentials, so any site can read users' data." if cred else "."),
                    remediation="Compare the Origin header with a fixed list of trusted origins.")]


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.base = ""
        self.urls: list[str] = []
        self.forms: list[str] = []
        self.form: tuple[str, list[str]] | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base":
            self.base = self.base or a.get("href", "")
        elif tag in ("a", "area") and a.get("href"):
            self.urls.append(a["href"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.urls.append(a["src"])
        elif tag == "form" and a.get("method", "get").lower() == "get":
            self.form = (a.get("action", ""), [])
        elif tag in ("input", "textarea", "select") and self.form and a.get("name"):
            self.form[1].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self.form:
            action, names = self.form
            if names:
                self.forms.append(action.split("?")[0] + "?" + urlencode({n: "1" for n in names}))
            self.form = None


def _links(r: Response) -> tuple[list[str], list[str]]:
    """(links, addresses that the GET forms lead to), all absolute"""
    p = _Links()
    if "html" in (r.get("content-type") or "html"):
        with contextlib.suppress(AssertionError):  # how HTMLParser gives up on some broken pages
            p.feed(r.body)

    def full(links):
        for link in links:
            with contextlib.suppress(ValueError):
                yield urljoin(urljoin(r.url, p.base), link.strip())
    return list(full(p.urls)), list(full(p.forms))


# GET should not change anything, but real applications break that rule. Short verbs count as a whole word, at the start of a name
# (clear-cache, clearCache) and as the second of two words (cache-clear). Better to miss a page than to start something.
_VERBS = ("add|approve|reject|accept|decline|deny|grant|(?:de)?activate|enable|disable|publish|unpublish|archive|purge|clear|wipe|erase|flush|revoke"
          "|(?:un)?install|upgrade|deploy|redeploy|save|update|create|merge|import|upload|submit|send|resend|invite|notify|run|exec|execute|invoke|trigger"
          "|start|stop|restart|reboot|shutdown|kill|terminate|suspend|resume|sync|refresh|reload|rebuild|reindex|rotate|regenerate|vote|subscribe"
          "|(?:un)?ban|(?:un)?block|(?:un)?lock|refund|charge|transfer|withdraw|mark|close|rename|move")
RISKY = re.compile(r"log-?out|log-?off|sign-?out|delete|remove|destroy|drop|cancel|unsubscribe|reset|buy|pay|order|confirm|cart|checkout"
                   rf"|(?:^|[/?&=._])(?:{_VERBS})(?:$|[/?&=._-]|(?-i:(?<=[a-z])[A-Z]))"
                   rf"|(?:^|/)[a-z0-9]+-(?:{_VERBS})(?:$|[/?])", re.IGNORECASE)
NOT_A_PAGE = re.compile(r"\.(?:png|jpe?g|gif|webp|avif|svg|ico|css|js|map|woff2?|ttf|pdf|zip|gz|tgz|7z|rar|exe|msi|dmg|iso|apk|mp[34]|webm"
                        r"|mov|avi|wav|docx?|xlsx?|pptx?|csv)$", re.IGNORECASE)
MAX_PAGES = 100  # shortcut: fixed limits, make them a setting of the asset when somebody has a larger site
MAX_ALIKE = 3
CRAWL_SECONDS = 300
CRAWL_PAUSE = 0.2


def _shape(text: str) -> str:
    """/item/17 and /item/18 are the same page with other content."""
    return re.sub(r"[0-9a-f]{8,}|\d+", "0", text, flags=re.IGNORECASE)


def _place(url: str) -> tuple[str, str, int]:
    u = urlsplit(url)
    return u.scheme, u.hostname or "", u.port or (443 if u.scheme == "https" else 80)


class Site:
    """The start page and what can be reached from it by links alone: same origin, not above the directory of the target."""

    def __init__(self, c: Client, home: Response):
        self.home, self.pages, self.missing, self.risky = home, [home], [], set()
        self.root = unquote(urlsplit(c.url).path or "/").rpartition("/")[0] + "/"
        self.links = {self.allowed(home.url) or home.url: None}
        queue, alike, failed = deque(), Counter(), []

        def collect(r: Response):
            # a redirect is one more link, so that it cannot lead to a place where a link may not
            for link in [*_links(r)[0], *([urljoin(r.url, r.get("location"))] if r.get("location") else [])]:
                url = self.allowed(link)
                if not url or url in self.links:
                    continue
                self.links[url] = None
                alike[_shape(url)] += 1
                if alike[_shape(url)] <= MAX_ALIKE:
                    queue.append(url)

        collect(home)
        end = time.monotonic() + CRAWL_SECONDS
        while queue:
            if len(self.pages) >= MAX_PAGES:
                self.missing.append(f"stopped after {MAX_PAGES} pages")
                break
            if time.monotonic() > end:
                self.missing.append(f"stopped after {CRAWL_SECONDS} seconds and {len(self.pages)} pages")
                break
            time.sleep(CRAWL_PAUSE)
            url = queue.popleft()
            try:
                r = c.get(url)
            except (OSError, http.client.HTTPException):
                r = None
            if r and r.status == 429:
                self.missing.append(f"the site asked to slow down after {len(self.pages)} pages")
                break
            if not r or r.status >= 500:
                failed.append(urlsplit(url).path)
                if len(failed) >= 10:
                    self.missing.append("stopped after 10 pages that failed")
                    break
            if r:
                collect(r)
                self.pages.append(replace(r, body=""))  # only the links were needed; 100 bodies are a lot of memory
        if failed:
            self.missing.append(f"{len(failed)} pages failed: {', '.join(failed[:3])}"[:200])

    def inside(self, link: str) -> str | None:
        """The address in the form to request, or None if it is not part of the asset."""
        try:
            if _place(link) != _place(self.home.url):
                return None
        except ValueError:
            return None
        u = urlsplit(link)
        path, query = (quote(x, safe="/%:@!$&'()*+,;=~?") for x in (u.path or "/", u.query))
        plain = unquote(unquote(path))  # twice: some servers decode twice
        if not plain.startswith(self.root) or ".." in plain.split("/") or "\\" in plain or NOT_A_PAGE.search(plain):
            return None
        return urlunsplit((*urlsplit(self.home.url)[:2], path, query, ""))

    def allowed(self, link: str) -> str | None:
        """Like inside(), without the addresses that may change something."""
        if url := self.inside(link):
            u = urlsplit(url)
            if RISKY.search(unquote(unquote(u.path)).removeprefix(self.root) + "?" + unquote(u.query)):
                self.risky.add(u.path)
                return None
        return url


def _finish(missing: list[str], out: list[Finding]) -> list[Finding]:
    if missing:
        raise CheckPartial("; ".join(missing), out)
    return out


def pages(site: Site) -> list[Finding]:
    """Headers and cookies of the other pages. One finding per problem, not one per page."""
    home = site.home
    if 300 <= home.status < 400:
        raise CheckSkipped(f"the start page leads to {_origin(urljoin(home.url, home.get('location')))}, which is not part of this asset")
    found: dict[str, tuple[Finding, list[str]]] = {}
    for r in site.pages[1:]:
        shown = r.status == 200 and "html" in r.get("content-type")
        for f in headers(r):
            if shown or f.rule_id == "web.cookie.flags":
                found.setdefault(f.fingerprint, (f, []))[1].append(urlsplit(r.url).path)
    out = []
    for f, where in found.values():
        more = f" and {len(where) - 5} more" if len(where) > 5 else ""
        f.evidence = f"{f.evidence}\nSeen on {', '.join(where[:5])}{more}".strip()[:1000]
        out.append(f)
    there = [r for r in site.pages if r.status < 400]
    paths = list(dict.fromkeys(urlsplit(r.url).path for r in there))
    dead = f" {len(site.pages) - len(there)} more gave an error, such as a link that leads nowhere." if len(there) < len(site.pages) else ""
    left = f" Left alone, because the address looks as if it changes something: {', '.join(sorted(site.risky)[:10])}." if site.risky else ""
    out.append(Finding(rule_id="web.pages", title="Pages opened", severity="info", location=_origin(home.url),
                       description=f"The scan opened {len(there)} addresses{': ' if paths else ''}{', '.join(paths[:50])}"
                                   f"{' and others' if len(paths) > 50 else ''}.{dead}{left}"[:4000],
                       remediation="Check that nothing important is missing. Pages behind a login, and links that only "
                                   "JavaScript creates, are not found."))
    return _finish(site.missing, out)


SQL_ERROR = re.compile(r"you have an error in your sql syntax|unclosed quotation mark|unterminated quoted string"
                       r"|sqlite3?\.(?:operational|programming)error|ORA-\d{5}|pg_query\(\)|SQLSTATE\[", re.IGNORECASE)
MARK = "unisec7x\"'<q>"


def inputs(c: Client, site: Site) -> list[Finding]:
    params: dict[tuple[str, str], str] = {}
    # Forms only from the start page: on the other pages the scan follows links and submits nothing.
    for url in [*site.links, *filter(None, map(site.allowed, _links(site.home)[1]))]:
        if site.allowed(url):  # the start page itself may be one to leave alone
            for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
                params.setdefault((_shape(urlsplit(url).path), name), url)
    if not params:
        raise CheckSkipped("no query parameters found")
    missing = list(site.missing)
    if len(params) > MAX_PARAMS:
        missing.append(f"tested {MAX_PARAMS} of {len(params)} parameters")
    out = []

    def probe(url: str, name: str, value: str) -> Response:
        u = urlsplit(url)
        q = [(k, value if k == name else v) for k, v in parse_qsl(u.query, keep_blank_values=True)]
        return c.reach(urlunsplit((u.scheme, u.netloc, u.path, urlencode(q), "")))

    def test(shape: str, name: str, url: str):
        path = urlsplit(url).path
        where = f"{_origin(url)}{path}?{name}="

        def add(rule, **kw):  # /item/17 today and /item/18 tomorrow are one problem
            out.append(Finding(rule_id=rule, location=where, dedup_key=f"{rule}|{_origin(url)}{shape}?{name}=" if shape != path else "", **kw))

        r = probe(url, name, MARK)
        if MARK in r.body and "html" in r.get("content-type"):
            add("web.xss.reflected", title=f"Input reflected without encoding: {name}", severity="high", cwe="CWE-79",
                evidence="Harmless marker with quotes and angle brackets came back unchanged",
                description="The parameter is copied into the page as HTML, which usually means reflected cross-site scripting.",
                remediation="Encode output for its HTML context and add a Content-Security-Policy.",
                references=["https://owasp.org/www-community/attacks/xss/"])
        if (m := SQL_ERROR.search(r.body)) and not SQL_ERROR.search(c.get(url).body):
            add("web.sqli.error", title=f"Database error caused by input: {name}", severity="high", cwe="CWE-89", evidence=m[0][:120],
                description="A quote character in the parameter produced a database error, which suggests SQL injection. "
                            "Confirm by reviewing the query.",
                remediation="Use parameterised queries and hide database errors.",
                references=["https://owasp.org/www-community/attacks/SQL_Injection"])
        if re.search(r"next|url|redirect|return|goto|dest|continue", name, re.IGNORECASE):
            r = probe(url, name, "https://unisec-check.invalid/")
            if 300 <= r.status < 400 and r.get("location").startswith("https://unisec-check.invalid"):
                add("web.redirect.open", title=f"Open redirect: {name}", severity="medium", cwe="CWE-601",
                    evidence=f"Location: {r.get('location')}"[:200],
                    description="The site redirects to any address given in the parameter.",
                    remediation="Allow relative paths or a fixed list of destinations only.")

    failed = 0
    for (shape, name), url in list(params.items())[:MAX_PARAMS]:
        try:
            test(shape, name, url)
        except (OSError, http.client.HTTPException):
            failed += 1
            if failed >= 5:
                break
    if failed:
        missing.append(f"{failed} parameters got no answer")
    return _finish(missing, out)


READS = {"GET", "HEAD", "OPTIONS"}
# These can harm the target even with GET, or need a login we do not have.
NUCLEI_SKIP = ("dos,intrusive,fuzz,fuzzing,brute-force,default-login,oast,rce,file-upload,fileupload,authenticated,"
               "time-based-sqli,account-takeover,privesc,register,osint,token-spray")
# GET requests that run a command, remove something, or make the target call an outside server.
NOT_A_READ = re.compile(r"interact\.sh|[?&](?:cmd|command|exec|system)=|delete|reboot|shutdown|reset|logout", re.IGNORECASE)


def only_reads(template: dict) -> bool:
    """True if the template sends nothing but read requests, and only to the target. Anything unclear is refused."""
    if template.get("self-contained") or not isinstance(template.get("http"), list):
        return False
    if template.keys() & {"code", "javascript", "tcp", "network", "headless", "dns", "websocket", "workflows"}:
        return False
    for r in template["http"]:
        if r.get("unsafe") or r.get("race") or r.get("body") or r.get("fuzzing"):
            return False
        if str(r.get("method", "GET")).upper() not in READS:
            return False
        if any(not str(p).startswith(("{{BaseURL}}", "{{RootURL}}")) for p in r.get("path") or []):
            return False
        if NOT_A_READ.search(f"{r.get('path')} {r.get('raw')}"):
            return False
        for raw in r.get("raw") or []:
            lines = [x.strip() for x in str(raw).splitlines() if x.strip()]
            # "@Host:" sends the request somewhere else
            if any(x.startswith("@") and not x.lower().startswith(("@timeout", "@once")) for x in lines):
                return False
            first = next((x for x in lines if not x.startswith("@")), "").split()
            if len(first) < 2 or first[0] not in READS or not first[1].startswith(("/", "{{BaseURL}}", "{{RootURL}}", "{{path}}")):
                return False
    return True


@lru_cache(maxsize=1)
def safe_templates() -> list[str]:
    root = Path(config.ENV("NUCLEI_TEMPLATES_DIR") or Path.home() / "nuclei-templates") / "http"
    out = []
    for p in root.rglob("*.yaml"):
        with contextlib.suppress(OSError, ValueError, yaml.YAMLError, AttributeError, TypeError):
            if only_reads(yaml.load(p.read_text("utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))):
                out.append(str(p))
    return out


def nuclei(c: Client) -> list[Finding]:
    if not tools.available("nuclei"):
        raise CheckSkipped("nuclei is not installed")
    if not (templates := safe_templates()):
        raise CheckSkipped("no nuclei templates found: run nuclei -update-templates")
    with tempfile.TemporaryDirectory() as d:
        chosen = Path(d, "templates.txt")
        chosen.write_text("\n".join(templates), "utf-8")
        # -ni: no callbacks to third-party servers. The time limit leaves room for sites that answer slowly.
        out = tools.run("nuclei", "-u", c.url, "-t", str(chosen), "-jsonl", "-silent", "-duc", "-ni", "-dr", "-rl", "25",
                        "-c", "10", "-timeout", "8", "-etags", NUCLEI_SKIP, "-severity", "low,medium,high,critical",
                        "-omit-raw", ok=(0,), timeout=3600)
    return parse_nuclei(out)


def parse_nuclei(text: str) -> list[Finding]:
    res = []
    for line in filter(None, map(str.strip, text.splitlines())):
        d = json.loads(line)
        info, cls = d.get("info", {}), d.get("info", {}).get("classification") or {}
        first = lambda v: (v[0] if isinstance(v, list) and v else v) or None
        cve, cwe, sev = first(cls.get("cve-id")), first(cls.get("cwe-id")), info.get("severity", "info")
        refs = info.get("reference") or []
        res.append(Finding(
            rule_id=f"nuclei.{d['template-id']}", title=info.get("name", d["template-id"]),
            severity=sev if sev in ("critical", "high", "medium", "low") else "info",
            description=(info.get("description") or info.get("name", "")).strip(),
            remediation=info.get("remediation") or "See the references.", location=d.get("matched-at") or d.get("host", ""),
            evidence=str(d.get("matcher-name") or ""), cve=cve.upper() if cve else None, cwe=cwe.upper() if cwe else None,
            cvss=cls.get("cvss-score") or None, references=[refs] if isinstance(refs, str) else refs))
    return res
