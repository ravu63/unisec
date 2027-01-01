"""Checks an API by its own description (OpenAPI 3, Swagger 2). Sends GET requests only, never logs in, and keeps no data
from the answers: findings name the address and the fields, not their content."""
import http.client
import json
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import quote, urlencode, urljoin, urlsplit

import yaml

from ..schema import CheckPartial, CheckSkipped, Finding
from . import web

PLACES = ("openapi.json", "openapi.yaml", "swagger.json", "swagger.yaml", "api/openapi.json", "api/swagger.json", "v3/api-docs",
          "v2/api-docs", "api-docs", "swagger/v1/swagger.json", "api/v1/openapi.json", "docs/openapi.json")
MAX_SPEC = 5_000_000
MAX_PARTS = 1_000_000
MAX_CALLS = 60  # shortcut: fixed limits like those for pages, make them a setting of the asset when somebody has a larger API
MAX_PROBES = 40
SECONDS = 300
# In a described API, GET /orders lists orders. /orders/1/cancel is still left alone.
NOUNS = re.compile(r"(?<![a-z])(?:orders?|payments?|carts?|buyers?)(?![a-z])", re.IGNORECASE)
SECRET = {"password", "passwd", "passwordhash", "hashedpassword", "secret", "clientsecret", "secretkey", "apikey", "accesstoken",
          "refreshtoken", "privatekey", "creditcard", "cardnumber", "ssn", "socialsecuritynumber", "nric", "passportnumber"}
PERSONAL = {"email", "emailaddress", "phone", "phonenumber", "mobile", "mobilenumber", "dateofbirth", "birthdate", "dob", "iban",
            "homeaddress", "streetaddress"}
TRACE = re.compile(r"Traceback \(most recent call last\)|\bat [\w$.]+\([\w$]+\.(?:java|kt|scala):\d+\)|\bat .{1,200}\.(?:js|ts):\d+:\d+"
                   r"|\bat [\w.<>`]+\(.{0,200}\) in .{1,200}:line \d+|(?:Fatal error|Warning|Notice): .{1,200} on line \d+|goroutine \d+ \[")


def _parts(x, known: dict[int, float]) -> float:
    """Size of a description when written out. YAML can name a part many times, so that a few lines stand for billions."""
    if not isinstance(x, (dict, list)):
        return 1
    if id(x) not in known:
        known[id(x)] = float("inf")  # found again below itself: endless
        known[id(x)] = 1 + sum(_parts(v, known) for v in (x.values() if isinstance(x, dict) else x))
    return known[id(x)]


class Stop(Exception):
    """The rest of the addresses must not be asked."""


@dataclass
class Call:
    where: str  # address with {names}, the same in every scan
    template: str
    path: dict[str, str]
    query: dict[str, str]
    optional: list[str]
    login: bool  # the description asks for one

    def url(self, name: str = "", value: str = "") -> str:
        """With name: the same call with another value in one place."""
        path = self.template
        for k, v in self.path.items():
            path = path.replace("{" + k + "}", quote(value if k == name else v, safe=""))
        query = self.query | ({name: value} if name and name not in self.path else {})
        return path + ("?" + urlencode(query) if query else "")


def _map(x) -> dict:
    return x if isinstance(x, dict) else {}


def _list(x) -> list:
    return x if isinstance(x, list) else []


def parse(text: str) -> dict | None:
    """The description, or None if this is something else."""
    if not re.search(r"\b(?:openapi|swagger)[\"']?\s*:", text):
        return None
    try:
        spec = json.loads(text) if text.lstrip().startswith("{") else yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        if _parts(spec, {}) > MAX_PARTS:
            return None
    except (ValueError, yaml.YAMLError, RecursionError):
        return None
    spec = _map(spec)
    return spec if ("openapi" in spec or "swagger" in spec) and isinstance(spec.get("paths"), dict) else None


def _resolve(spec: dict, x) -> dict:
    for _ in range(10):  # references can point to each other
        ref = _map(x).get("$ref")
        if not isinstance(ref, str):
            break
        x = spec
        for part in ref.removeprefix("#/").split("/") if ref.startswith("#/") else ["$none"]:
            x = _map(x).get(part.replace("~1", "/").replace("~0", "~"))
    return _map(x)


def _servers(spec: dict, url: str) -> list[str]:
    if "swagger" in spec:
        u = urlsplit(url)
        schemes = [s for s in _list(spec.get("schemes")) if isinstance(s, str)] or [u.scheme]
        return [f"{s}://{spec.get('host') or u.netloc}{spec.get('basePath') or ''}" for s in schemes]
    out = []
    for s in _list(spec.get("servers")):
        address = str(_map(s).get("url", "/"))
        for name, v in _map(_map(s).get("variables")).items():
            address = address.replace("{" + str(name) + "}", str(_map(v).get("default", "")))
        out.append(address)
    return [urljoin(url, a) for a in out or ["/"]]


def _value(spec: dict, p: dict) -> str:
    """The example from the description, or the simplest value of that type."""
    schema = _resolve(spec, p.get("schema")) or p
    examples = [_resolve(spec, e).get("value") for e in _map(p.get("examples")).values()]
    for v in (p.get("example"), *examples, schema.get("example"), *_list(schema.get("examples")), schema.get("default"), *_list(schema.get("enum"))):
        if isinstance(v, (str, int, float)) and v != "":
            return str(v).lower() if isinstance(v, bool) else str(v)
    if schema.get("format") == "uuid":
        return "00000000-0000-0000-0000-000000000001"
    return {"date": "2024-01-01", "date-time": "2024-01-01T00:00:00Z"}.get(str(schema.get("format")), "false" if schema.get("type") == "boolean" else "1")


def _risky(text: str) -> bool:
    return bool(web.RISKY.search(NOUNS.sub("", text)))


def calls(spec: dict, server: str, left: set[str]) -> Iterator[Call]:
    for path, item in spec["paths"].items():
        item = _resolve(spec, item)
        op = item.get("get")
        if not isinstance(op, dict) or not isinstance(path, str) or not path.startswith("/"):
            continue
        words = re.sub(r"(?<=[a-z])(?=[A-Z])|[-_ ]", "/", str(op.get("operationId", "")))
        if _risky(path) or _risky(words):
            left.add(path)
            continue
        params = {}
        for p in [*_list(item.get("parameters")), *_list(op.get("parameters"))]:
            p = _resolve(spec, p)
            params[str(p.get("in")), str(p.get("name"))] = p
        if any(p.get("required") and place not in ("path", "query") for (place, _), p in params.items()):
            left.add(path)  # needs a header or cookie that we do not have
            continue
        names = re.findall(r"\{([^{}]+)\}", path)
        query = {n: p for (place, n), p in params.items() if place == "query" and not _risky("?" + n + "=")}
        rules = op.get("security", spec.get("security"))
        yield Call(server.rstrip("/") + path, server.rstrip("/") + path, {n: _value(spec, params.get(("path", n), {})) for n in names},
                   {n: _value(spec, p) for n, p in query.items() if p.get("required")}, [n for n, p in query.items() if not p.get("required")],
                   # an empty entry means "or no login"
                   bool(_list(rules)) and all(_map(r) for r in rules))


def _data(r: web.Response) -> bool:
    """An answer with content, not an error message sent as a success."""
    if r.status != 200 or "json" not in r.get("content-type").lower() or r.body.strip() in ("", "{}", "[]", "null", "true", "false", '""'):
        return False
    try:
        d = _map(json.loads(r.body))
    except (ValueError, RecursionError):  # cut off at the size limit
        return True
    return not (d.get("error") or d.get("errors") or d.get("success") is False or str(d.get("status", d.get("code"))) in ("401", "403"))


def _fields(body: str) -> tuple[list[str], list[str]]:
    """Names of secret and personal fields that have a content."""
    names = {n for n in re.findall(r'"([\w-]{2,40})"\s*:\s*(?!null|""|\[\s*\]|\{\s*\}|false|true)', body)}
    plain = {n: re.sub(r"[_-]", "", n).lower() for n in names}
    return sorted(n for n in names if plain[n] in SECRET), sorted(n for n in names if plain[n] in PERSONAL)


def check(c: web.Client, site: web.Site) -> list[Finding]:
    found, missing, left = _find(c, site)
    out: list[Finding] = []
    todo: dict[str, Call] = {}
    for url, spec in found:
        servers = _servers(spec, url)
        server = next((s for s in servers if site.inside(s.rstrip("/") + "/")), None)
        if not server:
            missing.append(f"the API is at {web._origin(servers[0])}{urlsplit(servers[0]).path}, which is not part of this asset"[:200])
            continue
        for call in calls(spec, server, left):
            todo.setdefault(call.where, call)

    def add(rule, call, name="", **kw):
        out.append(Finding(rule_id=rule, location=call.where + (f"?{name}=" if name and name not in call.path else f" ({name})" if name else ""), **kw))

    end, probes = time.monotonic() + SECONDS, 0

    def get(call: Call, *change) -> web.Response | None:
        url = site.inside(call.url(*change))
        # an example value can lead out of the authorised address, or to an action
        if not url or (not change and _risky(url.removeprefix(web._origin(url) + quote(site.root)))):
            return None
        if time.monotonic() > end:
            raise Stop(f"stopped after {SECONDS} seconds")
        time.sleep(web.CRAWL_PAUSE)
        r = c.get(url)
        if r.status == 429:
            raise Stop("the site asked to slow down")
        if r.status in web.NOT_NOW or (r.status >= 500 and not change):  # an outage is not a repair
            raise ConnectionError(f"HTTP {r.status}")
        return r

    def trace(call: Call, r: web.Response, name="") -> None:
        if m := TRACE.search(r.body):
            add("web.api.error-details", call, title="Error message shows how the program works", severity="low", cwe="CWE-209",
                evidence=re.split(r"[\s:(]", m[0])[0] + " ... (program trace)",
                description="The answer contains a program trace" + (f" when {name} has an unexpected value." if name else "."),
                remediation="Log the details on the server and answer with a general message.",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"])

    def look(call: Call) -> str:
        r = get(call)
        if r is None:
            left.add(urlsplit(call.where).path)
            return ""
        trace(call, r)
        secret, personal = _fields(r.body) if _data(r) else ([], [])
        if _data(r) and call.login:
            add("web.api.no-login", call, title="API answers without the login it should ask for", cwe="CWE-306",
                severity="high" if secret or personal else "medium",
                evidence="HTTP 200 with content, sent without a login" + (f". Fields: {', '.join((secret + personal)[:10])}" if secret or personal else ""),
                description="The API's description says that this address needs a login, but it answered without one.",
                remediation="Check the login on the server for this address. If it is meant to be public, say so in the description.",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"])
        elif secret or personal:
            add("web.api.open-data", call, title=f"API gives {'secret' if secret else 'personal'} data to anyone", cwe="CWE-200",
                severity="high" if secret else "medium", evidence=f"Fields: {', '.join((secret + personal)[:10])}",
                description="Without a login, the answer contains fields that usually hold secret or personal data. Judged by their names: "
                            "confirm that they are not meant to be public.",
                remediation="Ask for a login, and leave out fields that the caller does not need.",
                references=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"])
        nonlocal probes
        # behind a login every value gets the same refusal
        for name in [*call.path, *call.query, *call.optional] if r.status not in (401, 403) else []:
            if probes >= MAX_PROBES:
                break
            probes += 1
            bad = get(call, name, web.MARK)
            if bad is None:
                continue
            trace(call, bad, name)
            if (m := web.SQL_ERROR.search(bad.body)) and not web.SQL_ERROR.search(r.body):
                add("web.sqli.error", call, name, title=f"Database error caused by input: {name}", severity="high", cwe="CWE-89", evidence=m[0][:120],
                    description="A quote character in the parameter produced a database error, which suggests SQL injection. "
                                "Confirm by reviewing the query.",
                    remediation="Use parameterised queries and hide database errors.",
                    references=["https://owasp.org/www-community/attacks/SQL_Injection"])
        if _data(r):
            return "answered without a login"
        return "asked for a login" if r.status in (401, 403) or 300 <= r.status < 400 else "gave no data"

    results: dict[str, list[str]] = {}
    failed = 0
    for n, call in enumerate(todo.values()):
        if n >= MAX_CALLS:
            missing.append(f"checked {MAX_CALLS} of {len(todo)} API addresses")
            break
        try:
            if result := look(call):
                results.setdefault(result, []).append(urlsplit(call.where).path)
        except Stop as e:
            missing.append(f"{e} at API address {n + 1} of {len(todo)}")
            break
        except (OSError, http.client.HTTPException):
            failed += 1
        if failed >= 5:
            break
    if failed:
        missing.append(f"{failed} API addresses gave no answer")
    if probes >= MAX_PROBES:
        missing.append(f"tested {MAX_PROBES} API parameters and stopped")
    parts = [f"{len(v)} {k}: {', '.join(v[:15])}{' and others' if len(v) > 15 else ''}." for k, v in sorted(results.items())]
    if left:
        parts.append(f"Left alone, because they may change something or need more than an address: {', '.join(sorted(left)[:15])}.")
    out.append(Finding(rule_id="web.api.checked", title="API addresses checked", severity="info", location=found[0][0],
                       description=" ".join(parts)[:4000] or "The description lists no address that can be read.",
                       remediation="Check that every address that answered without a login is meant to be public. Whether one user can read "
                                   "the data of another was not tested."))
    if missing:
        raise CheckPartial("; ".join(missing), out)
    return out


def _find(c: web.Client, site: web.Site) -> tuple[list[tuple[str, dict]], list[str], set[str]]:
    linked = [u for u in site.links if re.search(r"(?:openapi|swagger|api-docs)[^/?]*(?:\.(?:json|ya?ml))?$", urlsplit(u).path, re.IGNORECASE)]
    base = web._origin(site.home.url) + quote(site.root)
    # the target itself can be the description
    places = [site.home.url, *linked[:5], *(base + p for p in PLACES)]
    found, seen, missing, silent = [], set(), [], 0
    for url in dict.fromkeys(filter(None, map(site.inside, places))):
        try:
            r = c.get(url, limit=MAX_SPEC)
        except (OSError, http.client.HTTPException):
            silent += 1
            if silent >= 3:  # the site is gone, not only this address
                break
            continue
        silent += r.status in web.NOT_NOW
        spec = parse(r.body) if r.status == 200 and r.body not in seen else None
        if spec:
            seen.add(r.body)
            found.append((url, spec))
        elif r.status == 200 and len(r.body) >= MAX_SPEC - 1000:
            missing.append("an API description is too large")
        if len(found) == 3:
            break
    if silent:
        missing.append(f"{silent} places where a description could be gave no answer")
    if not found and silent:
        raise CheckPartial("; ".join(missing), [])
    if not found:
        raise CheckSkipped("no API description found. If there is one, register its address as an asset")
    return found, missing, set()
