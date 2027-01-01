"""The packages that a project or an image is made of, with their licences, and their export as a CycloneDX list (SBOM)."""
import json
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import quote

import httpx
from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression

from . import intel
from .schema import Component, Finding

DEPS = "https://api.deps.dev/v3/systems"
PYPI = "https://pypi.org/pypi"
MAX_LOOKUPS = 1500
MAX_FAILED = 10  # then the source is unreachable, and waiting for every package could take hours
CLASSIFIERS = {"MIT License": "MIT", "Apache Software License": "Apache-2.0", "ISC License (ISCL)": "ISC",
               "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0", "Python Software Foundation License": "PSF-2.0",
               "The Unlicense (Unlicense)": "Unlicense", "GNU Affero General Public License v3": "AGPL-3.0-only",
               "GNU General Public License v2 (GPLv2)": "GPL-2.0-only", "GNU General Public License v3 (GPLv3)": "GPL-3.0-only"}
UNCLEAR = re.compile(r"(?i)non-standard|noassertion|unknown|see licen[cs]e.*|licen[cs]e|other.*|none|")
WEAK = re.compile(r"(?i)lgpl[\w.+-]*|gnu (?:lesser|library) general public licen[cs]e")
RESTRICTED = re.compile(r"(?i)agpl|affero|sspl|server side public|busl|business source|commons.clause|non-?commercial|-NC\b|elastic|unlicensed\b|proprietary")
COPYLEFT = re.compile(r"(?i)gpl|general public licen[cs]e")


def look_up(found: list[Component]) -> list[str]:
    """Fills in missing licences from PyPI and deps.dev. Returns what did not work."""
    todo = [c for c in found if not c.licence and c.type in ("pypi", "npm", "golang", "maven")]
    failed: list[str] = []

    def ask(part: Component) -> None:
        if len(failed) >= MAX_FAILED:
            return
        name, version = quote(_pypi_name(part.name) if part.type == "pypi" else part.name, safe=""), quote(part.version, safe="")
        try:
            r = c.get(f"{PYPI}/{name}/{version}/json" if part.type == "pypi"
                      else f"{DEPS}/{'go' if part.type == 'golang' else part.type}/packages/{name}/versions/{version}")
            if r.status_code == 404:  # a private package, for example
                return
            r.raise_for_status()
            part.licence = _from_pypi(r.json()["info"]) if part.type == "pypi" else " AND ".join(r.json().get("licenses") or [])
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            failed.append(part.name)

    with intel.client() as c, ThreadPoolExecutor(8) as pool:
        list(pool.map(ask, todo[:MAX_LOOKUPS]))
    gave_up = len(failed) >= MAX_FAILED
    reasons = [f"no answer about the licence of {len(failed)} packages" + ", so the rest was not looked up" * gave_up] if failed else []
    return reasons + ([f"looked up {MAX_LOOKUPS} of {len(todo)} licences"] if len(todo) > MAX_LOOKUPS else [])


def _from_pypi(info: dict) -> str:
    if info.get("license_expression"):
        return info["license_expression"]
    names = [x.rpartition(" :: ")[2] for x in info.get("classifiers") or [] if x.startswith("License :: ") and not x.endswith("OSI Approved")]
    text = (info.get("license") or "").strip()
    if names and not (names == ["BSD License"] and re.match(r"BSD-\d", text)):
        return ", ".join(CLASSIFIERS.get(n, n) for n in names)
    return text if len(text) < 100 and "\n" not in text else ""  # some put the whole text there


def risk(licence: str) -> int:
    """0: no known trouble, 1: strong copyleft, 2: restricts use. "A OR B" lets us choose, "A AND B" does not."""
    def one(text: str) -> int:
        text = WEAK.sub("", text)
        return 2 if RESTRICTED.search(text) else 1 if COPYLEFT.search(text) else 0

    tokens = re.findall(r"[()]|[^\s()]+", licence)
    if not _spdx(licence):
        return one(licence)

    def either() -> int:
        best = every()
        while tokens and tokens[0].upper() == "OR":
            tokens.pop(0)
            best = min(best, every())
        return best

    def every() -> int:
        worst = single()
        while tokens and tokens[0].upper() == "AND":
            tokens.pop(0)
            worst = max(worst, single())
        return worst

    def single() -> int:
        if (t := tokens.pop(0)) == "(":
            value = either()
            tokens.pop(0)
            return value
        value = one(t)
        if tokens and tokens[0].upper() == "WITH":  # an exception that allows ordinary use, such as Classpath
            del tokens[:2]
            return 0 if value == 1 else value
        return value
    return either()


def _spdx(licence: str) -> str | None:
    try:
        return canonicalize_license_expression(licence)
    except InvalidLicenseExpression:
        return None


def flag(found: list[Component]) -> list[Finding]:
    """Licences that need a decision. Not for system packages: using them side by side puts no conditions on a program."""
    out = []
    unclear = [c for c in found if UNCLEAR.fullmatch(c.licence)]
    for c in found:
        if c in unclear or not (level := risk(c.licence)):
            continue
        strict = level == 2
        out.append(Finding(
            rule_id="licence.restricted" if strict else "licence.copyleft", severity="medium" if strict else "low",
            title=f"{'Licence that restricts use' if strict else 'Licence with conditions for sharing'}: {c.name} ({c.licence[:80]})",
            description=("This licence can oblige you to publish your own source code even if people only use your program over a network, or it forbids "
                         "some uses, such as commercial ones." if strict else "If you give your program to others together with this package, you may "
                         "have to publish your own source code under the same licence. Use on your own servers is not affected.")
            + " This is a hint from the name of the licence, not legal advice.",
            remediation="Read the licence and decide whether it fits your project. Otherwise replace the package, or buy another licence if its makers "
                        "offer one. If you only use it while building or testing, it rarely matters. Mark the finding as an accepted risk then.",
            location=c.files[0], evidence=f"{c.name}=={c.version}: {c.licence[:150]}", dedup_key=f"licence|{c.files[0]}|{c.name}|{level}"))
    if unclear:
        out.append(Finding(rule_id="licence.unclear", title="Packages without a clear licence", severity="info", location="all files",
                           description=f"{len(unclear)} of {len(found)}: {', '.join(c.name for c in unclear[:40])}{' and others' if len(unclear) > 40 else ''}.",
                           remediation="Look for the licence in the package itself. Without one, you have no permission to use it."))
    return out


def merge(found: list[Component]) -> list[Component]:
    """One entry for each package and version, with every file that names it."""
    out: dict[str, Component] = {}
    for c in found:
        old = out.setdefault(purl(c), c)
        old.files = sorted({*old.files, *c.files})
        old.licence = old.licence or c.licence
    return list(out.values())


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def purl(c: Component) -> str:
    """The standard name of a package, for example pkg:npm/%40babel/core@7.24.0"""
    name = {"maven": c.name.replace(":", "/"), "pypi": _pypi_name(c.name)}.get(c.type, c.name)
    return f"pkg:{c.type}/{c.system + '/' if c.system else ''}{'/'.join(quote(x, safe='') for x in name.split('/'))}@{quote(c.version, safe='')}"


def cyclonedx(name: str, container: bool, at: datetime, items: list[dict]) -> bytes:
    from .scanners.web import UA
    when = at.replace(microsecond=0).isoformat() + "Z"
    parts = []
    for x in items:
        c = Component(**x)
        part = {"type": "library", "bom-ref": purl(c), "name": c.name, "version": c.version, "purl": purl(c),
                "properties": [{"name": "unisec:file", "value": f} for f in c.files]}
        if not UNCLEAR.fullmatch(c.licence):
            part["licenses"] = [{"expression": spdx}] if (spdx := _spdx(c.licence)) else [{"license": {"name": c.licence}}]
        parts.append(part)
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, name + when)}",  # the same list keeps its number
        "metadata": {"timestamp": when, "component": {"type": "container" if container else "application", "name": name, "bom-ref": "target"},
                     "tools": {"components": [{"type": "application", "name": "unisec", "version": UA.split()[0].split("/")[1]}]}},
        "components": parts}, indent=2, ensure_ascii=False).encode()
