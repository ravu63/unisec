"""Vulnerability intelligence: public CVE data from OSV and NVD, attack data from CISA and FIRST.

Only package names/versions and service names/versions leave the machine. UNISEC_OFFLINE=1 stops that too.
"""
import csv
import gzip
import io
import re
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from . import config
from .schema import CheckSkipped, Finding, severity_from_cvss

OSV = "https://api.osv.dev/v1"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
MAX_CVES_PER_SERVICE = 25
WORDS = {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 4.0, "MEDIUM": 4.0, "LOW": 1.0}


def client() -> httpx.Client:
    if config.offline():
        raise CheckSkipped("UNISEC_OFFLINE is set")
    return httpx.Client(timeout=30, headers={"User-Agent": "unisec"}, transport=httpx.HTTPTransport(retries=2))


def cvss_score(vector: str) -> float | None:
    try:
        cls = CVSS4 if vector.startswith("CVSS:4") else CVSS3 if vector.startswith("CVSS:3") else CVSS2
        return float(cls(vector).scores()[0])
    except (CVSSError, IndexError, ValueError):
        return None


def osv_finding(v: dict, name: str, version: str, where: str) -> Finding:
    """One OSV record -> finding. Shared by the API lookup and the osv-scanner adapter."""
    scores = [s for s in (cvss_score(x.get("score", "")) for x in v.get("severity", [])) if s is not None]
    score, extra = max(scores, default=None), v.get("database_specific") or {}
    word = str(extra.get("severity", "")).upper()
    ids = [v["id"], *v.get("aliases", [])]
    cve = next((i for i in ids if i.startswith("CVE-")), None)
    # Two databases may describe one problem of a bundled library without linking each other: "bundles X, CVE-..."
    named = set(re.findall(r"CVE-\d{4}-\d+", " ".join([*v.get("related", []), v.get("summary") or ""])))
    if not cve and len(named) == 1:
        cve = named.pop()
    fixed = sorted({e["fixed"] for a in v.get("affected", []) if a.get("package", {}).get("name", "").lower() == name.lower()
                    for r in a.get("ranges", []) if r.get("type") != "GIT" for e in r.get("events", []) if "fixed" in e})
    if any(i.startswith("MAL-") for i in ids) or "CWE-506" in (extra.get("cwe_ids") or []):  # not a flaw: the package itself is an attack
        # often one hijacked version of an honest package
        advice = f"Do not install {name} {version}. Remove this version. The record lists {', '.join(fixed)} as fixed." if fixed else f"Do not install {name}. Remove it."
        return Finding(
            rule_id=f"malicious.{v['id']}", title=f"Malicious package: {name} {version}", severity="critical", cwe="CWE-506", cve=cve, cvss=score, location=where,
            description=(v.get("details") or v.get("summary") or "Recorded as malicious.")[:2000], evidence=f"{name}=={version}",
            remediation=f"{advice} If it is installed somewhere, treat all keys and passwords on that computer as stolen.",
            references=[f"https://osv.dev/vulnerability/{v['id']}"], dedup_key=f"malicious|{where}|{name.lower()}|{version}")
    return Finding(
        rule_id=f"dependency.{v['id']}", title=f"{name} {version}: {v.get('summary') or cve or v['id']}",
        severity=severity_from_cvss(score if score is not None else WORDS.get(word)),
        description=(v.get("details") or v.get("summary") or "Known vulnerability.")[:2000],
        remediation=f"Upgrade {name}. Fixed in: {', '.join(fixed)}." if fixed else f"No fixed version is listed. "
                    f"Check the advisory and consider replacing {name}.",
        location=where, evidence=f"{name}=={version}", cve=cve, cvss=score,
        cwe=next(iter(extra.get("cwe_ids") or []), None), references=[f"https://osv.dev/vulnerability/{v['id']}"],
        dedup_key=f"dep|{where}|{name.lower()}|{version}|{cve or v['id']}")


def osv_lookup(packages: list[tuple[str, str, str, str]]) -> list[Finding]:
    """packages: (ecosystem, name, version, file)"""
    out, cache = [], {}
    with client() as c:
        for i in range(0, len(packages), 500):
            batch = packages[i:i + 500]
            r = c.post(f"{OSV}/querybatch", json={"queries": [
                {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v, _ in batch]})
            r.raise_for_status()
            for (_, name, version, where), res in zip(batch, r.json()["results"], strict=True):
                for vid in (v["id"] for v in res.get("vulns", [])):
                    if vid not in cache:
                        d = c.get(f"{OSV}/vulns/{vid}")
                        d.raise_for_status()
                        cache[vid] = d.json()
                    if not cache[vid].get("withdrawn"):
                        out.append(osv_finding(cache[vid], name, version, where))
    return out


def system_lookup(ecosystem: str, packages: dict[tuple[str, str], list[str]], where: str, old: bool = False) -> tuple[list[Finding], int]:
    """(vulnerabilities that an update of the system repairs, number of those without an update)

    old: the system is no longer supported. OSV then drops the records of single CVEs; the announcements (DSA, DLA, USN) stay.
    """
    def ask(package: tuple[str, str]) -> tuple[dict[str, tuple[dict, list[str]]], set[str]]:
        name, version = package
        records, page = [], {}
        while True:
            r = c.post(f"{OSV}/query", json={"package": {"ecosystem": ecosystem, "name": name}, "version": version} | page)
            r.raise_for_status()
            records += [v for v in r.json().get("vulns", []) if not v.get("withdrawn")]
            if not (token := r.json().get("next_page_token")):
                break
            page = {"page_token": token}
        repaired, waiting = {}, set()
        for v in sorted(records, key=lambda v: "CVE-" not in v["id"]):  # the record of a CVE knows more than an announcement
            if "CVE-" not in v["id"] and not old:
                continue
            cves = set(re.findall(r"CVE-\d{4}-\d{4,}", v["id"] if "CVE-" in v["id"] else " ".join(v.get("upstream") or v.get("aliases") or [])))
            fixed = {e["fixed"] for a in v.get("affected", []) if a.get("package", {}).get("ecosystem") == ecosystem and a["package"].get("name") == name
                     for x in a.get("ranges", []) for e in x.get("events", []) if "fixed" in e}
            for cve in sorted(cves):
                if fixed:
                    repaired.setdefault(cve, (v, sorted(fixed)))
                else:
                    waiting.add(cve)
        return repaired, waiting

    out, open_ = [], set()
    with client() as c, ThreadPoolExecutor(6) as pool:
        for ((name, version), installed), (repaired, waiting) in zip(sorted(packages.items()), pool.map(ask, sorted(packages)), strict=True):
            out += [_system_finding(v, cve, name, version, fixed, sorted(set(installed)), where) for cve, (v, fixed) in repaired.items()]
            open_ |= waiting - repaired.keys()
    return out, len(open_)


def _system_finding(v: dict, cve: str, name: str, version: str, fixed: list[str], installed: list[str], where: str) -> Finding:
    score = max((s for s in (cvss_score(x.get("score", "")) for x in v.get("severity", [])) if s is not None), default=None)
    return Finding(
        rule_id=f"image.package.{cve}", title=f"{name} {version}: {cve}", severity=severity_from_cvss(score), cve=cve, cvss=score,
        description=(v.get("details") or "Known vulnerability.")[:2000] + f"\n\nInstalled from it: {', '.join(installed[:10])}.",
        remediation=f"Update {name}. Fixed in: {', '.join(fixed)}.", location=where, evidence=f"{name}=={version}",
        references=[f"https://osv.dev/vulnerability/{v['id']}"], dedup_key=f"image|{where}|{name}|{cve}")


def _ask_nvd(c: httpx.Client, url: str, headers: dict) -> httpx.Response:
    """NVD often refuses one question and answers the next, so a refusal is no reason to lose the whole check."""
    for wait in (10, 30, 60, None):
        try:
            r = c.get(url, headers=headers)
            if wait is None or r.status_code != 429 and r.status_code < 500:
                return r
        except httpx.TransportError:
            if wait is None:
                raise
        time.sleep(wait)


def nvd_lookup(services: list[tuple[str, str]]) -> list[Finding]:
    """services: (location, CPE 2.3 name including a version)"""
    out: list[Finding] = []
    by_cpe: dict[str, list[str]] = {}
    for where, cpe in services:
        by_cpe.setdefault(cpe, []).append(where)
    key = config.ENV("NVD_API_KEY")
    with client() as c:
        for i, (cpe, places) in enumerate(by_cpe.items()):
            if i:
                time.sleep(0.7 if key else 6.5)  # NVD allows 5 requests per 30 s without a key
            r = _ask_nvd(c, f"{NVD}?cpeName={cpe}&isVulnerable", {"apiKey": key} if key else {})
            if r.status_code == 404:
                continue  # NVD does not know this product version
            r.raise_for_status()
            hits = sorted((nvd_finding(v["cve"], cpe) for v in r.json()["vulnerabilities"]),
                          key=lambda f: -(f.cvss or 0))[:MAX_CVES_PER_SERVICE]
            for where in places:
                out += [f.model_copy(update={"location": where, "dedup_key": f"cve|{where}|{f.cve}"}) for f in hits]
    return out


def nvd_finding(cve: dict, cpe: str) -> Finding:
    m = cve.get("metrics", {})
    metric = next((m[k][0] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2") if m.get(k)), None)
    score = metric["cvssData"]["baseScore"] if metric else None
    _, _, _, vendor, product, version, *_ = cpe.split(":")
    return Finding(
        rule_id=f"cve.{cve['id']}", title=f"{product} {version} may be affected by {cve['id']}",
        severity=severity_from_cvss(score), cve=cve["id"], cvss=score, location="", evidence=f"Detected {vendor} {product} {version}",
        cwe=next((d["value"] for w in cve.get("weaknesses", []) for d in w["description"]
                  if d["value"].startswith("CWE-")), None),
        description=next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
        + "\n\nMatched on the version the service reports. Linux distributions often fix a CVE without changing "
          "that version, so confirm the installed package first.",
        remediation=f"Update {product} to a version without this CVE, or confirm that your vendor's fix is installed.",
        references=[f"https://nvd.nist.gov/vuln/detail/{cve['id']}"])


def attack_data(cves: set[str]) -> dict[str, tuple[str | None, float | None]]:
    """CVE -> (date it was listed as exploited, probability of an attack within 30 days).

    Downloads the complete lists: asking for single CVEs would tell others which ones we have.
    """
    with client() as c:
        kev, epss = c.get(KEV, follow_redirects=True), c.get(EPSS, follow_redirects=True)
    kev.raise_for_status()
    epss.raise_for_status()
    exploited = {v["cveID"]: str(v["dateAdded"])[:10] for v in kev.json()["vulnerabilities"]}
    rows = csv.reader(io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(epss.content)), "utf-8"))
    chance = {r[0]: float(r[1]) for r in rows if len(r) == 3 and r[0] in cves}
    if not exploited or (cves and not chance and len(cves) > 20):
        raise ValueError("the attack data has an unexpected form")
    return {cve: (exploited.get(cve), chance.get(cve)) for cve in cves}
