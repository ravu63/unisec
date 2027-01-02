"""Checks a repository for a build pipeline: what is new compared with another commit, in the forms GitHub shows."""
import html
import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import quote

from . import advice, engine, targets, tools
from .scanners import code
from .schema import SEVERITIES, Finding

SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.0, "low": 2.0}
LEVEL = {"critical": "error", "high": "error", "medium": "warning"}


@dataclass
class Result:
    everything: list[Finding]
    new: list[Finding]
    problems: list[str] = field(default_factory=list)  # checks that failed: the result is not complete


def place(f: Finding) -> tuple[str, int]:
    """(path, line)"""
    m = re.fullmatch(r"(.*?)(?: \(commit \w+\)|:(\d+))?", f.location, re.DOTALL)
    return m[1], int(m[2] or 1)


def review(path: str, base: str | None = None, exclude: tuple[str, ...] = ()) -> Result:
    root = targets.check_path(path, local=True)
    if not base:
        found, problems = _scan(root, None)
        return _result(found, found, problems, exclude)
    start, head = tools.merge_base(root, base)
    with tools.tree(root, start) as before, ThreadPoolExecutor(2) as pool:
        old, now = pool.submit(_scan, before, None), pool.submit(_scan, root, {head})
        (was, failed_before), (found, failed) = old.result(), now.result()
        was += [f for f in code.history(root, {start})]
        failed += [f"{p} (in the earlier version)" for p in failed_before]
        # A check that failed on the earlier version would make everything it finds look new.
        blind = {p.split(":")[0] for p in failed_before}
        new = [f for f in compare(was, found, before, root) if f.source not in blind]
    return _result(found, new, failed, exclude)


def _scan(root: Path, tips: set[str] | None) -> tuple[list[Finding], list[str]]:
    found, problems = [], []
    for kind in ("code", "cloud"):
        some, outcome = engine.collect(kind, str(root), skip=("history", "components", "trust-overview", "ai-tokens"))
        found += some
        problems += [f"{name}: {result}" for name, result in outcome.items() if result.startswith("error")]
    if tips:
        found += code.history(root, tips)
    elif (root / ".git").is_dir() and not (root / ".git" / "shallow").exists():
        found += code.history(root)
    return found, problems


def _result(everything, new, problems, exclude) -> Result:
    keep = lambda f: not any(fnmatch(place(f)[0], g) for g in exclude)
    rank = lambda f: (SEVERITIES.index(f.severity), f.location)
    return Result(*(sorted(filter(keep, fs), key=rank) for fs in (everything, new)), problems)


def compare(was: list[Finding], now: list[Finding], before: Path, root: Path) -> list[Finding]:
    """The findings that this change brings. Code that only moved is not new; another value of a secret is."""
    old, new = {_key(f) for f in was}, []
    old_secrets = {v for _, text in tools.files(before) for lines in [text.splitlines()] for i, line in enumerate(lines)
                   for _, v in (code.secrets_at(lines, i) if code.readable(line) else code.secrets_in(line[:2000]))}
    current = {_key(f) for f in now}
    gone: dict[tuple, list[int]] = {}
    for f in was:
        if _key(f) not in current:
            gone.setdefault(_content(f), []).append(SEVERITIES.index(f.severity))
    for f in now:
        values = _secrets_at(root, f) if f.rule_id == "secret" else set()
        if values:
            if values - old_secrets:
                new.append(f)
        elif _key(f) not in old:
            same = [r for r in gone.get(_content(f), []) if r <= SEVERITIES.index(f.severity)]
            if same:
                gone[_content(f)].remove(same[-1])
            else:
                new.append(f)
    return new


def _key(f: Finding) -> tuple | str:
    if f.rule_id.startswith("dependency."):  # an upgrade that does not fix it is not a new problem
        return f.location, f.evidence.rpartition("==")[0].lower(), f.cve or f.rule_id
    return f.fingerprint


def _content(f: Finding) -> tuple:
    return f.rule_id, f.title, f.evidence, f.dedup_key.rpartition("|")[2] if f.rule_id.startswith("trust.") else ""


def _secrets_at(root: Path, f: Finding) -> set[str]:
    path, n = place(f)
    try:
        lines = (root / path).read_text("utf-8", "replace").splitlines()
    except OSError:
        return set()
    return {v for _, v in code.secrets_at(lines, n - 1)} if n <= len(lines) else set()


# --- what GitHub shows ----------------------------------------------------------------------------------------

def sarif(found: list[Finding]) -> str:
    """For the Security tab. GitHub finds out itself what is new there, so it needs everything each time."""
    rules, results = {}, []
    for f in found:
        path, line = place(f)
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "shortDescription": {"text": f.title[:1000]}, "fullDescription": {"text": f.description[:1000] or f.title},
            "help": {"text": f.remediation[:1000] or f.title}, "helpUri": next((r for r in f.references if r.startswith("https://")), None),
            "defaultConfiguration": {"level": LEVEL.get(f.severity, "note")},
            "properties": {"tags": ["security", *([f"external/cwe/{f.cwe.lower()}"] if f.cwe else [])]}
            | ({"security-severity": str(f.cvss or SCORE[f.severity])} if f.severity in SCORE else {})})
        results.append({
            "ruleId": f.rule_id, "level": LEVEL.get(f.severity, "note"), "message": {"text": f"{f.title}. {f.remediation}"[:1000]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(path)}, "region": {
                "startLine": line, "startColumn": 1, "endLine": line, "endColumn": 1}}}]})
        if f.rule_id.startswith("history."):  # for lines that exist, the upload action computes its own and warns about ours
            results[-1]["partialFingerprints"] = {"primaryLocationLineHash": f"{f.fingerprint[:16]}:1"}
    for r in rules.values():
        if not r["helpUri"]:
            del r["helpUri"]
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "unisec", "informationUri": "https://github.com/ravu63/unisec", "rules": list(rules.values())}},
         "results": results}]}, indent=1)


def _md(s: str) -> str:
    """File names and advisories are other people's text: no links, HTML or table borders from them."""
    return re.sub(r"([\\`*_{}\[\]()#+!|~@-])", r"\\\1", html.escape(" ".join(s.split()), quote=False))


def _notes(found: list[Finding]) -> list[Finding]:
    """One entry for each outdated package instead of one for each of its vulnerabilities. Keeps the order."""
    packages: dict[tuple, list[Finding]] = {}
    for f in found:
        if f.rule_id.startswith("dependency.") and "==" in f.evidence:
            packages.setdefault((f.location, f.evidence), []).append(f)
    out = []
    for f in found:
        same = packages.pop((f.location, f.evidence), None) if f.rule_id.startswith("dependency.") else None
        if same and len(same) > 1:
            title, fix = advice.upgrade_text(f.evidence, same)
            out.append(f.model_copy(update={"title": title, "remediation": fix}))
        elif same or not f.rule_id.startswith("dependency.") or "==" not in f.evidence:
            out.append(f)
    return out


def summary(r: Result, compared: bool, limit: int = 50) -> str:
    n, notes = len(r.new), _notes(r.new)
    word = ("new problem" if compared else "problem") + "s" * (n != 1)
    out = [f"## unisec: {n or 'no'} {word}", ""]
    if n:
        out += ["| Severity | Problem | Where | What to do |", "|---|---|---|---|"]
        out += [f"| {f.severity} | {_md(f.title[:200])} | {_md(f.location[:200])} | {_md(f.remediation[:300])} |" for f in notes[:limit]]
        if len(notes) > limit:
            out += ["", f"And {len(notes) - limit} more."]
    if compared:
        out += ["", f"{len(r.everything) - n} problems were there before this change and are not listed."]
    if r.problems:
        out += ["", "**Not complete.** These checks failed, so problems may be missing:", "", *(f"- {_md(p[:300])}" for p in r.problems)]
    return "\n".join(out) + "\n"


def annotations(new: list[Finding], limit: int = 10) -> str:
    """Notes next to the changed lines, as workflow commands. Escaped, or a file name could contain a command."""
    data = lambda s: s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    prop = lambda s: data(s).replace(":", "%3A").replace(",", "%2C")
    out = []
    for f in _notes(new)[:limit]:
        path, line = place(f)
        out.append(f"::{LEVEL.get(f.severity, 'notice')} file={prop(path)},line={line},title={prop(f'unisec: {f.severity}')}::"
                   f"{data(f'{f.title}. {f.remediation}'[:1000])}")
    return "\n".join(out) + "\n" * bool(out)
