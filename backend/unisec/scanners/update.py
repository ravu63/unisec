"""What does an update of an npm or PyPI package newly do? Many bad packages were honest ones until their latest version.

Reads both versions with the package check, and runs neither. What both of them have is told, but not as new.
"""
import contextlib
import hashlib
import io
import re
import tokenize
from collections import Counter
from datetime import date
from pathlib import Path, PurePosixPath

import httpx

from .. import intel, targets
from ..schema import SEVERITIES, CheckPartial, Finding
from . import package, starts, trust
from .package import JS, ON_INSTALL, PROGRAM, Package, _ask, _difference, _sign
from .starts import Repo, as_map
from .trust import NEW, UNFINISHED, UNSURE, clean

MAX_LOOKUPS = 50  # new packages that it needs
YOUNG = 30  # days
ELSEWHERE = re.compile(r"(?i)^(?:git|https?|ssh|file|github|gitlab|bitbucket|gist)[:+]|^[\w.-]+/[\w.-]+|^[\w.-]+@[\w.-]+:")
PY = {".py", ".pyw"}
# What stands before an @ is a name to log in with, not the computer
ADDRESS = re.compile(r"""(?i)\b(?:https?|wss?)://(?:[^\s/\\"'`?#]*@)?([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)|\bhost(?:name)?["']?\s{0,20}[:=]\s{0,20}["'`]([a-z0-9_-]+(?:\.[a-z0-9_-]+)+)["'`:]""")
_LOAD = r"(?:\brequire\s*\(|\bfrom|\bimport\s*+\(?)\s*[\"'`](?:node:)?"
_IMPORT = r"(?m)(?:^|[;:])[ \t]*(?:import|from)[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t\\\r\n]*)*"
_FROM_OS = r"\bfrom[ \t]+os[ \t]+import\b(?:[ \t]*\([^)]{0,500}?|[^\n]{0,500}?)\b"
# What a program can do: (name, in JavaScript, in Python)
ABILITIES = [(name, re.compile(js), re.compile(py)) for name, js, py in (
    ("use the network", _LOAD + r"(?:https?|http2|net|tls|dgram|dns|axios|node-fetch|got|undici|ws|request|superagent)(?:/[\w/-]+)?[\"'`]|(?<![\w$.])(?:(?:globalThis|window|self)\.)?fetch\s*\(|\bXMLHttpRequest\b|\bnew\s+WebSocket\b|\bsendBeacon\s*\(",
     _IMPORT + r"(?:socket|requests|httpx|aiohttp|urllib3|urllib\.request|http\.client|smtplib|ftplib|websockets?|pycurl)\b|\bfrom[ \t]+urllib[ \t]+import[^\n]{0,500}\brequest\b"),
    ("start other programs", _LOAD + r"(?:child_process|execa|cross-spawn|shelljs)[\"'`]|\bBun\.spawn|\bDeno\.(?:Command|run)\b",
     _IMPORT + r"(?:subprocess|pty)\b|" + _FROM_OS + r"(?:system|popen|exec[lv]\w*|spawn\w+|posix_spawn|startfile)\b|\bos\.(?:system|popen|exec[lv]\w*|spawn\w+|startfile)\b|\bcreate_subprocess_(?:exec|shell)\b"),
    ("run text as code", r"(?<![\w$.])(?:(?:globalThis|window)\.)?eval\s*\(|\bnew\s+Function\s*\(|" + _LOAD + r"vm[\"'`]", r"(?<![\w.])(?:exec|eval)\s*\("),
    ("read environment variables, where keys are often kept", r"\bprocess\.env\b(?!\.(?:NODE_ENV|NODE_DEBUG)\b)|\bprocess\[[\"'`]env[\"'`]\]|\benv\b[^{}]{0,300}+\}\s*+(?:=|from)\s*+(?:require\s*\(\s*)?[\"'`]?(?:node:)?process\b|\brequire\s*\(\s*[\"'`](?:node:)?process[\"'`]\s*\)\s*\.\s*env\b", r"\bos\.(?:environ|getenv)\b|" + _FROM_OS + r"(?:environ|getenv)\b"),
    ("name places where keys are kept", *[r"(?:[\"'`/\\]\.(?:ssh|aws|npmrc|pypirc|netrc|git-credentials|kube|docker/config)\b|\bid_(?:rsa|ed25519)\b|\bLogin Data\b|[\"'`]keytar[\"'`])"] * 2))]


def _same(text: str, versions: list[str]) -> str:
    """Files, commands and addresses often contain the version, which says nothing."""
    return re.sub(rf"(?<![\d.])(?:{'|'.join(map(re.escape, sorted(versions, key=len, reverse=True)))})(?!\d)", "*", text)


def _hashes(root: Path) -> dict[str, str]:
    out = {}
    for f in root.rglob("*"):
        if f.is_file():
            with open(f, "rb") as x:
                out[f.relative_to(root).as_posix()] = hashlib.file_digest(x, "sha256").hexdigest()
    return out


class Side:
    """One of the two versions. Its paths are compared without the two versions in them: what is unchanged can still name the old one."""

    def __init__(self, p: Package, root: Path, blocked: list[str], versions: list[str]):
        self.p, self.root, self.versions = p, root, versions
        self.looked, self.checks = package.checks_of(p, root, blocked, self.short)

    def short(self, text: str) -> str:
        return _same(text, self.versions)

    def files(self) -> dict[str, tuple[str, str]]:
        """path without the version -> (path, fingerprint)"""
        out = {}
        # what names the old version goes first: it was kept, and must not look new because of a-1.1.js next to it
        for path, h in sorted(_hashes(self.root).items(), key=lambda x: (_same(x[0], self.versions[:1]) == x[0], x)):
            out[path if (short := self.short(path)) in out else short] = path, h
        return out

    def key(self, f: Finding) -> tuple:
        mark = f.dedup_key.rpartition("|")[2]
        if not f.rule_id.startswith("trust.source-"):  # made from the complete text by trust.Report
            return f.rule_id, mark
        if not f.evidence:  # then only the place says what is meant
            return f.rule_id, self.place(f), mark
        # the evidence is cut and hides keys: then only the fingerprint of the complete one can tell a difference
        vague = f.evidence.endswith("...") or "[re" in f.evidence
        return f.rule_id, self.short(f.evidence), mark if vague else ""

    def place(self, f: Finding) -> str:
        return self.short(f.location.rpartition(":")[0])


def mark(old: Side, before: list[Finding], new: Side, now: list[Finding], known: bool = True) -> list[Finding]:
    """Says of each sign whether the old version had it. Copies are counted, and a worse one is new. known: the old version was compared completely"""
    rank = lambda f: SEVERITIES.index(f.severity)
    left = Counter(x for f in before for x in ((old.key(f), old.place(f), rank(f)), (old.key(f), rank(f))))

    def had(f: Finding, *place: str) -> bool:
        key = new.key(f)
        worse = next((n for n in range(rank(f) + 1) if left[key, *place, n]), None)
        if worse is not None:
            left.subtract({(key, worse), (key, *place, worse)})
        return worse is not None
    signs = [f for f in now if f.severity != "info"]
    rest = [f for f in signs if not had(f, new.place(f))]  # first those that stayed where they are, then those that moved
    fresh = {id(f) for f in rest if not had(f)}
    for f in signs:
        f.description = (f"{f.description} Version {old.p.version} had this too." if id(f) not in fresh else f"{NEW}{new.p.version}. {f.description}" if known
                         else f"{f.description} {UNSURE} {old.p.version} had this too.")
    return now


def _begins(repo: Repo, side: Side) -> dict[tuple[str, str, str], tuple[str, str, str]]:
    """What starts by itself: comparable form -> (when, command, file)"""
    found = [(s.when, s.command, s.file) for s in repo.starts if s.when != "Git hook"]
    scripts = as_map(as_map(_json(repo.texts.get("package.json", ""))).get("scripts"))
    if "binding.gyp" in repo.names and not {"install", "preinstall"} & set(scripts):
        found.append(("npm install (install)", "node-gyp rebuild", "binding.gyp"))  # npm does this by itself
    found += [("every start of Python", "import", path) for path in package.started(repo) if path.endswith(".pth") or package.SITE.search(path)]
    found += [("installing from source", "python setup.py", path) for path in repo.texts if path == "sdist/setup.py"]
    return {(side.short(when), side.short(command), "package.json" if file == "binding.gyp" else side.short(file)): (when, command, file) for when, command, file in found}  # the same start, written out or not


def _json(text: str):
    try:
        return starts.parse_json(text)
    except (ValueError, RecursionError):
        return {}


NOTE_JS = re.compile(r"""(?m)^(?<!\\\n)(?<!\\\r\n)(?:[^\S\n]*/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)|[^"'`/\\\n]*//[^\r\n\u2028\u2029]*)""")
LOOSE = re.compile(r"\A\ufeff?#!|\brequire\s*\(|\bexports\b\s*[.=\[]|\bfunction\b[^\n(]{0,100}\([^\n)]{0,300}\)\s*\{|=>\s*[{(]")


def _blank(text: str) -> str:
    return re.sub(r"[^\r\n]", " ", text)


def _kind(path: str, text: str, npm: bool) -> str:
    """The ending that says what this program is, or nothing. Node takes a file without one for JavaScript."""
    if end := PurePosixPath(path).suffix.lower():
        return end if end in PROGRAM else ""
    if npm:
        return ".js" if LOOSE.search(text) or any(js.search(text) for _, js, _ in ABILITIES) else ""
    return "" if not text.startswith("#!") else ".py" if "python" in text[:200].partition("\n")[0] else ".sh"


def _code(text: str, kind: str) -> str:
    """The program with blanks in place of its comments. Where it is not certain that something is one, it stays."""
    if kind in PY:
        return _python_code(text)
    if kind not in JS:
        return re.sub(r"(?m)^[ \t]*(?:#|//)[^\r\n]*", lambda m: _blank(m[0]), text)
    quoted = text.find("`")  # between these, code can stand in what looks like a comment

    def note(m: re.Match) -> str:
        block = m[0].lstrip().startswith("/*")
        sure = m[0].endswith("*/") if block else "*/" not in m[0]
        if not sure or -1 < quoted < m.start() and ("`" in m[0] or "${" in m[0]):
            return m[0]
        return _blank(m[0]) if block else m[0].partition("//")[0] + _blank("//" + m[0].partition("//")[2])
    return NOTE_JS.sub(note, text)


def _python_code(text: str) -> str:
    """Also without the descriptions of modules, classes and functions, unless the program can read them"""
    text = re.sub(r"\r(?!\n)", "\n", text)  # Python ends a line there too
    if len(text) > 1_000_000 or max(map(len, text.splitlines()), default=0) > trust.LONG_LINE:
        return text
    lines = io.StringIO(text)
    begins, readable, notes, before, last = [0], re.search(r"__doc__|getdoc", text), [], None, None
    for line in lines:
        begins.append(begins[-1] + len(line))
    lines.seek(0)
    with contextlib.suppress(tokenize.TokenError, SyntaxError, ValueError):  # the rest then stays as it is
        for t in tokenize.generate_tokens(lines.readline):
            if t.type == tokenize.COMMENT:
                notes.append(t)
            elif t.type != tokenize.NL:
                if t.type == tokenize.NEWLINE and last and last.type == tokenize.STRING and before in (None, tokenize.INDENT) and not readable:
                    notes.append(last)
                before, last = last and last.type, t
    out, at = [], 0
    for t in sorted(notes, key=lambda t: t.start):
        begin, end = (begins[row - 1] + col for row, col in (t.start, t.end))
        out += [text[at:begin], _blank(text[begin:end])]
        at = end
    return "".join([*out, text[at:]])


def abilities(repo: Repo, npm: bool) -> dict[str, dict[str, re.Match]]:
    out = {name: {} for name, *_ in ABILITIES}
    for path, text in repo.texts.items():
        kind = _kind(path, text, npm)
        if kind not in JS | PY or re.search(r"\.d\.[cm]?ts$", path):
            continue
        rules = [(name, js if kind in JS else py) for name, js, py in ABILITIES]
        if not any(rule.search(text.replace("\r", "\n")) for _, rule in rules):  # reading the comments takes longer
            continue
        program = _code(text, kind)
        for name, rule in rules:
            if m := rule.search(program):
                out[name][path] = m
    return out


def _new_abilities(before: Repo, now: Repo, new: Side) -> list[Finding]:
    npm = new.p.ecosystem == "npm"
    had, has = abilities(before, npm), abilities(now, npm)
    main = lambda found: {p: m for p, m in found.items() if not trust.PACKAGE_SAMPLE.search(p)}
    # reaching the network is ordinary, and so is reading a setting. Both at once in one file is how keys leave
    others = lambda name, p: [n for n in has if n != name and p in has[n] and "use the network" in (n, name)]
    fresh = {}
    for name in has:
        # what only the tests did before is new in the program itself
        if places := (main(has[name]) if not main(had[name]) else {}) or (has[name] if not had[name] else {}):
            fresh[name] = places
        elif not main(had[name]):  # tests are ordinary, but bundled code must not hide behind those of the old version
            known = {new.short(p) for p in had[name]}
            if places := {p: m for p, m in has[name].items() if new.short(p) not in known and others(name, p)}:
                fresh[name] = places
    out = []
    for name, places in fresh.items():
        path = max(sorted(places), key=lambda p: len(others(name, p)))
        m, together = places[path], others(name, path)
        text = now.texts[path]
        f = _sign("update-ability", "medium" if together and main({path: m}) else "low", f"The update can {name}", path,
                  f"{NEW}{new.p.version}. No program of the old version did this outside of tests and examples, as far as can be seen." + (f" The same file can also {' and '.join(together)}." if together else ""),
                  trust._cut(text, max(text.rfind("\n", 0, m.end()) + 1, m.start() - 60), m.end() + 100).partition("\n")[0])
        f.dedup_key += name  # one line can do several things
        f.location = f"{clean(path, 1000)}:{text.count(chr(10), 0, m.start()) + 1}"
        out.append(f)
    return out


def _new_starts(old: Side, new: Side, before: Repo, now: Repo, files: tuple[dict, dict]) -> list[Finding]:
    had = _begins(before, old)
    fresh, out, named = [x for key, x in _begins(now, new).items() if key not in had], [], set()
    for when, command, path in fresh:
        named |= {path} | starts.targets(now, starts.Start(when, command, path))
        out.append(_sign("update-start", "medium" if when.startswith(("npm", "every")) else "low", "The update starts something by itself that the old version did not", path,
                         f"{NEW}{new.p.version}. Starts with: {when}. Nobody has to call it.", command))
    begun, prints = {old.short(p) for p in package.started(before)}, dict(files[1].values())
    for path in sorted(package.started(now)):
        short = new.short(path)
        if short not in begun and path not in named:
            out.append(_sign("update-start", "medium", "The update starts something by itself that the old version did not", path, f"{NEW}{new.p.version}. The old version had the command for it, but not this program.", path))
        was = files[0].get(short)
        if short not in begun or not was or was[1] == prints.get(path):
            continue
        a, b = before.texts.get(was[0]), now.texts.get(path)
        end = PurePosixPath(path).suffix.lower()
        line, built = _difference(a, b, end) if a is not None and b is not None else ("It cannot be read", False)
        if not line and (gone := _difference(b, a, end)[0]):  # such as a check of what was downloaded
            line = f"No longer there: {gone}"
        if line:
            out.append(_sign("update-start-changed", "low" if built or path == "sdist/setup.py" else "medium", "A program that starts by itself has changed", path,
                             f"{NEW}{new.p.version}. It runs on installation, or with every start of Python. Another version number alone would not be named here.", line))
    return out


def _needs(side: Side, repo: Repo) -> dict[str, str]:
    """Also from the package.json inside, which can say something else than the registry"""
    own = as_map(_json(repo.texts.get("package.json", ""))) if side.p.ecosystem == "npm" else {}
    extra = {k for k, v in as_map(own.get("peerDependenciesMeta")).items() if as_map(v).get("optional")}  # npm does not install these
    named = {str(k): str(v) for d in ("dependencies", "optionalDependencies", "peerDependencies") for k, v in as_map(own.get(d)).items() if d != "peerDependencies" or k not in extra}
    out = {}
    for name, version in [*named.items(), *side.p.needs.items()]:
        if m := re.match(r"npm:((?:@[^/@]+/)?[^/@]+)", version):  # another package under this name
            name = m[1]
        name = name if side.p.ecosystem == "npm" else re.sub(r"[-_.]+", "-", name).lower()
        if name not in out or not ELSEWHERE.search(out[name]):  # if the two differ, the worse one
            out[name] = version
    return out


def _locked(repo: Repo) -> dict[str, str]:
    """What npm-shrinkwrap.json, which npm also follows in a package, loads from outside the registry: package -> address"""
    d, out = as_map(_json(repo.texts.get("npm-shrinkwrap.json", ""))), {}
    left = [("", as_map(d.get("packages")) or as_map(d.get("dependencies")))]
    while left:
        above, some = left.pop()
        for name, x in some.items():
            x, path = as_map(x), f"{above}{name}"
            address = next((str(x[k]) for k in ("resolved", "version") if ELSEWHERE.search(str(x.get(k) or ""))), "")
            if address and not x.get("dev") and not re.match(r"https?://registry\.(?:npmjs\.org|yarnpkg\.com)/", address):
                out[path] = address
            if inner := as_map(x.get("dependencies")) if "packages" not in d else {}:
                left.append((f"{path} > ", inner))
    return out


def _born(c, ecosystem: str, name: str) -> tuple[str, bool]:
    """(day of its first version, whether the latest one starts something on installation)"""
    if ecosystem == "npm":
        d = _ask(c, f"https://registry.npmjs.org/{package.quote(name, safe='@')}")
        latest = as_map(as_map(d.get("versions")).get(str(as_map(d.get("dist-tags")).get("latest"))))
        return str(as_map(d.get("time")).get("created") or "")[:10], bool(set(ON_INSTALL) & set(as_map(latest.get("scripts"))))
    d = _ask(c, f"https://pypi.org/pypi/{package.quote(name, safe='')}/json")
    return min((str(as_map(f).get("upload_time"))[:10] for files in as_map(d.get("releases")).values() for f in files), default=""), False


def _days(a: str, b: str) -> int | None:
    try:
        return (date.fromisoformat(b) - date.fromisoformat(a)).days
    except ValueError:
        return None


def _new_needs(old: Side, new: Side, before: Repo, now: Repo) -> tuple[list[Finding], list[str], int]:
    """(signs, names of the new packages, how many of them were not looked up)"""
    had, has = _needs(old, before), _needs(new, now)
    where, out = "package.json" if new.p.ecosystem == "npm" else "METADATA", []
    far = {n for n, v in has.items() if new.p.ecosystem == "npm" and had.get(n) != v and ELSEWHERE.search(v)}
    for name in sorted(far):
        out.append(_sign("update-needs", "medium", "The update installs a package from outside the registry", where, f"{NEW}{new.p.version}. What is there can change at any time.", f"{name}: {has[name]}"))
    known = _locked(before)
    if new.p.ecosystem == "npm" and (locked := sorted(f"{n}: {a}" for n, a in _locked(now).items() if known.get(n) != a)):
        out.append(_sign("update-needs", "medium", "The update installs a package from outside the registry", "npm-shrinkwrap.json", f"{NEW}{new.p.version}. What is there can change at any time.", ", ".join(locked)))
    added, ordinary = sorted(set(has) - set(had) - far), []
    unasked = max(0, len(added) - MAX_LOOKUPS)
    with intel.client() as c:
        for name in added[:MAX_LOOKUPS]:
            try:
                born, runs = _born(c, new.p.ecosystem, name)
            except targets.TargetError:
                out.append(_sign("update-needs", "medium", "The update needs a package that does not exist in the registry", where, f"{NEW}{new.p.version}. Somebody else could register this name.", name))
                continue
            except (httpx.HTTPError, httpx.InvalidURL, ValueError, TypeError, AttributeError):  # a name that no registry takes, or no answer: this must not hide the other signs
                unasked += 1
                continue
            age, installs = _days(born, new.p.published), " It starts something on installation." if runs else ""
            if age is not None and age < YOUNG:
                out.append(_sign("update-needs", "medium", "The update needs a package that was brand new", where,
                                 f"{NEW}{new.p.version}. Its first version is from {born}. Attackers often create such a package just before they use it.{installs}"
                                 f" Its code was not read: unisec trust {new.p.ecosystem.lower()}:{clean(name)} does that.", name))
            else:
                ordinary.append(f"{name} (since {born or 'an unknown day'}{', starts something on installation' if runs else ''})")
    if ordinary:
        out.append(_sign("update-needs", "low", "The update needs other packages", where, f"{NEW}{new.p.version}. Their code was not read. Look at those that you do not know. {trust._list('New', ordinary, 30)}", ", ".join(ordinary)))
    return out, sorted({*added, *far}), unasked


def _addresses(repo: Repo, programs: bool, npm: bool) -> dict[str, str]:
    """Computers that are named, and where. programs: only in code, first in that which is no test or example"""
    out = {}
    for path, text in sorted(repo.texts.items(), key=lambda x: bool(trust.PACKAGE_SAMPLE.search(x[0]))):
        if not ADDRESS.search(text) or programs and not (kind := _kind(path, text, npm)):
            continue
        for m in ADDRESS.finditer(_code(text, kind) if programs else text):
            out.setdefault((m[1] or m[2]).lower(), path)
    return out


def compare(old: Side, new: Side) -> list[Finding]:
    (before, _), (now, _) = old.looked(), new.looked()
    files = old.files(), new.files()
    needs, added, unasked = _new_needs(old, new, before, now)
    out = _new_starts(old, new, before, now, files) + _new_abilities(before, now, new) + needs
    hidden = {old.short(x) for x in before.blocked}
    for path in now.blocked:
        if new.short(path) not in hidden:  # blanks are enough to make a file too large, and then no rule sees what is in it
            out.append(_sign("update-unread", "medium", "The update has a file that matters and that cannot be read", path, f"{NEW}{new.p.version}. It is too large or could not be opened, which was not so in the old version.", ""))
    if old.p.proof and not new.p.proof:
        out.append(_sign("update-proof", "low", "The update has no proof of its source any more", "package.json",
                         f"{NEW}{new.p.version}. npm could prove from which source the old version was built. Stolen accounts often publish without it, but so do some honest authors.", ""))
    npm = new.p.ecosystem == "npm"
    known = _addresses(before, False, npm)
    hosts = [f"{h} ({p})" for h, p in sorted(_addresses(now, True, npm).items(), key=lambda x: (bool(trust.PACKAGE_SAMPLE.search(x[1])), x)) if h not in known]
    contents = {h for _, h in files[0].values()}
    fresh = [files[1][k][0] for k in files[1] if k not in files[0] and files[1][k][1] not in contents]  # not those that only moved
    changed = [files[1][k][0] for k in files[1] if k in files[0] and files[0][k][1] != files[1][k][1]]
    gone = [files[0][k][0] for k in files[0] if k not in files[1]]
    program = lambda paths: sorted(p for p in paths if _kind(p, now.texts.get(p, ""), npm))
    was_unread = {old.short(x) for x in before.unread}
    unread = [x for x in now.unread if new.short(x) not in was_unread]
    day = lambda p: f"{clean(p.version)} ({p.published or 'unknown day'})"
    who = f"Published by {clean(new.p.publisher)}, before by {clean(old.p.publisher)}" if old.p.publisher != new.p.publisher and new.p.publisher else ""
    backwards = (_days(old.p.published, new.p.published) or 0) < 0
    text = (f"{len(fresh)} files are new, {len(changed)} changed, {len(gone)} are gone. Signs that begin with \"{NEW.strip()}\" were not there before. "
            "Only what the two packages contain was compared, not what they download later or the code of the packages they need.")
    if backwards:
        text += " The second version was published before the first one: if you meant the other direction, swap them."
    lists = [trust._list("New packages that it needs", added, 15), trust._list("New addresses in its programs", hosts, 15), who, trust._list("New programs", program(fresh), 15),
             trust._list("Changed programs", program(changed), 15), trust._list("New, and not read", unread, 10)]
    out.append(Finding(rule_id="update.overview", title=f"{clean(new.p.name)}, from {day(old.p)} to {day(new.p)}: what is new", severity="info", location="whole package", description=text,
                       evidence="\n".join(filter(None, lists)) or "Nothing that matters here", remediation="Most bad updates are found within days. If you are not in a hurry, wait a little.", dedup_key="update|overview"))
    if unasked:
        raise CheckPartial(f"{UNFINISHED}: {unasked} new packages that it needs were not looked up", out)
    if before.stopped or before.blocked:
        raise CheckPartial(f"a part of {old.p.version} could not be read, so more may look new than is: {clean(before.stopped or before.blocked[0], 100)}", out)
    return out


def _marked(name: str, old: Side, new: Side) -> list[Finding]:
    def signs(side: Side) -> tuple[list[Finding], CheckPartial | None]:
        try:
            return side.checks[name](), None
        except CheckPartial as e:
            return e.findings, e
    now, partial = signs(new)
    before, known = [], True
    if any(f.severity != "info" for f in now):  # otherwise there is nothing to compare, and the source of the old version is not needed
        known = False
        with contextlib.suppress(Exception):
            before, missing = signs(old)
            # without a tag, for example, the old version was not compared with its source
            known = not missing and (name != "source" or any(f.rule_id == "source.overview" and f.title.startswith("Compared") for f in before))
    kept, shown = Counter(), []
    for f in sorted(mark(old, before, new, now, known), key=lambda f: SEVERITIES.index(f.severity)):
        place = f.rule_id, new.place(f)
        if f.severity == "info" or f.description.startswith(NEW) or kept[place] < 5:  # of the old ones, the worst five are enough
            shown.append(f)
            kept[place] += 1
    if partial:
        partial.findings = shown
        raise partial
    if not known:
        raise CheckPartial(f"{old.p.version} could not be checked completely, so it is not known of every sign whether it is new", shown)
    return shown


def _malware(old: Side, new: Side) -> list[Finding]:
    out = new.checks["malicious-packages"]()
    before = old.checks["malicious-packages"]()
    known = {f.rule_id for f in before}
    for f in out:
        f.description = f"{f.description} Version {old.p.version} had this too." if f.rule_id in known else f"{NEW}{new.p.version}. {f.description}"
    for f in before:  # a reason for the update, not against it
        out.append(f.model_copy(update={"rule_id": f.rule_id.replace("malicious.", "old-version."), "title": f"The old version {old.p.version} is recorded as malware", "location": "old version", "dedup_key": "update|old|" + f.rule_id}))
    return out


@contextlib.contextmanager
def checks(first: str, second: str):
    found = []
    for target in (first, second):
        try:
            found.append(package.find(target))
        except targets.TargetError as e:
            raise targets.TargetError(f"{target}: {e}") from e
    if found[0].version == found[1].version:
        raise targets.TargetError(f"Both are version {clean(found[0].version)}, so there is nothing to compare")
    with package.opened(found[0]) as a, package.opened(found[1]) as b:
        versions = [p.version for p in found]
        old, new = Side(*a, versions), Side(*b, versions)
        yield {"update": lambda: compare(old, new)} | new.checks | {
            "trust": lambda: _marked("trust", old, new), "source": lambda: _marked("source", old, new), "malicious-packages": lambda: _malware(old, new)}
