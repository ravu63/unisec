"""Source code checks: insecure patterns, secrets and vulnerable dependencies. Nothing in the code is executed."""
import contextlib
import hashlib
import json
import math
import re
import tomllib
from collections.abc import Iterator
from pathlib import Path

from defusedxml import ElementTree
from packaging.requirements import InvalidRequirement, Requirement

from .. import components, config, intel, tools
from ..schema import CheckPartial, CheckSkipped, Component, Finding

LANG = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
        ".ts": "javascript", ".tsx": "javascript", ".java": "java", ".go": "go"}

# id, language, pattern, title, CWE, severity, fix
PATTERNS = [
    ("py.eval", "python", r"(?<![\w.])(?:eval|exec)\((?!\s*['\"][^'\"]*['\"]\s*\))", "Dynamic code execution", "CWE-95", "high",
     "Use ast.literal_eval or an explicit parser."),
    ("py.shell", "python", r"shell\s*=\s*True|\bos\.(?:system|popen)\(", "Command run through a shell", "CWE-78", "high",
     "Pass a list of arguments to subprocess.run without shell=True."),
    ("py.pickle", "python", r"\b(?:c?[pP]ickle|marshal|dill)\.loads?\(", "Unsafe deserialisation", "CWE-502", "high",
     "Use JSON or another format that cannot carry code."),
    ("py.yaml", "python", r"\byaml\.(?:unsafe_load|full_load|load)\((?!.*Safe)", "Unsafe YAML loading", "CWE-502", "high",
     "Use yaml.safe_load."),
    ("py.sql", "python", r"\.execute(?:many)?\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:%(?!s)|\+|\.format\())",
     "SQL built from strings", "CWE-89", "high", "Pass values as query parameters."),
    ("py.tls", "python", r"verify\s*=\s*False|_create_unverified_context", "TLS verification disabled", "CWE-295", "high",
     "Remove the option, or trust a specific CA certificate."),
    ("py.debug", "python", r"\.run\(.*debug\s*=\s*True|\bapp\.debug\s*=\s*True|^DEBUG\s*=\s*True|\[['\"]DEBUG['\"]\]\s*=\s*True",
     "Debug mode enabled", "CWE-489", "medium",
     "Turn debug mode off outside development."),
    ("py.hash", "python", r"hashlib\.(?:md5|sha1)\((?!.*usedforsecurity\s*=\s*False)", "Weak hash function", "CWE-328", "low",
     "Use SHA-256, or a password hash such as scrypt for passwords."),
    ("py.random", "python", r"(?i)\w*(?:otp|token|passw|secret)\w*['\"]?\]?\s*=(?!=).*\brandom\.(?:randint|random|choices?|sample|randrange)\(",
     "Predictable random value used as a secret", "CWE-330", "medium", "Use the secrets module, for example secrets.randbelow."),
    ("py.tmp", "python", r"tempfile\.mktemp\(", "Unsafe temporary file", "CWE-377", "medium", "Use NamedTemporaryFile."),
    ("js.eval", "javascript", r"(?<![\w.])eval\(|new Function\(", "Dynamic code execution", "CWE-95", "high",
     "Use JSON.parse or explicit logic."),
    ("js.exec", "javascript", r"\bexec(?:Sync)?\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", "Command built from strings",
     "CWE-78", "high", "Use execFile with an argument list."),
    ("js.html", "javascript", r"\.(?:inner|outer)HTML\s*\+?=(?!=)|dangerouslySetInnerHTML|document\.write\(",
     "Raw HTML inserted into the page", "CWE-79", "medium", "Use textContent, or sanitise the HTML first."),
    ("js.sql", "javascript", r"\.query\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", "SQL built from strings", "CWE-89", "high",
     "Pass values as query parameters."),
    ("js.tls", "javascript", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "TLS verification disabled",
     "CWE-295", "high", "Remove the option, or trust a specific CA certificate."),
    ("js.hash", "javascript", r"createHash\(\s*['\"](?:md5|sha1)['\"]", "Weak hash function", "CWE-328", "low", "Use SHA-256."),
    ("java.sql", "java", r"\.(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery)\(\s*\"[^\"]*\"\s*\+",
     "SQL built from strings", "CWE-89", "high", "Use PreparedStatement parameters."),
    ("java.exec", "java", r"Runtime\.getRuntime\(\)\.exec\(", "Operating system command", "CWE-78", "medium",
     "Use ProcessBuilder with a fixed command and separate arguments."),
    ("java.deserialize", "java", r"new ObjectInputStream\(|\.readObject\(\)", "Unsafe deserialisation", "CWE-502", "high",
     "Use JSON, or set an ObjectInputFilter."),
    ("java.hash", "java", r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"", "Weak hash function", "CWE-328", "low",
     "Use SHA-256."),
    ("java.cipher", "java", r"Cipher\.getInstance\(\s*\"(?:DES|RC4|[^\"]*/ECB/|AES\")", "Weak encryption", "CWE-327", "high",
     "Use AES/GCM/NoPadding."),
    ("java.tls", "java", r"NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER", "TLS verification disabled", "CWE-295", "high",
     "Use the default host name verifier."),
    ("go.exec", "go", r"exec\.Command\(\s*\"(?:sh|bash|cmd)\"", "Command run through a shell", "CWE-78", "high",
     "Call the program directly with separate arguments."),
    ("go.sql", "go", r"\.(?:Query|QueryRow|Exec)(?:Context)?\([^)]*(?:fmt\.Sprintf\(|\"\s*\+)", "SQL built from strings",
     "CWE-89", "high", "Use query placeholders."),
    ("go.tls", "go", r"InsecureSkipVerify\s*:\s*true", "TLS verification disabled", "CWE-295", "high", "Remove the option."),
    ("go.hash", "go", r"\b(?:md5|sha1)\.(?:New|Sum)\(", "Weak hash function", "CWE-328", "low", "Use crypto/sha256."),
    ("go.html", "go", r"template\.HTML\(", "HTML escaping bypassed", "CWE-79", "medium", "Let html/template escape the value."),
]
PATTERNS = [(i, lang, re.compile(rx), *rest) for i, lang, rx, *rest in PATTERNS]
COMMENT = re.compile(r"\s*(?:#|//|\*|/\*)")

SECRETS = [(n, re.compile(rx)) for n, rx in (
    ("AWS access key", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ("Private key", r"(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----)"),
    ("GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})"),
    ("GitLab token", r"\b(glpat-[A-Za-z0-9_-]{20,})"),
    ("Slack token", r"\b(xox[abprs]-[A-Za-z0-9-]{10,})"),
    ("Stripe key", r"\b([rs]k_live_[A-Za-z0-9]{16,})"),
    ("Google API key", r"\b(AIza[0-9A-Za-z_-]{35})"),
    ("AI provider key", r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,})"),
    ("Azure storage key", r"AccountKey=([A-Za-z0-9+/]{80,}={0,2})"),
    ("Service key", r"\bKEY\s*=\s*['\"]([0-9a-f]{32}|[A-Za-z0-9+/]{43,}={0,2})['\"]"),
    ("Signing key", r"(?:SECRET_KEY['\"]?\]?\s*=\s*|(?:Serializer|Signer)\(\s*)['\"]([^'\"]{4,})['\"]"),
    ("Password in URL", r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s@/'\"${}<>]{4,})@(?!localhost|127\.0\.0\.1|host\b|[\w.-]*example\.)"),
)]
ASSIGNED = re.compile(r"(?i)(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|credential)\w*['\"]?\]?\s*[:=]\s*"
                      r"(?:['\"]([^'\"\s]{8,})['\"]|([^\s'\"#;,(){}\[\]]{12,})\s*$)")
# "next_token", and settings.db_password without quotes: names, not values
NAME = re.compile(r"[A-Za-z]+(?:_[A-Za-z]+)+|[A-Za-z_]\w*(?:\.\w+)+")
PLACEHOLDER = re.compile(r"(?i)\*\*\*|example|change.?me|placeholder|your[ _-]|xxx|dummy|<.*>|\$\{|\{\{|process\.env|os\.environ|getenv")


def _entropy(s: str) -> float:
    return -sum(p * math.log2(p) for p in (s.count(c) / len(s) for c in set(s)))


def secrets_in(line: str) -> list[tuple[str, str]]:
    hits = [(name, m[1]) for name, rx in SECRETS for m in rx.finditer(line)
            if name != "Signing key" or not PLACEHOLDER.search(m[1])]
    if not hits:
        for m in ASSIGNED.finditer(line):
            value = m[1] or m[2]
            # unquoted values (.env, YAML) need more proof, or ordinary code would match
            if not PLACEHOLDER.search(value) and not NAME.fullmatch(value) and _entropy(value) >= (3.0 if m[1] else 3.5) and (m[1] or re.search(r"\d", value)):
                hits.append(("Hard-coded credential", value))
    return hits


def redact(line: str) -> str:
    for _, value in secrets_in(line):
        line = line.replace(value, "[redacted]")
    return line.strip()[:200]


def line_key(lines: list[str], n: int) -> str:
    """Identify a line by its text, so that findings keep their history when code above them moves."""
    text = lines[n - 1].strip() if 0 < n <= len(lines) else ""
    nth = sum(1 for x in lines[:n - 1] if x.strip() == text)
    return f"{hashlib.sha256(text.encode()).hexdigest()[:20]}#{nth}"


@contextlib.contextmanager
def checks(target: str, _ports: str | None = None):
    from . import trust  # here, because it uses this module
    with tools.checkout(target, history=True) as root:
        yield trust.checks_for(root) | {
            "code-patterns": lambda: patterns(root),
            "secrets": lambda: secrets(root),
            "history": lambda: history(root),
            "dependencies": lambda: dependencies(root),
            "components": lambda: parts(root),
            "semgrep": lambda: semgrep(root),
            "gitleaks": lambda: gitleaks(root),
        }


def patterns(root: Path) -> Iterator[Finding]:
    for path, text in tools.files(root):
        lang = LANG.get(Path(path).suffix.lower())
        lines = text.splitlines()
        for n, line in enumerate(lines, 1) if lang else ():
            if len(line) > 2000 or COMMENT.match(line):  # minified or commented out
                continue
            for rid, rule_lang, rx, title, cwe, sev, fix in PATTERNS:
                if rule_lang == lang and rx.search(line):
                    yield code_finding(f"code.{rid}", title, sev, cwe, f"{title} found in {lang} code.", fix, path, lines, n)


def code_finding(rule, title, sev, cwe, desc, fix, path, lines, n) -> Finding:
    return Finding(rule_id=rule, title=title, severity=sev, cwe=cwe, description=desc, remediation=fix,
                   location=f"{path}:{n}", evidence=redact(lines[n - 1]) if 0 < n <= len(lines) else "",
                   dedup_key=f"code|{cwe or rule}|{path}|{line_key(lines, n)}")


def secret_finding(name: str, path: str, n: int, evidence: str) -> Finding:
    return Finding(rule_id="secret", title=f"{name} in source code", severity="high", cwe="CWE-798",
                   location=f"{path}:{n}", evidence=evidence, dedup_key=f"secret|{path}|{n}",
                   description="Anyone who can read the repository, including its history, can use this credential.",
                   remediation="Revoke the credential, then load the new one from the environment or a secret manager.")


def secrets(root: Path) -> Iterator[Finding]:
    for path, text in tools.files(root):
        if Path(path).name in LOCKFILES:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) <= 2000:
                for name, _ in secrets_in(line)[:1]:
                    yield secret_finding(name, path, n, redact(line))


# --- Git history ----------------------------------------------------------------------------------------------

DATA_FILE = re.compile(r"(?i)\.(?:db|sqlite3?|mdb|kdbx|dump)$")


def history(root: Path, tips: set[str] | None = None) -> Iterator[Finding]:
    """Secrets and databases in any commit of any branch, or up to the given commits. What the files contain today is left to the other checks."""
    current = {(value, redact(line)) for path, text in tools.files(root) for line in text.splitlines() if len(line) <= 2000
               for _, value in secrets_in(line)}
    leaks: dict[tuple[str, str, str], dict] = {}
    data: dict[str, dict] = {}
    commit = path = ""
    header = False
    # newest commit first; shortcut: secrets that exist only in the resolution of a merge conflict are missed
    for line in tools.git_log(root, tips):
        if line.startswith("commit "):
            commit, header = line[7:], False
        elif line.startswith("diff --git "):
            path, header = "", True
        elif header:
            if m := re.match(r"\+\+\+ b/(.+?)\t?$|Binary files .+ and b/(.+) differ$", line):
                path = m[1] or m[2]
                if DATA_FILE.search(path) and Path(path).name.lower() != "thumbs.db":
                    seen = data.setdefault(path, {"last": commit, "n": 0})
                    seen["first"], seen["n"] = commit, seen["n"] + 1
            header = not line.startswith("@@")
        elif line.startswith("+") and len(line) <= 2000 and Path(path).name not in LOCKFILES \
                and not tools.SKIP_DIRS & set(Path(path).parts):
            for name, value in secrets_in(line[1:])[:1]:
                if (value, redact(line[1:])) not in current:
                    seen = leaks.setdefault((name, path, redact(line[1:])), {"last": commit, "values": set()})
                    seen["first"] = commit
                    seen["values"].add(value)
    for (name, path, shown), seen in leaks.items():
        n = len(seen["values"])
        yield Finding(
            rule_id="history.secret", title=f"{name} in Git history", severity="high", cwe="CWE-798",
            location=f"{path} (commit {seen['first'].split()[0]})", dedup_key=f"history|{name}|{path}|{shown}",
            evidence=f"{shown} ({n} different value{'s' * (n > 1)}, {_span(seen)})",
            description="This line is no longer in the files, but everyone who can read the repository can still read it "
                        "in an older commit.",
            remediation="Revoke the credential first: assume it was copied. Then remove it from the history, for example "
                        "with git filter-repo, and force-push all branches.")
    for path, seen in data.items():
        yield Finding(
            rule_id="history.data-file", title="Database file in Git history", severity="medium", cwe="CWE-540",
            location=path, evidence=f"{seen['n']} versions, {_span(seen)}", dedup_key=f"history|data|{path}",
            description="Every committed version of this file can be downloaded, including rows that were deleted later. "
                        "It may hold personal data or password hashes.",
            remediation="Check what it contains. Add it to .gitignore and remove it from the history, for example with "
                        "git filter-repo.")


def _span(seen: dict) -> str:
    first, last = seen["first"].split()[-1], seen["last"].split()[-1]
    return f"committed {first}" if first == last else f"committed {first} to {last}"


# --- dependencies ---------------------------------------------------------------------------------------------

def _requirements(text):
    for line in text.splitlines():
        with contextlib.suppress(InvalidRequirement):
            req = Requirement(line.split("#")[0].split(" --")[0].rstrip("\\ ").strip())
            pins = [s.version for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
            if pins:
                yield "PyPI", req.name, pins[0]


def parse_toml(text: str) -> dict:
    if re.search(r"(?:[\w\"'-]{1,50}\s{0,5}\.\s{0,5}){100}", text):  # a key with so many parts keeps tomllib busy for minutes
        raise ValueError("a key with too many parts")
    return tomllib.loads(text)


def _toml_lock(text):
    for p in parse_toml(text).get("package", []):
        if p.get("version") and not {"virtual", "editable", "directory", "path"} & set(p.get("source", {})):
            yield "PyPI", p["name"], p["version"]


def _npm_lock(text):
    data = json.loads(text)
    for path, p in data.get("packages", {}).items():
        if "node_modules/" in path and p.get("version") and not p.get("link"):
            yield "npm", p.get("name") or path.rsplit("node_modules/", 1)[1], p["version"]
    if "packages" not in data:
        stack = [data.get("dependencies", {})]
        while stack:
            for name, p in stack.pop().items():
                yield "npm", name, p.get("version", "")
                stack.append(p.get("dependencies", {}))


def _go_mod(text):
    for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w-]+/\S+|[\w-]+\.[a-z]+/\S+)\s+v(\d\S*)", text):
        if "=>" not in m[0]:
            yield "Go", m[1], m[2]


def _pom(text):
    root = ElementTree.fromstring(text)
    ns = re.match(r"\{.*\}", root.tag)
    ns = ns[0] if ns else ""
    props = {p.tag.removeprefix(ns): p.text or "" for p in root.iterfind(f"{ns}properties/*")}
    for d in root.iter(f"{ns}dependency"):
        g, a, v = (re.sub(r"\$\{(.+?)\}", lambda m: props.get(m[1], m[0]), d.findtext(ns + t) or "").strip()
                   for t in ("groupId", "artifactId", "version"))
        if v and "$" not in v + g + a:
            yield "Maven", f"{g}:{a}", v


LOCKFILES = {"package-lock.json": _npm_lock, "npm-shrinkwrap.json": _npm_lock, "poetry.lock": _toml_lock,
             "uv.lock": _toml_lock, "go.mod": _go_mod, "pom.xml": _pom}
OTHER_LOCKS = {"yarn.lock", "pnpm-lock.yaml", "Pipfile.lock", "build.gradle", "build.gradle.kts", "bun.lock"}


def packages(root: Path) -> tuple[list[tuple[str, str, str, str]], list[str]]:
    """Exact versions found, and files that could not be read."""
    found, unread = set(), []
    for path, text in tools.files(root, 5_000_000):
        name = Path(path).name
        parse = LOCKFILES.get(name) or (_requirements if re.fullmatch(r"requirements.*\.txt", name) else None)
        if name in OTHER_LOCKS:
            unread.append(path)
        elif parse:
            try:
                some = {(*p, path) for p in parse(text) if p[2]}
                found |= {p for p in some if all(isinstance(x, str) for x in p)}
                if any(not isinstance(x, str) for p in some for x in p):
                    unread.append(path)
            except (ValueError, ElementTree.ParseError, AttributeError, KeyError, TypeError):
                unread.append(path)
    return sorted(found), unread


def dependencies(root: Path) -> list[Finding]:
    if tools.available("osv-scanner") and not config.offline():
        return parse_osv_scanner(tools.run_json("osv-scanner", "scan", "source", "-r", "--format", "json", str(root),
                                                nothing=128), root)
    found, unread = packages(root)
    if not found and not unread:
        raise CheckSkipped("no dependency files with exact versions")
    notes = [Finding(rule_id="dependency.unread", title=f"Dependency file not checked: {p}", severity="info", location=p,
                     description="This file format needs osv-scanner, or the file is damaged.",
                     remediation="Install osv-scanner and scan again.") for p in unread]
    return notes + (intel.osv_lookup(found) if found else [])


TYPES = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "Maven": "maven"}


def parts(root: Path) -> list[Component | Finding]:
    """Every package with its licence, and the licences that need a decision."""
    found, unread = packages(root)
    if not found and not unread:
        raise CheckSkipped("no dependency files with exact versions")
    known = {}
    for path, text in tools.files(root):
        if Path(path).name in ("package-lock.json", "npm-shrinkwrap.json"):  # names the licences itself
            with contextlib.suppress(ValueError, AttributeError, TypeError):
                for place, p in json.loads(text).get("packages", {}).items():
                    if isinstance(p.get("license"), str):
                        known[p.get("name") or place.rsplit("node_modules/", 1)[-1], p.get("version")] = p["license"]
    every = components.merge([Component(type=TYPES[kind], name=name, version="v" * (kind == "Go") + version, files=[path],
                                        licence=known.get((name, version), "") if kind == "npm" else "") for kind, name, version, path in found])
    missing = ["licences were not looked up because UNISEC_OFFLINE is set"] if config.offline() else components.look_up(every)
    if unread:
        missing.append(f"not read: {', '.join(unread[:5])}{' and others' if len(unread) > 5 else ''}")
    out = [*every, *components.flag(every)]
    if missing:
        raise CheckPartial("; ".join(missing), out)
    return out


def parse_osv_scanner(data: dict | None, root: Path) -> list[Finding]:
    return [intel.osv_finding(v, p["package"]["name"], p["package"]["version"], _relative(r["source"]["path"], root))
            for r in (data or {}).get("results", []) for p in r["packages"] for v in p.get("vulnerabilities", [])]


def _relative(path: str, root: Path) -> str:
    with contextlib.suppress(ValueError):
        return Path(path).relative_to(root).as_posix()
    return Path(path).as_posix()


# --- external tools -------------------------------------------------------------------------------------------

def semgrep(root: Path) -> list[Finding]:
    # The bundled rules are this project's own. Registry packs (p/default) have a separate licence, so they are opt-in.
    rules = config.ENV("UNISEC_SEMGREP_CONFIG") or str(Path(__file__).parent.parent / "rules" / "semgrep.yml")
    if not rules.endswith((".yml", ".yaml")) and config.offline():
        raise CheckSkipped("UNISEC_OFFLINE is set and the configured rules need a download")
    data = tools.run_json("semgrep", "scan", "--config", rules, "--json", "--quiet", "--metrics", "off",
                          "--disable-version-check", "--timeout", "20", str(root))
    return parse_semgrep(data or {}, root)


def parse_semgrep(data: dict, root: Path) -> list[Finding]:
    out, cache = [], {}
    for r in data.get("results", []):
        path, n, extra = _relative(r["path"], root), r["start"]["line"], r["extra"]
        if path not in cache:
            with contextlib.suppress(OSError):
                cache[path] = (root / path).read_text("utf-8", "replace").splitlines()
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe")
        cwe = re.match(r"CWE-\d+", (cwe[0] if isinstance(cwe, list) and cwe else cwe) or "")
        rule = r["check_id"].rsplit(".", 1)[-1]
        out.append(code_finding(
            f"semgrep.{rule}", meta.get("title") or rule.replace("-", " ").capitalize(),
            {"ERROR": "high", "CRITICAL": "critical", "HIGH": "high", "WARNING": "medium", "MEDIUM": "medium"}
            .get(extra["severity"], "low"), cwe[0] if cwe else None, extra["message"].strip(),
            meta.get("fix") or "See the description.", path, cache.get(path, []), n))
    return out


def gitleaks(root: Path) -> list[Finding]:
    data = tools.run_json("gitleaks", "dir", str(root), "--report-format", "json", "--report-path", "-", "--redact",
                          "--no-banner", "--log-level", "error", "--exit-code", "0", ok=(0,))
    return parse_gitleaks(data, root)


def parse_gitleaks(data: list | None, root: Path) -> list[Finding]:
    return [secret_finding(d["Description"].split(",")[0][:100] if len(d["Description"]) < 100 else d["RuleID"],
                           _relative(d["File"], root), d["StartLine"], f"gitleaks rule: {d['RuleID']}")
            for d in data or []]
