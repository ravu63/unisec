import base64
import hashlib
import json
import shutil
import subprocess

import httpx
import pytest
from conftest import AWS_KEY

from unisec import engine, intel, tools
from unisec.scanners import code
from unisec.schema import CheckSkipped


def test_patterns_and_secrets_in_all_languages(repo):
    findings, checks = engine.run_checks("code", str(repo))
    at = {(f.rule_id, f.location) for f in findings}
    assert {("code.py.shell", "app.py:4"), ("code.py.pickle", "app.py:5"), ("code.js.sql", "a.ts:1"), ("code.java.sql", "A.java:1"),
            ("code.go.tls", "m.go:2"), ("secret", "settings.py:1"), ("secret", "settings.py:3")} <= at
    assert not any("node_modules" in loc or loc in ("app.py:2", "settings.py:2") for _, loc in at)
    text = json.dumps([f.model_dump() for f in findings])
    assert AWS_KEY not in text
    assert "k9!vQ2x" not in text
    assert checks["dependencies"].startswith("skipped")


def test_moved_code_keeps_its_identity(repo):
    before = {f.fingerprint for f in code.patterns(repo)}
    (repo / "app.py").write_text("\n\n\n" + (repo / "app.py").read_text())
    assert {f.fingerprint for f in code.patterns(repo)} == before


def test_dependency_files(tmp_path):
    (tmp_path / "requirements-dev.txt").write_text("Django==3.2 --hash=sha256:aa\nflask>=2\n-r x.txt\nx==1.*\n")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        "": {"version": "1"}, "node_modules/a/node_modules/@s/b": {"version": "2.0.0"}}}))
    (tmp_path / "go.mod").write_text("module m\ngo 1.22\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgolang.org/x/net v0.1.0 // indirect\n)\n")
    (tmp_path / "pom.xml").write_text('<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><v>2.14.1</v></properties>'
                                      "<dependencies><dependency><groupId>org.l</groupId><artifactId>core</artifactId>"
                                      "<version>${v}</version></dependency></dependencies></project>")
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "requests"\nversion = "2.0.0"\n')
    (tmp_path / "yarn.lock").write_text("x")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "package-lock.json").write_text("{broken")
    found, unread = code.packages(tmp_path)
    assert {p[:3] for p in found} == {("PyPI", "Django", "3.2"), ("npm", "@s/b", "2.0.0"), ("Go", "github.com/a/b", "1.2.3"),
                                      ("Go", "golang.org/x/net", "0.1.0"), ("Maven", "org.l:core", "2.14.1"),
                                      ("PyPI", "requests", "2.0.0")}
    assert sorted(unread) == ["sub/package-lock.json", "yarn.lock"]


OSV = {"id": "GHSA-1", "aliases": ["CVE-2014-1402"], "summary": "Bad temp files", "details": "d",
       "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
       "database_specific": {"cwe_ids": ["CWE-266"]},
       "affected": [{"package": {"name": "jinja2"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.7.2"}]}]}]}


def test_osv_lookup(repo, monkeypatch):
    def answer(req):
        if req.method == "POST":
            assert json.loads(req.content)["queries"] == [{"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "2.4.1"}]
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-1"}]}]})
        return httpx.Response(200, json=OSV)
    monkeypatch.setattr(intel, "client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    [f] = code.dependencies(repo)
    assert (f.cve, f.cvss, f.severity, f.cwe, f.location) == ("CVE-2014-1402", 9.8, "critical", "CWE-266", "requirements.txt")
    assert "2.7.2" in f.remediation
    # osv-scanner reports the same record in the same way, so switching tools does not duplicate findings
    data = {"results": [{"source": {"path": str(repo / "requirements.txt")}, "packages": [
        {"package": {"name": "jinja2", "version": "2.4.1"}, "vulnerabilities": [OSV]}]}]}
    assert [x.fingerprint for x in code.parse_osv_scanner(data, repo)] == [f.fingerprint]


def test_tools_agree_on_identity(repo):
    native = {f.location: f for f in [*code.patterns(repo), *code.secrets(repo)]}
    [s] = code.parse_semgrep({"results": [{"check_id": "a.b.python-request-to-command", "path": str(repo / "web.py"), "start": {"line": 6},
                                           "extra": {"message": "m", "severity": "ERROR", "metadata": {"cwe": "CWE-78"}}}]}, repo)
    assert s.fingerprint == native["web.py:6"].fingerprint
    [g] = code.parse_gitleaks([{"Description": "AWS", "RuleID": "aws-access-token", "File": str(repo / "settings.py"),
                                "StartLine": 1, "Secret": "REDACTED"}], repo)
    assert g.fingerprint == native["settings.py:1"].fingerprint


@pytest.mark.external
@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep is not installed")
def test_real_semgrep(repo):
    assert ("semgrep.python-request-to-command", "web.py:6") in {(f.rule_id, f.location) for f in code.semgrep(repo)}


@pytest.mark.parametrize("line", [
    "app.config['MAIL_PASSWORD'] = 'qwmzplfkrtbnavde'",
    "app.config['SECRET_KEY'] = 'mykey123'",
    "s = URLSafeTimedSerializer('ThisIsASecret!')",
    f'KEY = "{"83ab" * 8}"',
    f'conn = "AccountName=x;AccountKey={"Rb3+" * 22}==;EndpointSuffix=y"',
])
def test_credentials_are_found_and_hidden(line):
    [(_, value)] = code.secrets_in(line)
    assert value not in code.redact(line)


@pytest.mark.parametrize("line", [
    "app.config['MAIL_PASSWORD'] = os.environ['MAIL_PASSWORD']",
    "app.config['SECRET_KEY'] = '[YOUR KEY]'",
    "app.config['SECRET_KEY'] = '***REMOVED***'",
    'args = {"input_token": "next_token"}',
    "password = settings.database_password2",
    'url = "postgresql://scott:tiger@localhost/test"',
])
def test_names_and_examples_are_not_credentials(line):
    assert code.secrets_in(line) == []


def made_up_key(seed: int, size: int = 320) -> str:
    """Looks like the data of a private key, and is none."""
    return base64.b64encode(b"".join(hashlib.sha256(bytes([seed, n])).digest() for n in range(size // 32))).decode()


BEGIN, END = (f"-----{word} PRIVATE " + "KEY-----" for word in ("BEGIN", "END"))
WRAPPED = [made_up_key(1)[n:n + 64] for n in range(0, 428, 64)]


@pytest.mark.parametrize("text", [
    "\n".join([BEGIN, *WRAPPED, END]), "key: |\n  " + "\n  ".join([BEGIN, *WRAPPED, END]), f'KEY="{BEGIN}\\n{made_up_key(1)}\\n{END}"', json.dumps({"private_key": "\n".join([BEGIN, *WRAPPED, END])}),
    f'KEY="{BEGIN} {" ".join(WRAPPED)} {END}"', "k = (\n" + "\n".join(f'    "{x}\\n"' for x in [BEGIN, *WRAPPED, END]) + "\n)", "const k = " + " +\n".join(f"'{x}'" for x in [BEGIN, *WRAPPED, END]),
    "\n".join([BEGIN.replace("PRIVATE", "RSA PRIVATE"), "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00", "", *WRAPPED, END]), f"{BEGIN}\n{made_up_key(2, 64)}\n",
    'val k = """' + "\n  |".join([BEGIN, *WRAPPED, END]) + '""".stripMargin', "\n".join(f"#{x}" for x in [BEGIN, *WRAPPED, END]), '<k v="' + "&#10;".join([BEGIN, *WRAPPED, END]) + '"/>', "\r\n".join([BEGIN, *WRAPPED, END]),
    f's.startsWith("{BEGIN}")||(s="{BEGIN}\\n{made_up_key(1)}\\n{END}")', f'KEY="{BEGIN}\\n{made_up_key(1, 2400)}\\n{END}"',
])
def test_private_key_is_found_and_hidden(tmp_path, text):
    (tmp_path / "a.txt").write_text(text)
    [f] = code.secrets(tmp_path)
    assert f.title == "Private key in source code"
    assert made_up_key(1)[:20] not in f.evidence
    assert made_up_key(2, 64)[:20] not in f.evidence


@pytest.mark.parametrize("text", [
    f'APPLE_KEY="{BEGIN}\nyour_private_key_content_here\n{END}"\n', f'"KEY": "{BEGIN}\\n...\\n{END}"', f"{BEGIN}\nPaste the contents of your private key file here, with its first and last line\n{END}",
    f"{BEGIN}\n{'X' * 64}\n{END}", f"if (!key.includes('{BEGIN}')) throw new Error('no key')\n", f'pem = "{BEGIN}\\n" + data + "\\n{END}"', f"{BEGIN}\n${{PRIVATE_KEY}}\n{END}", f"{BEGIN}\nMIIEvQIBADANBg...\n{END}", BEGIN,
    f'if (!pem.startsWith("{BEGIN}")) {{\n  throw new IllegalArgumentException("not a key");\n}}\nPrivateKey key = loadPrivateKeyFromString(pem);\n',
])
def test_placeholder_is_no_private_key(tmp_path, text):
    (tmp_path / "a.txt").write_text(text)
    assert list(code.secrets(tmp_path)) == []


def test_other_secret_next_to_a_placeholder_key(tmp_path):
    for text in (f"k = '{AWS_KEY}'  # not {BEGIN} here\n", f"if k.startswith('{BEGIN}'): aws = '{AWS_KEY}'\n"):
        (tmp_path / "a.txt").write_text(text)
        assert [f.title for f in code.secrets(tmp_path)] == ["AWS access key in source code"]


def test_private_keys_in_history(old_repo):
    """An example in today's files must not stand for a real key that was removed."""
    commit(old_repo, "README.md", f"{BEGIN}\n...\n{END}\n")
    commit(old_repo, "server.key", f"{BEGIN}\n{made_up_key(3)}\n{END}")
    commit(old_repo, "example.key", f"{BEGIN}\nyour key\n{END}")
    git(old_repo, "rm", "-q", "server.key", "example.key")
    git(old_repo, "commit", "-q", "-m", "x")
    [f] = [f for f in code.history(old_repo) if "key" in f.location.lower()]
    assert f.location.startswith("server.key")


def test_key_that_was_written_over_an_example(old_repo):
    """Then the commit with the key does not touch the first line."""
    for text in ("your key here", "\n".join(WRAPPED)):
        commit(old_repo, "server.key", f"{BEGIN}\n{text}\n{END}")
    git(old_repo, "rm", "-q", "server.key")
    git(old_repo, "commit", "-q", "-m", "x")
    assert "server.key" in {f.location.split(" (")[0] for f in code.history(old_repo)}


def test_flask_debug_and_weak_codes(tmp_path):
    (tmp_path / "a.py").write_text("app.debug = True\napp.config['DEBUG'] = True\notp = random.randint(1111, 9999)\n"
                                   "otp = secrets.randbelow(9999)\ncolour = random.choice(names)\napp.debug = False\n")
    assert [(f.rule_id, f.location) for f in code.patterns(tmp_path)] == [
        ("code.py.debug", "a.py:1"), ("code.py.debug", "a.py:2"), ("code.py.random", "a.py:3")]


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                    *args], check=True, capture_output=True)


def commit(repo, name, content):
    (repo / name).write_bytes(content if isinstance(content, bytes) else content.encode())
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "x")


@pytest.fixture
def old_repo(tmp_path):
    r = tmp_path / "with history"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    commit(r, "my app.py", "password = 'k9!vQ2x-first'\nkeep = 1\n")
    commit(r, "my app.py", "password = 'k9!vQ2x-second'\nkeep = 1\n")
    commit(r, "my app.py", "password = os.environ['P']\nkeep = 1\n")
    commit(r, "live.py", "password = 'k9!vQ2x-still-here'\n")
    commit(r, "users.db", b"SQLite\0data")
    git(r, "rm", "-q", "users.db")
    git(r, "commit", "-q", "-m", "x")
    git(r, "switch", "-q", "-c", "other")
    commit(r, "branch.py", f"k = '{AWS_KEY}'\n")
    git(r, "switch", "-q", "main")
    return r


def test_history(old_repo):
    git(old_repo, "gc", "-q")  # packed refs and objects
    found = {(f.rule_id, f.location.split(" (")[0]): f for f in code.history(old_repo)}
    # live.py is still there, so the "secrets" check reports it
    assert found.keys() == {("history.secret", "my app.py"), ("history.secret", "branch.py"), ("history.data-file", "users.db")}
    assert "2 different values" in found["history.secret", "my app.py"].evidence
    text = json.dumps([f.model_dump() for f in found.values()])
    assert "k9!vQ2x" not in text
    assert AWS_KEY not in text


def test_history_reports_other_spellings_of_a_secret_that_is_still_there(old_repo):
    commit(old_repo, "live.py", "db = {'password': 'k9!vQ2x-still-here'}\n")
    assert "live.py" in {f.location.split(" (")[0] for f in code.history(old_repo)}


def test_history_runs_nothing_from_the_repository(old_repo):
    marker = old_repo / "executed"
    evil = f'sh -c "touch \\"{marker.as_posix()}\\""'
    for key in ("core.fsmonitor", "core.pager", "diff.external", "diff.x.textconv", "diff.x.command", "gpg.program", "core.sshCommand"):
        git(old_repo, "config", key, evil)
    git(old_repo, "config", "log.showSignature", "true")
    (old_repo / ".git" / "info").mkdir(exist_ok=True)
    (old_repo / ".git" / "info" / "attributes").write_text("* diff=x\n")
    assert len(list(code.history(old_repo))) == 3
    assert not marker.exists()


def test_history_is_not_called_clean_when_it_was_not_read(tmp_path, old_repo):
    with pytest.raises(CheckSkipped):
        list(code.history(tmp_path))
    for p in (old_repo / ".git" / "objects").glob("??/*"):
        p.chmod(0o600)
        p.write_bytes(b"damaged")
    with pytest.raises(RuntimeError):
        list(tools.git_log(old_repo))


def test_one_problem_of_a_bundled_library_is_reported_once():
    a = intel.osv_finding({"id": "GHSA-q", "summary": "bundled libwebp is vulnerable to CVE-2023-4863"}, "cv", "1", "r.txt")
    b = intel.osv_finding({"id": "PYSEC-1", "related": ["CVE-2023-4863"]}, "cv", "1", "r.txt")
    assert a.fingerprint == b.fingerprint
    assert a.cve == "CVE-2023-4863"


FLASK = """from flask import Flask, session
from flask_login import login_required
app = Flask(__name__)

@app.route('/a/<int:id>', methods=['POST'])
def open_delete(id):
    db.session.delete(Item.query.get(id))
    db.session.commit()

@app.route('/b/<int:id>', methods=['POST'])
@login_required
def safe_delete(id):
    db.session.delete(Item.query.get(id))
    db.session.commit()

@app.route('/c')
def code():
    session['otp'] = make()
    session['language'] = 'en'
"""


@pytest.mark.external
@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep is not installed")
def test_real_semgrep_flask_rules(tmp_path):
    (tmp_path / "f.py").write_text(FLASK)
    assert {(f.rule_id, f.location) for f in code.semgrep(tmp_path)} == {
        ("semgrep.python-flask-change-without-login", "f.py:5"), ("semgrep.python-secret-in-flask-session", "f.py:18")}
