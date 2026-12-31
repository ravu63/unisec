import json
import shutil

import httpx
import pytest
from conftest import AWS_KEY

from unisec import engine, intel
from unisec.scanners import code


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
    monkeypatch.setattr(intel, "_client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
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
