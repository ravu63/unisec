import io
import json
import re

import pytest
from conftest import AWS_KEY
from pypdf import PdfReader
from test_code import commit, git
from test_platform import NOTE, PASSWORD, add, cli_run, client, login, scan  # noqa: F401

from unisec import advice, reports
from unisec.db import Asset, FindingRow, Threat

AZURE = "Rb3+" * 22 + "=="


def finding(rule="secret", title="Hard-coded credential in source code", location="a.py:1", evidence="x = '[redacted]'", **kw):
    kind, threat = kw.pop("kind", "code"), kw.pop("threat", None)
    f = FindingRow(asset_id=1, rule_id=rule, title=title, location=location, evidence=evidence, references=[],
                   **{"cwe": "CWE-798", "status": "open", "severity": "high", "remediation": "Fix it.", **kw})
    f.asset = Asset(name="Shop", kind=kind, target="x")
    f.threat = threat
    return f


def titles(*rows):
    return [s["title"] for p in advice.suggest(list(rows)) for s in p["steps"]]


def test_each_kind_of_credential_gets_its_own_instructions():
    assert titles(finding(title="AWS access key in source code"), finding(evidence="app.config['MAIL_PASSWORD'] = \"[redacted]\""),
                  finding(evidence="'password': '[redacted]',"), finding(evidence="other_token = '[redacted]'")) == [
        "Replace the AWS access key", "Replace the mail password", "Replace the database or service password",
        "Replace the other credential", "Take the credentials out of the files", "Scan again"]


def test_only_unresolved_findings_count():
    assert titles(finding(status="fixed"), finding(status="false_positive"), finding(severity="info")) == []
    assert "Clean the Git history" in titles(finding("history.data-file", location="a.db", cwe="CWE-540"))


def problem(rule, title, severity="medium", **kw):
    return finding(rule, title, severity=severity, cwe=None, evidence="", **kw)


def package(name, now, fixed, path="requirements.txt", severity="high"):
    advice_text = f"Upgrade {name}. Fixed in: {fixed}." if fixed else "No fixed version is listed."
    return finding("dependency.X", f"{name} {now}: bad", path, f"{name}=={now}", cwe=None, severity=severity, remediation=advice_text)


def test_leaks_first_then_by_severity_and_equal_problems_together():
    rows = [problem("code.hash", "Weak hash", "low", location="z:1"), *(problem("code.sql", "SQL", "high", location=f"a:{n}") for n in (1, 2)),
            problem("aws.s3-public", "Public bucket: one", "critical", kind="cloud", location="arn:1"),
            problem("aws.s3-public", "Public bucket: two", "critical", kind="cloud", location="arn:2"), finding()]
    [plan] = advice.suggest(rows)
    assert [s["title"] for s in plan["steps"]] == [
        "Replace the other credential", "Take the credentials out of the files", "Public bucket", "SQL", "Weak hash", "Scan again"]
    assert plan["steps"][2]["places"] == ["arn:1", "arn:2"]
    assert (plan["leaks"], plan["findings"], plan["steps"][3]["severity"]) == (1, 6, "high")


def test_what_attackers_use_comes_before_what_only_looks_worse():
    used, likely = Threat(cve="CVE-2023-44487", exploited_since="2023-10-10", epss=0.99), Threat(cve="CVE-2", epss=0.5)
    rows = [problem("code.sql", "SQL", "critical"), problem("r.b", "Unlikely", "medium"), problem("r.c", "Likely", "medium", threat=likely),
            finding("cve.CVE-2023-44487", "nginx", "h:80", "Detected f5 nginx 1.18.0", cve="CVE-2023-44487", cvss=5.0, kind="network",
                    severity="medium", cwe=None, threat=used), finding()]
    [plan] = advice.suggest(rows)
    assert [s["title"] for s in plan["steps"]] == ["Replace the other credential", "Take the credentials out of the files",
                                                   "Update f5 nginx 1.18.0", "SQL", "Likely", "Unlikely", "Scan again"]
    assert plan["steps"][2]["exploited"]
    assert plan["steps"][2]["text"].startswith("Do this now: attackers already use CVE-2023-44487. ")
    assert not plan["steps"][3]["exploited"]
    text = pdf_text(*rows)
    assert "Update f5 nginx 1.18.0 MEDIUM USED IN ATTACKS" in text
    assert "used in real attacks" in text


def test_a_plan_stays_short():
    [plan] = advice.suggest([problem(f"r{n}", f"Kind {n}", location=f"f{m}") for n in range(20) for m in range(30)])
    assert len(plan["steps"]) == advice.MAX_PROBLEMS + 2
    assert "5 less urgent kinds of problem remain, with 150 findings" in plan["steps"][-2]["text"]
    assert plan["steps"][0]["places"][-1] == "and 10 more"


@pytest.mark.parametrize(("now", "fixes", "want"), [
    ("2.1.1", [["2.2.5", "2.3.2"]], "2.2.5"),
    ("2.1.1", [["2.2.5"], ["3.0.6"], ["2.3.8", "3.0.1"]], "3.0.6"),
    ("2.1.1", [["3.0.0"], ["2.3.8", "3.0.1"]], "3.0.1"),  # 3.0.0 still has the second problem
    ("3.0.0", [["2.3.8", "3.0.1"]], "3.0.1"),
    ("2.0", [["2.3.0"], ["2.2.5", "2.3.2"]], "2.3.2"),
    ("2.0", [["2.2.9"], ["2.2.5", "2.3.2"]], "2.2.9"),
    ("1.0", [["0.9"]], None),
    ("v1-odd", [["2.0"]], None),
    ("1.0", [], None),
])
def test_lowest_version_that_fixes_everything(now, fixes, want):
    assert (str(v) if (v := advice.safe_version(now, fixes)) else None) == want


def test_packages_become_one_upgrade_list_per_file():
    [plan] = advice.suggest([package("Werkzeug", "2.1.1", "2.2.3"), package("Werkzeug", "2.1.1", "3.0.6"), package("idna", "3.3", "3.7"),
                             package("old", "1.0", ""), package("@s/b", "0.4.1", "0.5.0", "package-lock.json", "medium")])
    first, second, _ = plan["steps"]
    assert first["code"] == [{"name": "requirements.txt", "content": "idna==3.7\nWerkzeug==3.0.6"}]
    assert "release notes first for Werkzeug:" in first["text"]
    assert "No fixed version is known for every problem of old==1.0" in first["text"]
    assert second["code"][0]["content"] == "@s/b  0.4.1 -> 0.5.0"


def test_one_step_per_outdated_service():
    rows = [finding(f"cve.CVE-1-{n}", "nginx", "h:80", "Detected f5 nginx 1.18.0", cve=f"CVE-1-{n}", cvss=float(n), kind="network", cwe="CWE-1")
            for n in (5, 9)]
    [plan] = advice.suggest(rows)
    assert plan["steps"][0]["title"] == "Update f5 nginx 1.18.0"
    assert "2 known vulnerabilities, for example CVE-1-9, CVE-1-5" in plan["steps"][0]["text"]


def pdf_text(*rows):
    for n, f in enumerate(rows, 1):
        f.id, f.description, f.source, f.first_seen, f.last_seen = n, "d", "s", None, None
    pages = PdfReader(io.BytesIO(reports.render("pdf", list(rows), len(rows), "all"))).pages
    return re.sub(r"\s+", " ", " ".join(p.extract_text() for p in pages))


def test_pdf_starts_with_the_plan():
    text = pdf_text(package("Werkzeug", "2.1.1", "3.0.6"), problem("code.sql", "SQL <b>& more", "high", location="a.py:7"))
    parts = ["What to do first in Shop", "Upgrade the packages in requirements.txt HIGH", "Werkzeug==3.0.6", "SQL <b>& more HIGH",
             "Where: a.py:7", "Scan again", "All findings", "Werkzeug 2.1.1: bad"]
    assert sorted(parts, key=text.index) == parts


def test_pdf_prints_no_commands_that_would_break_when_copied():
    text = pdf_text(finding("history.secret", location="a.py (commit abc1234)", evidence="connect('" + "x" * 90 + "=[redacted]')"))
    assert "unisec suggest 1" in text
    assert "filter-repo --sens" not in text
    assert "REMOVED" not in text


def test_pdf_without_open_findings_has_no_plan():
    assert "What to do" not in pdf_text(finding(status="fixed"))
    assert "No findings in this scope" in pdf_text()


def test_hostile_file_names_never_reach_a_command():
    [plan] = advice.suggest([finding("history.data-file", location=n, cwe="CWE-540") for n in
                             ("$(calc).db", "a; rm x.db", "regex:.*.db", "a==>b.db")])
    code = {c["name"]: c["content"] for s in plan["steps"] for c in s["code"]}
    assert not re.search(r"calc|rm x", code["commands"])
    assert code["remove.txt"].splitlines() == ["literal:$(calc).db", "literal:a; rm x.db", "literal:regex:.*.db"]


def test_replacement_rules_hit_the_value_and_nothing_else():
    for line, value in (("app.config['MAIL_PASSWORD'] = \"qwmzplfkrtbnavde\"", "qwmzplfkrtbnavde"),
                        ("f('a==>b', key='s3cr3t-value')  # x", "s3cr3t-value")):
        rule = advice._pattern(line.replace(value, "[redacted]"))
        assert rule.count("==>") == 1
        rx, new = rule.removeprefix("regex:").split("==>")
        assert re.sub(rx, new, f"keep\n{line}\nkeep") == f"keep\n{line.replace(value, '***REMOVED***')}\nkeep"


def test_same_plan_in_both_interfaces_without_the_secret(client, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("UNISEC_SCAN_ROOT", str(tmp_path))
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q")
    commit(r, "a.py", f"c = 'AccountKey={AZURE};x'\n")
    commit(r, "a.py", f"k = '{AWS_KEY}'\n")
    asset = add(client, "code", r)
    scan(client, asset)
    login(client, "viewer")
    [plan] = client.get("/api/suggestions", params={"asset_id": asset}).json()
    assert [s["title"] for s in plan["steps"]] == [
        "Make the repository private", "Replace the AWS access key", "Replace the Azure storage key",
        "Take the credentials out of the files", "Clean the Git history", "Scan again"]
    assert json.loads(cli_run("suggest", str(asset), "--json").stdout) == [plan]
    text = cli_run("suggest", str(asset)).output
    assert "git filter-repo" in text
    assert not any(s in text + json.dumps(plan) for s in (AWS_KEY, AZURE))
    other = cli_run("asset-add", "code", str(r), "--authorization", NOTE).stdout.split()[1]
    assert f"unisec suggest {other}" in cli_run("scan", other).output
    assert PASSWORD not in text
