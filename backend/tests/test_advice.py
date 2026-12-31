import json
import re

from conftest import AWS_KEY
from test_code import commit, git
from test_platform import NOTE, PASSWORD, add, cli_run, client, login, scan  # noqa: F401

from unisec import advice
from unisec.db import Asset, FindingRow

AZURE = "Rb3+" * 22 + "=="


def finding(rule="secret", title="Hard-coded credential in source code", location="a.py:1", evidence="x = '[redacted]'", **kw):
    f = FindingRow(asset_id=1, rule_id=rule, title=title, location=location, evidence=evidence,
                   **{"cwe": "CWE-798", "status": "open", **kw})
    f.asset = Asset(name="Shop", kind="code", target="x")
    return f


def titles(*rows):
    return [s["title"] for p in advice.suggest(list(rows)) for s in p["steps"]]


def test_each_kind_of_credential_gets_its_own_instructions():
    assert titles(finding(title="AWS access key in source code"), finding(evidence="app.config['MAIL_PASSWORD'] = \"[redacted]\""),
                  finding(evidence="'password': '[redacted]',"), finding(evidence="other_token = '[redacted]'")) == [
        "Replace the AWS access key", "Replace the mail password", "Replace the database or service password",
        "Replace the other credential", "Take the credentials out of the files", "Scan again"]


def test_only_unresolved_leaks_count():
    assert titles(finding(status="fixed"), finding(status="false_positive"), finding(cwe="CWE-89")) == []
    assert "Clean the Git history" in titles(finding("history.data-file", location="a.db", cwe="CWE-540"))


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
