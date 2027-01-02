import json

import pytest
from conftest import AWS_KEY
from test_code import BEGIN, END, commit, git, made_up_key
from typer.testing import CliRunner

from unisec import cli, review
from unisec.schema import Finding

NOTE = "Our own repository"
OLD = "import os\n\ndef a(x):\n    os.system('ls ' + x)\n\npassword = 'k9!vQ2x-first'\n"


@pytest.fixture
def work(tmp_path):
    """A repository with an old problem on main, and a branch to work on."""
    r = tmp_path / "work"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    commit(r, "old.py", OLD)
    git(r, "switch", "-q", "-c", "change")
    return r


def new(r, **kw):
    return [(f.rule_id, f.location) for f in review.review(str(r), "main", **kw).new]


def test_old_problems_are_not_reported_as_new(work):
    commit(work, "fine.py", "x = 1\n")
    assert new(work) == []
    assert len(review.review(str(work), "main").everything) == 2


def test_new_problem_is_reported(work):
    commit(work, "added.py", "import pickle\npickle.loads(x)\n")
    assert new(work) == [("code.py.pickle", "added.py:2")]


def test_moved_and_renamed_code_is_not_new(work):
    commit(work, "old.py", "# a comment\n\n\n" + OLD)
    assert new(work) == []
    git(work, "mv", "old.py", "renamed.py")
    git(work, "commit", "-q", "-m", "x")
    assert new(work) == []


def test_a_copy_of_an_old_problem_is_new(work):
    commit(work, "copy.py", "import os\nos.system('ls ' + x)\n")
    assert new(work) == [("code.py.shell", "copy.py:2")]


def test_another_password_in_the_same_line_is_new(work):
    commit(work, "old.py", OLD.replace("first", "other"))
    assert ("secret", "old.py:6") in new(work)


def test_real_key_is_new_although_the_example_has_the_same_first_line(work):
    example = f"{BEGIN}\nyour_private_key_content_here\n{END}"
    git(work, "switch", "-q", "main")
    commit(work, ".env.example", example)
    git(work, "switch", "-q", "change")
    git(work, "merge", "-q", "main")
    assert new(work) == []
    commit(work, "server.key", "\n".join([BEGIN, made_up_key(1), END]))
    assert new(work) == [("secret", "server.key:1")]


def test_reformatted_key_is_not_new(work):
    key = made_up_key(1, 256)
    git(work, "switch", "-q", "main")
    commit(work, "a.pem", "\n".join([BEGIN, *(key[n:n + 60] for n in range(0, len(key), 60)), END]))
    git(work, "switch", "-q", "change")
    git(work, "merge", "-q", "main")
    git(work, "rm", "-q", "a.pem")
    commit(work, ".env", f'KEY="{BEGIN}\\n{key}\\n{END}"\n')
    assert new(work) == []


def test_secret_that_came_and_went_within_the_change_is_new(work):
    commit(work, "b.py", f"k = '{AWS_KEY}'\n")
    commit(work, "b.py", "k = None\n")
    [(rule, where)] = new(work)
    assert (rule, where.split(" (")[0]) == ("history.secret", "b.py")


def test_what_main_fixed_meanwhile_is_not_blamed_on_the_change(work):
    commit(work, "fine.py", "x = 1\n")
    git(work, "switch", "-q", "main")
    commit(work, "old.py", "import os\n")
    git(work, "switch", "-q", "change")
    assert new(work) == []


def test_exclude(work):
    commit(work, "added.py", "import pickle\npickle.loads(x)\n")
    assert new(work, exclude=("add*",)) == []


def dep(version, cve="CVE-1-1"):
    return Finding(rule_id="dependency.G", title=f"flask {version}: bad", severity="high", description="d", location="r.txt",
                   evidence=f"flask=={version}", cve=cve, dedup_key=f"dep|r.txt|flask|{version}|{cve}")


def test_upgrade_that_does_not_help_is_not_a_new_problem(tmp_path):
    assert review.compare([dep("1")], [dep("2")], tmp_path, tmp_path) == []
    assert len(review.compare([dep("1")], [dep("2"), dep("2", "CVE-2-2")], tmp_path, tmp_path)) == 1


def test_failed_check_is_said_and_not_blamed_on_the_change(work, monkeypatch):
    commit(work, "added.py", "import pickle\npickle.loads(x)\n")
    real = review.engine.collect

    def collect(kind, target, **kw):
        found, outcome = real(kind, target, **kw)
        if kind == "code" and not target.endswith("work"):
            found, outcome = [f for f in found if f.source != "code-patterns"], outcome | {"code-patterns": "error: crash"}
        return found, outcome
    monkeypatch.setattr(review.engine, "collect", collect)
    r = review.review(str(work), "main")
    assert r.new == []
    assert r.problems == ["code-patterns: error: crash (in the earlier version)"]
    assert "Not complete" in review.summary(r, True)


def test_command(work, tmp_path):
    commit(work, "added.py", "import pickle\npickle.loads(x)\n")
    out = {k: tmp_path / k for k in ("sarif", "summary", "annotations")}
    args = ["check", str(work), "--base", "main", "--authorization", NOTE, *(x for k, p in out.items() for x in (f"--{k}", str(p)))]
    assert CliRunner().invoke(cli.app, args).exit_code == 0
    assert CliRunner().invoke(cli.app, [*args, "--fail-on", "critical"]).exit_code == 0
    r = CliRunner().invoke(cli.app, [*args, "--fail-on", "high"])
    assert r.exit_code == 2
    assert "1 new, 2 already there" in r.output
    run = json.loads(out["sarif"].read_text("utf-8"))["runs"][0]
    assert len(run["results"]) == 3  # GitHub needs the old ones too
    assert {x["ruleId"] for x in run["results"]} == {x["id"] for x in run["tool"]["driver"]["rules"]}
    assert "1 new problem\n" in out["summary"].read_text("utf-8")
    assert out["annotations"].read_text("utf-8").startswith("::error file=added.py,line=2,title=unisec%3A high::Unsafe")
    assert not any("k9!vQ2x" in p.read_text("utf-8") for p in out.values())
    assert CliRunner().invoke(cli.app, ["check", str(work), "--authorization", "me"]).exit_code == 2


def test_unknown_base_is_an_error_not_a_clean_result(work):
    r = CliRunner().invoke(cli.app, ["check", str(work), "--base", "nope", "--authorization", NOTE])
    assert r.exit_code == 1
    assert "fetch-depth" in str(r.exception)
    r = CliRunner().invoke(cli.app, ["check", str(work), "--base=--output=x", "--authorization", NOTE])
    assert r.exit_code == 1


def test_file_names_cannot_give_orders_to_github():
    f = Finding(rule_id="r", title="<img src=x> [a](http://x) | b\n::error::x", severity="high", description="d", remediation="r",
                location="a\n::add-mask::x,line=9.py:3")
    [line] = review.annotations([f]).splitlines()
    assert line.startswith("::error file=a%0A%3A%3Aadd-mask%3A%3Ax%2Cline=9.py,line=3,title=")
    text = review.summary(review.Result([f], [f]), False)
    assert "<img" not in text
    assert "[a](" not in text
    assert len([x for x in text.splitlines() if x.startswith("| high")]) == 1


def test_one_note_for_each_package():
    def vuln(n, fixed, name="jinja2"):
        return Finding(rule_id=f"dependency.{n}", title=f"{name} 2.10: bad {n}", severity="high", description="d", location="r.txt",
                       evidence=f"{name}==2.10", remediation=f"Upgrade {name}. Fixed in: {fixed}.")
    found = [vuln(1, "2.11.3"), vuln(2, "3.1.6"), vuln(3, "9", "other"), Finding(rule_id="x", title="SQL", severity="low", description="d", location="a:1")]
    lines = review.annotations(found).splitlines()
    assert len(lines) == 3
    assert "jinja2 2.10: 2 known vulnerabilities. Upgrade to 3.1.6 or newer." in lines[0]
    assert "other 2.10: bad 3. Upgrade other" in lines[1]
    text = review.summary(review.Result(found, found), True)
    assert "4 new problems" in text
    assert text.count("| high |") == 2
