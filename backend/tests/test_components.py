"""List of packages with their licences."""
import json

import httpx
import pytest
from sqlalchemy import select
from test_image import layer, saved
from test_platform import add, client, scan  # noqa: F401

from unisec import advice, components, db, engine, intel
from unisec.scanners import code
from unisec.schema import CheckPartial, Component


@pytest.mark.parametrize(("licence", "level"), [
    ("MIT", 0), ("GPL-3.0-only", 1), ("AGPL-3.0-or-later", 2), ("LGPL-3.0-only", 0), ("MIT OR GPL-3.0-only", 0), ("MIT AND GPL-3.0-only", 1),
    ("(MIT OR AGPL-3.0-only) AND GPL-2.0-only", 1), ("MIT OR (Apache-2.0 AND SSPL-1.0)", 0), ("GPL-2.0-only WITH Classpath-exception-2.0", 0),
    ("SSPL-1.0", 2), ("BUSL-1.1", 2), ("CC-BY-NC-4.0", 2), ("UNLICENSED", 2), ("Unlicense", 0), ("", 0),
    ("Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License", 2), ("GNU Lesser General Public License v3 (LGPLv3)", 0),
    ("GNU General Public License v3 or later (GPLv3+)", 1), ("BSD License, GPL", 1)])
def test_risk(licence, level):
    assert components.risk(licence) == level


@pytest.mark.parametrize(("info", "licence"), [
    ({"license_expression": "MIT", "license": "x"}, "MIT"), ({"classifiers": ["License :: OSI Approved :: MIT License", "Topic :: X"]}, "MIT"),
    ({"classifiers": ["License :: OSI Approved :: BSD License"], "license": "BSD-3-Clause"}, "BSD-3-Clause"),
    ({"license": "Apache 2.0", "classifiers": None}, "Apache 2.0"), ({"license": "MIT\n\nPermission is hereby"}, ""), ({"license": None}, "")])
def test_pypi(info, licence):
    assert components._from_pypi(info) == licence


@pytest.fixture
def sources(monkeypatch):
    monkeypatch.setenv("UNISEC_OFFLINE", "0")
    asked = []

    def answer(request):
        path = request.url.raw_path.decode()
        asked.append(path)
        if "broken" in path:
            return httpx.Response(500)
        if "private" in path:
            return httpx.Response(404)
        return httpx.Response(200, json={"info": {"license": "AGPL-3.0"}} if "pypi.org" in str(request.url) else {"licenses": ["Apache-2.0"]})
    monkeypatch.setattr(intel, "client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    return asked


@pytest.fixture
def project(tmp_path):
    d = tmp_path / "p"
    (d / "sub").mkdir(parents=True)
    (d / "requirements.txt").write_text("Foo_Bar==1.0\nprivate-thing==2\n")
    (d / "sub" / "requirements.txt").write_text("foo-bar==1.0\n")
    (d / "go.mod").write_text("module x\nrequire github.com/a/b v1.2.0\n")
    (d / "package-lock.json").write_text(json.dumps({"packages": {"": {"license": "GPL-3.0"}, "node_modules/@x/y": {"version": "3.0.0", "license": "(MIT OR GPL-3.0)"}}}))
    return d


def test_project(project, sources):
    found = code.parts(project)
    parts = {components.purl(c): (c.licence, c.files) for c in found if isinstance(c, Component)}
    assert parts == {
        "pkg:pypi/foo-bar@1.0": ("AGPL-3.0", ["requirements.txt", "sub/requirements.txt"]), "pkg:pypi/private-thing@2": ("", ["requirements.txt"]),
        "pkg:golang/github.com/a/b@v1.2.0": ("Apache-2.0", ["go.mod"]), "pkg:npm/%40x/y@3.0.0": ("(MIT OR GPL-3.0)", ["package-lock.json"])}
    assert sorted(sources) == ["/pypi/foo-bar/1.0/json", "/pypi/private-thing/2/json", "/v3/systems/go/packages/github.com%2Fa%2Fb/versions/v1.2.0"]
    flags = [f for f in found if not isinstance(f, Component)]
    assert [(f.rule_id, f.severity) for f in flags] == [("licence.restricted", "medium"), ("licence.unclear", "info")]
    assert "private-thing" in flags[1].description


def test_incomplete_lists_say_so(project, sources, monkeypatch):
    (project / "requirements.txt").write_text("broken==1\n")
    (project / "yarn.lock").write_text("x")
    with pytest.raises(CheckPartial, match=r"no answer about the licence of 1 packages; not read: yarn.lock") as e:
        code.parts(project)
    assert len([c for c in e.value.findings if isinstance(c, Component)]) == 4
    monkeypatch.setenv("UNISEC_OFFLINE", "1")
    sources.clear()
    with pytest.raises(CheckPartial, match="UNISEC_OFFLINE"):
        code.parts(project)
    assert not sources


def test_image(tmp_path):
    status = b"Package: bash\nVersion: 5+b1\n\nPackage: plain\nVersion: 1\n"
    target = saved(tmp_path / "a.tar", layer(**{
        "etc__os-release": b"ID=debian\nVERSION_ID=13\n", "var__lib__dpkg__status": status, "usr__share__doc__plain__copyright": b"Free to use",
        "usr__share__doc__bash__copyright": b"Files: *\nLicense: GPL-3+\n text\n\nFiles: x\nLicense: MIT\n\nLicense: GPL-3+\n"}))
    parts = []
    found, checks = engine.run_checks("cloud", "image:" + target, None, parts)
    assert checks["components"] == "ok"
    assert [(components.purl(c), c.licence) for c in parts] == [("pkg:deb/debian/bash@5%2Bb1", "GPL-3+, MIT"), ("pkg:deb/debian/plain@1", "")]
    assert not [f for f in found if f.rule_id.startswith("licence")]  # every Linux image has such packages


def test_export(client, project, sources, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setenv("UNISEC_SCAN_ROOT", str(project))
    a = add(client, "code", project, name="Shop")
    url = f"/api/assets/{a}/components"
    assert client.get(url).status_code == 404
    scan(client, a)
    assert client.get("/api/assets").json()[0]["components_at"]
    r = client.get(url)
    assert r.headers["content-disposition"] == f'attachment; filename="asset-{a}.cdx.json"'
    bom = r.json()
    assert (bom["bomFormat"], bom["metadata"]["component"]["name"]) == ("CycloneDX", "Shop")
    licences = {c["name"]: c.get("licenses") for c in bom["components"]}
    assert licences == {"Foo_Bar": [{"expression": "AGPL-3.0"}], "private-thing": None, "github.com/a/b": [{"expression": "Apache-2.0"}],
                        "@x/y": [{"expression": "(MIT OR GPL-3.0)"}]}
    assert r.content == client.get(url).content
    with db.session() as s:
        [plan] = advice.suggest(list(s.scalars(select(db.FindingRow))))
        assert "Licence that restricts use" in [x["title"] for x in plan["steps"]]
    for f in project.rglob("*.*"):
        f.unlink()
    (project / "a.py").write_text("x = 1")
    scan(client, a)
    assert client.get(url).status_code == 404  # no old list for a project that changed
    client.post("/api/logout")
    assert client.get(url).status_code == 401


def test_unreachable_source_is_given_up(monkeypatch):
    asked = []

    def blocked(request):
        asked.append(1)
        raise httpx.ConnectTimeout("x")
    monkeypatch.setattr(intel, "client", lambda: httpx.Client(transport=httpx.MockTransport(blocked)))
    [reason] = components.look_up([Component(type="npm", name=f"p{i}", version="1", files=["a"]) for i in range(1000)])
    assert len(asked) < 30
    assert reason.endswith("so the rest was not looked up")
