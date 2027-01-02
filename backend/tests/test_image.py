"""Container images: a pretend registry on this machine, and no Docker."""
import gzip
import hashlib
import http.server
import io
import json
import tarfile

import httpx
import pytest
from conftest import serve

from unisec import advice, db, engine, intel, targets
from unisec.scanners import image

DEBIAN = b'PRETTY_NAME="Debian 13"\nID=debian\nVERSION_ID="13"\n'
STATUS = b"""Package: libssl3
Status: install ok installed
Source: openssl (3.0.1-1)
Version: 3.0.1-1+b2
Description: text
 Version: 9 (a line of the text)

Package: openssl
Status: install ok installed
Version: 3.0.1-1

Package: removed
Status: deinstall ok config-files
Version: 1

Package: linux-libc-dev
Status: install ok installed
Source: linux
Version: 6.1
"""


def layer(**files):
    """Names are written with __ for / here."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in files.items():
            m = tarfile.TarInfo("./" + name.replace("__", "/"))
            m.size = len(data)
            t.addfile(m, io.BytesIO(data))
    return out.getvalue()


BASE = layer(**{"etc__os-release": DEBIAN, "var__lib__dpkg__status": b"Package: old\nVersion: 1\n"})
TOP = layer(var__lib__dpkg__status=STATUS)


def saved(path, *layers):
    with tarfile.open(path, "w") as t:
        names = [f"{i}/layer.tar" for i in range(len(layers))]
        for name, data in [*zip(names, layers, strict=True), ("manifest.json", json.dumps([{"Layers": names}]).encode())]:
            m = tarfile.TarInfo(name)
            m.size = len(data)
            t.addfile(m, io.BytesIO(data))
    return str(path)


class Registry(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        s = self.server
        s.asked.append((self.path, self.headers.get("Authorization")))
        status, headers, body = 200, {}, b""
        if self.path.startswith("/token"):
            body = json.dumps({"token": "t0ken"}).encode()
        elif self.path.startswith("/storage/"):
            body = s.blobs[self.path.rpartition("/")[2]]
        elif s.login or self.headers.get("Authorization") != "Bearer t0ken":
            status, headers = 401, {"WWW-Authenticate": f'Bearer realm="{s.url}/token",service="test"'}
        elif "/blobs/" in self.path:  # like the real ones: the data is somewhere else
            status, headers = 307, {"Location": s.storage + "/storage/" + self.path.rpartition("/")[2]}
        else:
            body = s.manifests.get(self.path.rpartition("/")[2], b"")
            status = 200 if body else 404
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def registry():
    s = serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry))
    s.url = f"http://127.0.0.1:{s.server_address[1]}"
    s.storage = s.url.replace("127.0.0.1", "localhost")
    s.asked, s.login, s.blobs, s.manifests = [], False, {}, {}

    def push(tag, *layers):
        found = []
        for x in layers:
            data = gzip.compress(x)
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            s.blobs[digest] = data
            found.append({"digest": digest, "size": len(data), "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"})
        one = json.dumps({"layers": found}).encode()
        digest = "sha256:" + hashlib.sha256(one).hexdigest()
        s.manifests[digest] = one
        s.manifests[tag] = json.dumps({"mediaType": image.INDEX[0], "manifests": [
            {"digest": "sha256:" + "0" * 64, "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": digest, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
    s.push = push
    yield s
    s.shutdown()
    s.server_close()


def record(name, ecosystem="Debian:13", package="openssl", fixed="3.0.9-1", **kw):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"id": name, "affected": [{"package": {"ecosystem": ecosystem, "name": package}, "ranges": [{"events": events}]},
                                     {"package": {"ecosystem": "Debian:99", "name": package}, "ranges": [{"events": [{"fixed": "99"}]}]}]} | kw


@pytest.fixture
def osv(monkeypatch):
    """osv(records) -> list of questions"""
    def start(*records):
        asked = []

        def answer(request):
            q = json.loads(request.content)
            asked.append((q["package"]["ecosystem"], q["package"]["name"], q["version"]))
            return httpx.Response(200, json={"vulns": records[1:]} if "page_token" in q else {"vulns": records[:1], "next_page_token": "2"})
        monkeypatch.setattr(intel, "client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
        return asked
    return start


def test_from_a_registry(registry, osv):
    registry.push("1.0", BASE, TOP)
    asked = osv(record("DEBIAN-CVE-2024-0001", severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]),
                record("DEBIAN-CVE-2024-0002", fixed=None), record("DSA-1-1", upstream=["CVE-2024-0003"]), record("DEBIAN-CVE-2024-0004", withdrawn="2024"))
    name = registry.url.removeprefix("http://") + "/team/app:1.0"
    found, checks = engine.run_checks("cloud", targets.validate("cloud", "image:" + name))
    assert checks == {"system-age": "ok", "system-packages": "ok", "components": "ok"}
    assert set(asked) == {("Debian:13", "openssl", "3.0.1-1")}  # by source, and neither removed packages nor the kernel
    [bad, waiting] = found
    assert (bad.title, bad.severity, bad.location, bad.cve) == ("openssl 3.0.1-1: CVE-2024-0001", "critical", name, "CVE-2024-0001")
    assert bad.remediation == "Update openssl. Fixed in: 3.0.9-1."
    assert "libssl3, openssl" in bad.description
    assert waiting.description.startswith("1 known")
    assert {a for p, a in registry.asked if p.startswith("/storage")} == {None}  # the token stays with the registry


def test_private_image_and_bad_answers(registry):
    name = registry.url.removeprefix("http://") + "/app"
    registry.login = True
    with pytest.raises(RuntimeError, match="needs a login"):
        engine.run_checks("cloud", f"image:{name}:1")
    registry.login = False
    for body in (b'{"layers": [{"digest": "../../secret"}]}', b'{"schemaVersion": 1}', b'{"manifests": []}', b'{"layers": [{"size": 9000000000}]}',
                 b'{"layers": [{"mediaType": "x.tar+zstd"}]}'):
        registry.manifests["1"] = body
        with pytest.raises((ValueError, TypeError)):
            image.read(f"{name}:1")
    assert not [p for p, _ in registry.asked if "secret" in p]


def test_registry_cannot_send_us_into_the_network(registry, monkeypatch):
    registry.push("1", BASE)
    registry.storage = "http://10.0.0.1"
    with pytest.raises(targets.TargetError, match="HTTPS"):
        image.read(registry.url.removeprefix("http://") + "/app:1")
    registry.storage = "https://169.254.169.254"
    with pytest.raises(targets.TargetError, match="never allowed"):
        image.read(registry.url.removeprefix("http://") + "/app:1")


def test_saved_file(tmp_path, osv):
    osv(record("DEBIAN-CVE-2024-0001"))
    path = saved(tmp_path / "app.tar", BASE, TOP)
    found, _ = engine.run_checks("cloud", targets.validate("cloud", "image:" + path, local=True))
    assert found[0].location == "app.tar"
    with pytest.raises(targets.TargetError):  # dashboard users cannot name files of the server
        targets.validate("cloud", "image:" + path)
    (tmp_path / "x.tar").write_bytes(layer(a=b"1"))
    with pytest.raises(targets.TargetError, match="docker save"):
        image.read(str(tmp_path / "x.tar"))


def test_upper_layers_win(tmp_path):
    def files(*layers):
        return {k: v.decode() for k, v in image.read(saved(tmp_path / "a.tar", *layers)).items()}
    low = layer(**{"etc__os-release": b"1", "var__lib__dpkg__status.d__a": b"a", "var__lib__dpkg__status.d__b": b"b", "etc__other": b"x"})
    assert files(low) == {"etc/os-release": "1", "var/lib/dpkg/status.d/a": "a", "var/lib/dpkg/status.d/b": "b"}
    assert files(low, layer(**{"etc__os-release": b"2"}))["etc/os-release"] == "2"
    assert files(low, layer(**{"var__lib__dpkg__status.d__.wh.a": b""})) == {"etc/os-release": "1", "var/lib/dpkg/status.d/b": "b"}
    assert files(low, layer(**{"var__lib__.wh.dpkg": b""})) == {"etc/os-release": "1"}
    assert files(low, layer(**{"var__.wh..wh..opq": b"", "var__lib__dpkg__status.d__c": b"c"})) == {"etc/os-release": "1", "var/lib/dpkg/status.d/c": "c"}


def test_alpine_and_ubuntu(osv):
    asked = osv()
    image.outdated("x", {"etc/os-release": b"ID=alpine\nVERSION_ID=3.25.1\n", "lib/apk/db/installed": b"C:Q1\nP:libcrypto3\nV:3.1-r1\no:openssl\n\nP:musl\nV:1\n"})
    image.outdated("x", {"usr/lib/os-release": b'ID=ubuntu\nVERSION_ID="26.04"\n', "var/lib/dpkg/status": b"Package: a\nVersion: 1\n"})
    assert set(asked) == {("Alpine:v3.25", "openssl", "3.1-r1"), ("Alpine:v3.25", "musl", "1"), ("Ubuntu:26.04:LTS", "a", "1")}


def test_unsupported_system_is_never_clean(osv):
    """The databases forget old systems, so an empty answer means nothing there."""
    osv(record("DLA-1-1", "Debian:10", upstream=["CVE-2024-0003", "DEBIAN-CVE-2024-0003", "CVE-2024-0005"]))
    files = {"etc/os-release": b"ID=debian\nVERSION_ID=10\n", "var/lib/dpkg/status": STATUS}
    assert image.age("x", files)[0].severity == "high"
    with pytest.raises(image.CheckPartial, match="no longer supported") as e:
        image.outdated("x", files)
    assert [f.cve for f in e.value.findings] == ["CVE-2024-0003", "CVE-2024-0005"]
    assert image.ended("alpine", "3.2") == ""
    assert image.ended("debian", "99") is None


@pytest.mark.parametrize("text", [b"", b"ID=fedora\nVERSION_ID=40", b"ID=debian"])
def test_unknown_system_is_a_failure_not_a_clean_result(tmp_path, text):
    with pytest.raises(RuntimeError, match="No check could run"):
        engine.run_checks("cloud", "image:" + saved(tmp_path / "a.tar", layer(**{"etc__os-release": text})))


def test_names(monkeypatch):
    monkeypatch.setattr(targets, "resolve", lambda host: host)
    d = "sha256:" + "a" * 64
    for name, parts in {"nginx": ("registry-1.docker.io", "library/nginx", "latest"), "me/app:1.0": ("registry-1.docker.io", "me/app", "1.0"),
                        "docker.io/nginx": ("registry-1.docker.io", "library/nginx", "latest"), "ghcr.io/a/b/c:X": ("ghcr.io", "a/b/c", "X"),
                        "localhost:5000/a": ("localhost:5000", "a", "latest"), f"quay.io/a/b:1@{d}": ("quay.io", "a/b", d)}.items():
        assert targets.image_name(name) == parts
        assert targets.validate("cloud", "image:" + name) == "image:" + name
    for bad in ("", "UPPER", "a b", "../x", "a/../b", "http://x/y", "a:b:c", "a@sha256:1", "me:pw@host/x", "a?b", "a//b", "-x"):
        with pytest.raises(targets.TargetError):
            targets.validate("cloud", "image:" + bad)


def test_plan_has_one_step_for_an_image():
    def row(package, n):
        f = db.FindingRow(asset_id=1, rule_id=f"image.package.CVE-{n}", title="t", location="app:1", evidence=package, severity="high", status="open",
                          remediation="", references=[], cve=f"CVE-{n}")
        f.asset, f.threat = db.Asset(name="Shop", kind="cloud", target="x"), None
        return f
    [plan] = advice.suggest([row("a==1", 1), row("b==1", 2), row("b==1", 3)])
    assert [s["title"] for s in plan["steps"]] == ["Rebuild app:1 with updated system packages", "Scan again"]
    assert plan["steps"][0]["code"][0]["content"] == "b 1: 2\na 1: 1"


def test_token_that_expires_halfway(registry):
    registry.push("1", BASE, TOP)
    seen = []
    handle = Registry.do_GET

    def expires(self):
        if "/blobs/" in self.path and self.headers.get("Authorization"):
            seen.append(self.path)
            if len(seen) == 2:  # the second layer finds the token too old
                del self.headers["Authorization"]
        handle(self)
    registry.RequestHandlerClass = type("Expiring", (Registry,), {"do_GET": expires})
    assert image.read(registry.url.removeprefix("http://") + "/app:1")["var/lib/dpkg/status"] == STATUS
    assert len([p for p, _ in registry.asked if p.startswith("/token")]) == 2


@pytest.mark.parametrize("status", [429, 503])
def test_outage_is_no_missing_image(registry, status):
    registry.push("1", BASE)
    handle = Registry.do_GET
    registry.RequestHandlerClass = type("Down", (Registry,), {"do_GET": lambda self: self.send_error(status) if self.path.startswith("/token") else handle(self)})
    with pytest.raises(RuntimeError, match=f"HTTP {status}"):
        image.read(registry.url.removeprefix("http://") + "/app:1")


def test_cut_off_download(registry):
    files = {f"var__lib__dpkg__status.d__p{i}": hashlib.sha256(bytes([i])).hexdigest().encode() * 8 for i in range(100)}
    registry.push("1", BASE, layer(**files))
    name = registry.url.removeprefix("http://") + "/app:1"
    assert len(image.read(name)) == 102
    digest, whole = max(registry.blobs.items(), key=lambda x: len(x[1]))
    for cut in range(len(whole) // 2, len(whole), 97):
        registry.blobs[digest] = whole[:cut]
        with pytest.raises((ValueError, tarfile.TarError, EOFError)):
            image.read(name)


def test_digest_in_the_name_is_checked(registry):
    registry.push("1", BASE)
    digest = next(k for k in registry.manifests if k.startswith("sha256"))
    name = registry.url.removeprefix("http://") + "/app@" + digest
    assert image.read(name)
    registry.manifests[digest] += b" "
    with pytest.raises(ValueError, match="another image"):
        image.read(name)


def test_hostile_archives_cannot_fill_the_memory(monkeypatch):
    monkeypatch.setattr(image, "MAX_KEPT", 1000)

    def apply(raw):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r|*", tarinfo=image._Entry) as t:
            files = {}
            image._apply(t, files)
            return files, t.members
    copyrights = {f"usr__share__doc__p{i}__copyright": b"x" * 300 for i in range(4)}
    with pytest.raises(ValueError, match="too large"):
        apply(layer(**copyrights))
    files = {}
    with pytest.raises(ValueError, match="too large"):  # also over several layers
        for name, data in copyrights.items():
            with tarfile.open(fileobj=io.BytesIO(layer(**{name: data})), mode="r|*") as t:
                image._apply(t, files)
    assert apply(layer(a=b"1", b=b"2")) == ({}, [])
    header = tarfile.TarInfo("x")
    header.type, header.size = tarfile.XHDTYPE, 10**9
    with pytest.raises(ValueError, match="header"):
        apply(header.tobuf() + bytes(1024))
