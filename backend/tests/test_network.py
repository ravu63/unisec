import contextlib

import httpx
import pytest

from unisec import engine, intel
from unisec.scanners import network


def test_discovery_identification_and_configuration(banner_server, monkeypatch):
    ssh = banner_server(b"SSH-2.0-OpenSSH_7.4p1 Debian-10\r\n")
    redis = banner_server(b"", {b"PING": b"+PONG\r\n"})
    monkeypatch.setitem(network.NAMES, redis, "redis")
    findings, checks = engine.run_checks("network", "127.0.0.1", f"1,{ssh},{redis}")
    by = {(f.rule_id, f.location) for f in findings}
    assert ("network.port.open", f"127.0.0.1:{ssh}") in by
    assert ("network.noauth.redis", f"127.0.0.1:{redis}") in by
    assert ("network.internal-service", f"127.0.0.1:{redis}") in by
    assert not any(loc == "127.0.0.1:1" for _, loc in by)
    assert checks["cve"] == "skipped: UNISEC_OFFLINE is set"


@pytest.mark.parametrize(("banner", "cpe"), [
    ("SSH-2.0-OpenSSH_7.4p1 Debian", "cpe:2.3:a:openbsd:openssh:7.4:"), ("Server: nginx/1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:"),
    ("Server: nginx", ""), ("hello", "")])
def test_version_to_cpe(banner, cpe):
    s = network.identify("h", "1.2.3.4", 9999, banner)
    assert s.cpe.startswith(cpe) if cpe else s.cpe == ""


def test_cve_correlation(monkeypatch):
    seen = []

    def answer(req):
        seen.append(req.url)
        return httpx.Response(200, json={"vulnerabilities": [{"cve": {
            "id": "CVE-2018-15473", "descriptions": [{"lang": "en", "value": "User enumeration."}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}]},
            "weaknesses": [{"description": [{"value": "CWE-362"}]}]}}]})
    monkeypatch.setattr(intel, "client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    s = network.identify("host.test", "1.2.3.4", 22, "SSH-2.0-OpenSSH_7.4")
    other = network.identify("other.test", "1.2.3.5", 22, "SSH-2.0-OpenSSH_7.4")
    a, b = network.cves([s, other])
    assert (a.cve, a.cvss, a.severity, a.cwe, a.location) == ("CVE-2018-15473", 5.3, "medium", "CWE-362", "host.test:22")
    assert b.location == "other.test:22"
    assert len(seen) == 1  # one lookup per version
    assert "host.test" not in str(seen[0])  # the target is not disclosed


def test_nmap_output():
    xml = '''<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.4">
        <cpe>cpe:/a:openbsd:openssh:7.4</cpe></service></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
      <port protocol="tcp" portid="6379"><state state="open"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port></ports></host></nmaprun>'''
    out = network.parse_nmap(xml, {"1.2.3.4": "h.test"})
    nginx = network.parse_nmap(xml.replace("openbsd:openssh:7.4", "igor_sysoev:nginx:1.18.0"), {})
    assert nginx[0].cpe == "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"  # the name NVD uses
    assert [(s.where, s.name) for s in out] == [("h.test:22", "ssh"), ("h.test:443", "https"), ("h.test:6379", "redis")]
    assert out[0].cpe == "cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*"


def test_redis_cves_are_looked_up_under_both_vendors(monkeypatch):
    asked = []
    monkeypatch.setattr(network.intel, "nvd_lookup", lambda known: asked.extend(known) or [])
    network.cves([network.Service("h", "1.2.3.4", 6379, "redis", cpe="cpe:2.3:a:redis:redis:5.0.0:*:*:*:*:*:*:*")])
    assert [c.split(":")[3] for _, c in asked] == ["redis", "redislabs"]


@pytest.mark.parametrize(("answers", "asked"), [([503, 200], 2), ([429, None, 200], 3), ([404], 1), ([503] * 4, 4), ([None] * 4, 4)])
def test_nvd_that_refuses_is_asked_again(monkeypatch, answers, asked):
    """None: the connection breaks."""
    seen, waits = [], []

    def answer(request):
        seen.append(request.url)
        if (status := answers[len(seen) - 1]) is None:
            raise httpx.ReadTimeout("x")
        return httpx.Response(status, json={"vulnerabilities": []})
    monkeypatch.setattr(intel, "client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    monkeypatch.setattr(intel.time, "sleep", waits.append)
    with pytest.raises(httpx.HTTPError) if answers[-1] in (503, None) else contextlib.nullcontext():
        assert intel.nvd_lookup([("a:80", "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*")]) == []
    assert (len(seen), waits) == (asked, [10, 30, 60][:asked - 1])
