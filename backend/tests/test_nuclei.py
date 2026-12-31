import json

import pytest

from unisec.scanners.web import only_reads, parse_nuclei


def test_nuclei_output():
    line = json.dumps({"template-id": "CVE-2021-41773", "matched-at": "http://h/x", "info": {
        "name": "Apache path traversal", "severity": "high", "description": "d", "reference": ["https://r"],
        "classification": {"cve-id": ["cve-2021-41773"], "cwe-id": ["cwe-22"], "cvss-score": 7.5}}})
    [f] = parse_nuclei(line + "\n\n")
    assert (f.cve, f.cwe, f.cvss, f.severity, f.location) == ("CVE-2021-41773", "CWE-22", 7.5, "high", "http://h/x")
    [g] = parse_nuclei(json.dumps({"template-id": "t", "host": "h", "info": {"name": "n", "severity": "unknown"}}))
    assert (g.severity, g.cve) == ("info", None)


@pytest.mark.parametrize("http", [
    [{"path": ["{{BaseURL}}/.git/config"]}],
    [{"method": "HEAD", "path": ["{{RootURL}}/"]}],
    [{"raw": ["@timeout: 20s\nGET /version HTTP/1.1\nHost: {{Hostname}}\n"]}],
])
def test_nuclei_templates_that_only_read_may_run(http):
    assert only_reads({"http": http})


@pytest.mark.parametrize("template", [
    {"http": [{"method": "POST", "path": ["{{BaseURL}}/login"]}]},
    {"http": [{"path": ["{{BaseURL}}/"]}, {"raw": ["DELETE /users/1 HTTP/1.1\nHost: {{Hostname}}\n"]}]},  # one is enough
    {"http": [{"raw": ["{{verb}} / HTTP/1.1\nHost: {{Hostname}}\n"]}]},
    {"http": [{"path": ["https://api.example.com/?q={{token}}"]}]},  # another host
    {"http": [{"raw": ["@Host: https://other.example\nGET / HTTP/1.1\nHost: x\n"]}]},
    {"http": [{"path": ["{{BaseURL}}/run?cmd=id"]}]},
    {"http": [{"path": ["{{BaseURL}}/?url=http://interact.sh"]}]},
    {"http": [{"path": ["{{BaseURL}}/"], "body": "x"}]},
    {"http": [{"path": ["{{BaseURL}}/"]}], "self-contained": True},
    {"http": [{"path": ["{{BaseURL}}/"]}], "javascript": []},
    {"tcp": [{"host": ["{{Hostname}}"]}]},
    {},
])
def test_nuclei_templates_that_could_change_something_are_refused(template):
    assert not only_reads(template)
