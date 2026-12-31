import json

from unisec.scanners.web import parse_nuclei


def test_nuclei_output():
    line = json.dumps({"template-id": "CVE-2021-41773", "matched-at": "http://h/x", "info": {
        "name": "Apache path traversal", "severity": "high", "description": "d", "reference": ["https://r"],
        "classification": {"cve-id": ["cve-2021-41773"], "cwe-id": ["cwe-22"], "cvss-score": 7.5}}})
    [f] = parse_nuclei(line + "\n\n")
    assert (f.cve, f.cwe, f.cvss, f.severity, f.location) == ("CVE-2021-41773", "CWE-22", 7.5, "high", "http://h/x")
    [g] = parse_nuclei(json.dumps({"template-id": "t", "host": "h", "info": {"name": "n", "severity": "unknown"}}))
    assert (g.severity, g.cve) == ("info", None)
