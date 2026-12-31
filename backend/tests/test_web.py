import datetime
import ssl

import pytest
from conftest import Server, Vulnerable, serve
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from unisec import engine, targets
from unisec.scanners import web


def test_vulnerable_site(site):
    findings, checks = engine.run_checks("web", site.url)
    rules = {f.rule_id for f in findings}
    assert {"web.header.csp", "web.header.clickjacking", "web.header.nosniff", "web.cookie.flags", "web.transport.http",
            "web.technology", "web.exposed", "web.cors.reflect", "web.xss.reflected", "web.sqli.error",
            "web.redirect.open"} <= rules
    assert "web.header.hsts" not in rules  # only meaningful over HTTPS
    assert [f.title for f in findings if f.rule_id == "web.exposed"] == ["Environment file exposed"]  # no soft-404 hits
    text = " ".join(f.model_dump_json() for f in findings)
    assert "topsecretvalue" not in text
    assert "hunter2" not in text
    assert not site.deleted  # links that may change data are left alone
    assert checks["tls"].startswith("skipped")
    assert checks["nuclei"] == "skipped: nuclei is not installed"


def test_never_leaves_the_host(site):
    c = web.Client(site.url)
    with pytest.raises(targets.TargetError):
        c.get("http://example.invalid/")


def test_unreachable_is_a_failure_not_a_clean_result():
    with pytest.raises(RuntimeError, match="No check could run"):
        engine.run_checks("web", "http://127.0.0.1:1/")


def test_untrusted_certificate(tmp_path):
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9)).sign(key, hashes.SHA256()))
    pem = tmp_path / "c.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    server = Server(("127.0.0.1", 0), Vulnerable)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    serve(server)
    try:
        findings, checks = engine.run_checks("web", f"https://127.0.0.1:{server.server_address[1]}/")
        assert {"web.tls.certificate", "web.header.hsts"} <= {f.rule_id for f in findings}
        assert checks["tls"] == "ok"
    finally:
        server.shutdown()
