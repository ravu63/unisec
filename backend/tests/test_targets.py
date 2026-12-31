import pytest

from unisec import targets
from unisec.targets import TargetError


@pytest.mark.parametrize("ip", ["169.254.169.254", "100.100.100.200", "168.63.129.16", "0.0.0.0", "224.0.0.1", "fe80::1",
                                "fd00:ec2::254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"])
def test_metadata_and_special_addresses_are_never_allowed(ip):
    with pytest.raises(TargetError):  # even though the tests allow private networks
        targets.check_ip(ip)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.20.0.2", "::1", "fd12::1", "::ffff:10.0.0.1",
                                "100.64.0.1"])
def test_private_addresses_need_the_setting(ip, monkeypatch):
    targets.check_ip(ip)
    monkeypatch.delenv("UNISEC_ALLOW_PRIVATE")
    with pytest.raises(TargetError):
        targets.check_ip(ip)
    assert targets.check_ip("8.8.8.8") == "8.8.8.8"


def test_one_private_answer_rejects_the_name(monkeypatch):
    monkeypatch.delenv("UNISEC_ALLOW_PRIVATE")
    monkeypatch.setattr(targets.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 0)), (2, 1, 6, "", ("10.0.0.5", 0))])
    with pytest.raises(TargetError):
        targets.resolve("rebind.test")


@pytest.mark.parametrize(("kind", "target", "ports"), [
    ("web", "file:///etc/passwd", None), ("web", "http://user:pw@127.0.0.1/", None), ("web", "http://127.0.0.1/\r\nX: y", None),
    ("web", "http://127.0.0.1:99999/", None),
    ("network", "-oN/tmp/x", None), ("network", "10.0.0.0/16", None), ("network", "127.0.0.1", "0-70000"),
    ("network", "127.0.0.1", "1-5000"), ("network", "127.0.0.1;id", None), ("web", "http://127.0.0.1", "80"),
    ("cloud", "aws:123", None), ("code", "ext::sh -c id", None), ("code", "ssh://host/x", None)])
def test_bad_targets(kind, target, ports):
    with pytest.raises(TargetError):
        targets.validate(kind, target, ports, local=True)


def test_paths(tmp_path, monkeypatch):
    inside = tmp_path / "root" / "p"
    inside.mkdir(parents=True)
    with pytest.raises(TargetError):  # API users cannot name server paths by default
        targets.check_path(str(inside))
    assert targets.check_path(str(inside), local=True)
    monkeypatch.setenv("UNISEC_SCAN_ROOT", str(tmp_path / "root"))
    assert targets.check_path(str(inside))
    for bad in (tmp_path, inside / ".." / "..", tmp_path / "rootless"):
        with pytest.raises(TargetError):
            targets.check_path(str(bad), local=True)
