"""Every download is fixed to an exact copy. A name such as "3.12-slim" or "v4" can point to something else tomorrow."""
import re
from pathlib import Path

ROOT = Path(__file__).parents[2]


def test_images():
    files = [ROOT / "docker-compose.yml", ROOT / "backend/Dockerfile", ROOT / "frontend/Dockerfile"]
    names = [n for f in files for n in re.findall(r"(?m)^(?:FROM|\s*image:)\s+(\S+)", f.read_text("utf-8"))]
    own = [n for n in names if n.startswith("${UNISEC_IMAGES:-}unisec-")]
    assert len(own) == 2
    assert len(names) > 8
    assert [n for n in names if n not in own and not re.search(r"@sha256:[0-9a-f]{64}$", n)] == []


def test_actions():
    files = [ROOT / "action.yml", *(ROOT / ".github/workflows").glob("*.yml")]
    used = [n for f in files for n in re.findall(r"uses:\s*([^\s,}]+)", f.read_text("utf-8"))]
    assert len(used) > 5
    assert [n for n in used if n != "./" and not re.search(r"@[0-9a-f]{40}$", n)] == []


def test_python_tools():
    for f in (ROOT / "backend/locks").glob("*.txt"):
        entries = re.split(r"(?m)^(?=[a-z])", f.read_text("utf-8"))[1:]
        assert len(entries) > 20
        assert [e[:40] for e in entries if "==" not in e or "--hash=sha256:" not in e] == []
