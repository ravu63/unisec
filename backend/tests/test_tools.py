import subprocess
import sys
import time

import pytest

from unisec import tools
from unisec.schema import CheckSkipped


@pytest.fixture(autouse=True)
def python_as_tool(monkeypatch):
    monkeypatch.setattr(tools, "available", lambda name: sys.executable)


def test_silent_crash_is_not_a_clean_result():
    with pytest.raises(RuntimeError, match="boom"):
        tools.run_json("t", "-c", "raise ImportError('boom')")
    with pytest.raises(RuntimeError, match="no output"):
        tools.run_json("t", "-c", "pass")


def test_exit_codes():
    with pytest.raises(CheckSkipped):
        tools.run_json("t", "-c", "raise SystemExit(128)", nothing=128)
    with pytest.raises(RuntimeError, match="exited with 3"):
        tools.run_json("t", "-c", "raise SystemExit(3)")
    assert tools.run_json("t", "-c", "print('[]')") == []


def test_tools_do_not_inherit_secrets(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    monkeypatch.setenv("OPENAI_API_KEY", "x")
    out = tools.run("t", "-c", "import os; print([k for k in os.environ if k.startswith(('AWS_', 'OPENAI_', 'DATABASE'))])")
    assert out.strip() == "[]"


def test_time_limit_holds_when_helpers_keep_running():
    """As git does on Windows: the program is stopped, and its helper still holds the output."""
    helper = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)']); time.sleep(15)"
    began = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        tools.limited([sys.executable, "-c", helper], 2)
    assert time.monotonic() - began < 10
