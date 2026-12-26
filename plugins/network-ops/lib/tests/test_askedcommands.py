# Tests for lib/askedcommands: starting network-snapshot's runner on the commands a user said yes to.
# A stand-in script takes the place of snapshot.py. What is a plain read is also covered by
# network-vuln-scan's and network-pqc-readiness's own tests.
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import askedcommands  # noqa: E402


def test_a_filter_is_left_off_and_the_first_word_is_spelled_out():
    assert askedcommands.runnable("sh  ip ssh | include KEX") == "show ip ssh"
    with pytest.raises(ValueError):
        askedcommands.runnable("show ip ssh | tee flash:x")


@pytest.mark.parametrize("body, error", [
    ("import json, sys; print(json.dumps({'argv': sys.argv[1:]}))", None),
    ("import sys; sys.exit('no inventory at x')", "network-snapshot stopped: no inventory at x"),
    ("print('hello')", "network-snapshot printed no report"),
])
def test_the_runners_report_or_its_error_comes_back(tmp_path, body, error):
    script = tmp_path / "stand_in.py"
    script.write_text(body, encoding="utf-8")
    got = askedcommands.run(script, tmp_path, tmp_path / "asked.json")
    assert got["error"] == error and got["ok"] is (error is None)
    if not error:
        assert got["report"]["argv"] == ["--repo", str(tmp_path), "--run-commands", str(tmp_path / "asked.json")]
