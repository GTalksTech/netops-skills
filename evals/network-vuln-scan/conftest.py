# Test setup for the network-vuln-scan eval (kept outside the plugin, so its answer key never ships):
# the same as the skill's own tests/conftest.py. The skill's scripts are importable, and no test
# reads endoflife.date over the network: the recorded answers in the copied advisory cache are used.
# The repo-root conftest.py gives every test its own settings file and home folder.
import sys
from pathlib import Path

import pytest

SKILL = Path(__file__).resolve().parents[2] / "plugins" / "network-ops" / "skills" / "network-vuln-scan"
sys.path.insert(0, str(SKILL / "scripts"))
import support  # noqa: E402


@pytest.fixture(autouse=True)
def no_endoflife_network(monkeypatch):
    def offline(url):
        raise OSError(f"no network in tests: {url}")
    monkeypatch.setattr(support, "_get", offline)
