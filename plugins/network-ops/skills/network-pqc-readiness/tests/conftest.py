# Shared test setup for network-pqc-readiness: no test opens a vendor page over the network. A test
# serves saved pages with pqc_lab.serve; anything else that tries to go out fails the test.
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import vendorpages  # noqa: E402


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(url):
        raise AssertionError(f"a test tried to open {url}")
    monkeypatch.setattr(vendorpages, "http_get", refuse)
