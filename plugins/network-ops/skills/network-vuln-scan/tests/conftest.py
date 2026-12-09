# Shared test setup for network-vuln-scan: no test reads endoflife.date over the network. A scan
# that refreshes its advisories (vulnscan.refresh_advisories) also refreshes the end-of-support
# dates (support.fetch); in tests that read fails, so the recorded answers in the copied advisory
# cache (fixtures/advisories/endoflife) are what the lookup uses. Tests of the fetch itself pass
# their own recorded responses (get=).
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import support  # noqa: E402


@pytest.fixture(autouse=True)
def no_endoflife_network(monkeypatch):
    def offline(url):
        raise OSError(f"no network in tests: {url}")
    monkeypatch.setattr(support, "_get", offline)
