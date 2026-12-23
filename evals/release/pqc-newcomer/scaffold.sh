#!/usr/bin/env bash
# Builds ./net for this case from saved or hand-written files (no devices, no network).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
py=python3; command -v python3 >/dev/null 2>&1 || py=python
"$py" "$here/../_pqc_readiness/pqc_kit.py" newcomer "$PWD" --in-place
