#!/usr/bin/env bash
# Builds ./net and ./sec for this case from the skill's saved fixtures (no devices, no network).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
py=python3; command -v python3 >/dev/null 2>&1 || py=python
"$py" "$here/../_vuln_scan/workspace.py" unconfirmed "$PWD"
