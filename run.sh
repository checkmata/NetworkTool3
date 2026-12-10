#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

if ! command -v rrdtool >/dev/null; then
    printf '%s\n' 'Install rrdtool to collect live OpenNMS metrics.' >&2
fi

exec python3 app.py
