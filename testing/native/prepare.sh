#!/usr/bin/env bash
set -euo pipefail

bin=${BUSBAR_BIN:-}
if [[ "$bin" != /* || ! -f "$bin" || ! -x "$bin" ]]; then
    printf '%s\n' 'BUSBAR_BIN must be set to an absolute path to a regular executable file' >&2
    exit 1
fi
