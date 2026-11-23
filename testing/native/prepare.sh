#!/usr/bin/env bash
set -euo pipefail

bin=${BUSBAR_BIN:-}

# Convert native Windows paths only when running in a Windows POSIX environment.
case "$bin" in
    [a-zA-Z]:[\\/]* | '\\'?*[\\/]?*)
        case "$(/usr/bin/uname -s 2>/dev/null)" in
            MINGW* | MSYS* | CYGWIN*) bin=$(cygpath -u -- "$bin") || bin= ;;
        esac
        ;;
esac

if [[ "$bin" != /* || ! -f "$bin" || ! -x "$bin" ]]; then
    printf '%s\n' 'BUSBAR_BIN must be set to an absolute path to a regular executable file' >&2
    exit 1
fi
