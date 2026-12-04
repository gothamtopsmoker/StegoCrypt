#!/usr/bin/env bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAIN_SCRIPT="$SCRIPT_DIR/cybersec.py"

if [[ ! -f "$MAIN_SCRIPT" ]]; then
    echo "[BŁĄD] Nie znaleziono pliku cybersec.py w katalogu: $SCRIPT_DIR" >&2
    exit 1
fi

PY_BIN=""
PY_ARGS=()

check_python() {
    local bin="$1"
    shift
    if command -v "$bin" >/dev/null 2>&1; then
        if "$bin" "$@" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
            PY_BIN="$bin"
            PY_ARGS=("$@")
            return 0
        fi
    fi
    return 1
}

if check_python python3; then
    :
elif check_python python; then
    :
elif check_python py -3; then
    :
else
    echo "[BŁĄD] Wymagany jest Python w wersji 3.10 lub nowszej." >&2
    echo "Zainstaluj Python 3.10+ (np. menedżerem pakietów systemu Linux/macOS lub ze strony https://www.python.org/downloads/) i spróbuj ponownie." >&2
    exit 1
fi

if [[ $# -eq 0 ]]; then
    exec "$PY_BIN" ${PY_ARGS[@]+"${PY_ARGS[@]}"} "$MAIN_SCRIPT" --interactive
else
    exec "$PY_BIN" ${PY_ARGS[@]+"${PY_ARGS[@]}"} "$MAIN_SCRIPT" "$@"
fi
