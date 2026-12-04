#!/usr/bin/env bash
# Python binding (bindings/python/PACKAGING.md).
#
#   python.sh test                    pip install from git at FASTSLHDSA_GIT_URL@FASTSLHDSA_GIT_REV
#                                     into a fresh venv; tests, KATs and the example against it
#   python.sh package <dist> <out>    wheels for every platform and the sdist into <out>,
#                                     twine check, then the wheel of this machine tested
#
# PYTHON names the interpreter (default python3; the workflows set python).
set -euo pipefail
cd "$(dirname "$0")/../../.."
python="${PYTHON:-python3}"

case "${1:-}" in
test)
    "$python" bindings/python/scripts/test_install.py --git "$FASTSLHDSA_GIT_URL@$FASTSLHDSA_GIT_REV"
    ;;
package)
    [ "$#" = 3 ] || exit 2
    tools="$(mktemp -d)"
    trap 'rm -rf "$tools"' EXIT
    "$python" -m venv "$tools/venv"
    tools_python="$tools/venv/bin/python"
    [ -x "$tools_python" ] || tools_python="$tools/venv/Scripts/python.exe"
    "$tools_python" -m pip install --quiet twine
    "$tools_python" bindings/python/scripts/build_wheels.py --dist "$2" --out "$3" --twine-check
    "$python" bindings/python/scripts/test_install.py --wheels "$3"
    ;;
*)
    echo "usage: python.sh test | package <dist> <out>" >&2
    exit 2
    ;;
esac
