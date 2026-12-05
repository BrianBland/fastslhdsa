#!/usr/bin/env bash
# Java binding (bindings/java/PACKAGING.md).
#
#   java.sh test                    a fresh Gradle project with a source dependency on
#                                   bindings/java of the repository (Gradle checks it out and the
#                                   build runs Zig); the JUnit suite incl. KATs against it.
#                                   Gradle source dependencies follow a branch, so this uses this
#                                   checkout through a temporary branch at FASTSLHDSA_GIT_REV.
#   java.sh package <dist> <out> [maven-dir]
#                                   JNI libraries for every target (zig cc), then the jar,
#                                   sources and javadoc jars, POM and Gradle module into <out>,
#                                   the jar tested from a Maven repository directory, which is
#                                   also copied to [maven-dir] (the layout Maven Central takes)
set -euo pipefail
cd "$(dirname "$0")/../../.."

case "${1:-}" in
test)
    git branch --force fastslhdsa-install-test "$FASTSLHDSA_GIT_REV"
    # Gradle needs a native path: C:/... on Windows, where pwd says /c/...
    repository="$(pwd)"
    if command -v cygpath >/dev/null; then repository="/$(cygpath -m "$repository")"; fi
    bindings/java/scripts/consumer-test git "file://$repository" fastslhdsa-install-test
    ;;
package)
    [ "$#" = 3 ] || [ "$#" = 4 ] || exit 2
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    version="$(scripts/set-version --print)"
    bindings/java/scripts/build-natives "$2" "$work/natives"
    bindings/java/scripts/package "$work/natives" "$work/maven"
    bindings/java/scripts/consumer-test maven "$work/maven"
    mkdir -p "$3"
    find "$work/maven/io/github/gakonst/fastslhdsa/$version" -maxdepth 1 -type f \
        \( -name '*.jar' -o -name '*.pom' -o -name '*.module' \) -exec cp {} "$3/" \;
    if [ "$#" = 4 ]; then
        mkdir -p "$4"
        cp -R "$work/maven/." "$4/"
    fi
    ;;
*)
    echo "usage: java.sh test | package <dist> <out>" >&2
    exit 2
    ;;
esac
