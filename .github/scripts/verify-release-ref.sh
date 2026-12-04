#!/usr/bin/env bash
# Decides whether this release run publishes, and checks that a published ref is a proper
# release: a tag v<version of build.zig.zon> on a commit of master, with every manifest
# at that version.
#
# Environment: EVENT_NAME (push or workflow_dispatch), DRY_RUN (workflow_dispatch input,
# empty on push), GITHUB_REF_TYPE, GITHUB_REF_NAME, GITHUB_SHA.
# Writes version=, tag= and publish=true|false to GITHUB_OUTPUT (stdout outside Actions).
set -euo pipefail

fail() {
    echo "verify-release-ref: $*" >&2
    exit 1
}

cd "$(dirname "$0")/../.."
scripts/set-version --check
version="$(scripts/set-version --print)"
tag="v$version"

case "$EVENT_NAME" in
push) publish=true ;;
workflow_dispatch)
    case "$DRY_RUN" in
    true) publish=false ;;
    false) publish=true ;;
    *) fail "dry_run input is '$DRY_RUN', expected true or false" ;;
    esac
    ;;
*) fail "unexpected event $EVENT_NAME" ;;
esac

if [ "$publish" = true ]; then
    [ "$GITHUB_REF_TYPE" = tag ] || fail "a release runs on a tag, not the $GITHUB_REF_TYPE $GITHUB_REF_NAME (dry_run runs anywhere)"
    [ "$GITHUB_REF_NAME" = "$tag" ] || fail "tag $GITHUB_REF_NAME does not match build.zig.zon version $version (expected $tag)"
    [ "$(git rev-parse "refs/tags/$tag^{commit}")" = "$GITHUB_SHA" ] || fail "tag $tag does not point at $GITHUB_SHA"
    git fetch --no-tags --quiet origin +refs/heads/master:refs/remotes/origin/master
    git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/master || fail "$tag ($GITHUB_SHA) is not on master"
fi

output="${GITHUB_OUTPUT:-/dev/stdout}"
{
    echo "version=$version"
    echo "tag=$tag"
    echo "publish=$publish"
} >>"$output"
echo "verify-release-ref: version $version, publish $publish"
