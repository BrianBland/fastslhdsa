#!/usr/bin/env bash
# NOT SET UP (docs/RELEASING.md appendix). Signs the tested Maven artifacts, uploads them as one
# bundle to the Central Portal (publishingType AUTOMATIC) and waits until Central reports
# PUBLISHED; skips a version already on Maven Central. Needs MAVEN_CENTRAL_USERNAME,
# MAVEN_CENTRAL_PASSWORD (a portal user token), MAVEN_GPG_PRIVATE_KEY, MAVEN_GPG_PASSPHRASE.
#   .github/scripts/publish/maven-central.sh <version> <maven-repository-dir>
set -euo pipefail
[ "$#" = 2 ] || { echo "usage: maven-central.sh <version> <maven-repository-dir>" >&2; exit 2; }
version="$1"
path="io/github/gakonst/fastslhdsa/$version"
if curl -fsI -o /dev/null "https://repo1.maven.org/maven2/$path/fastslhdsa-$version.pom"; then
    echo "maven central: io.github.gakonst:fastslhdsa:$version already published"
    exit 0
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
printf '%s\n' "$MAVEN_GPG_PRIVATE_KEY" | gpg --batch --import
mkdir -p "$work/bundle/$path"
cp "$2/$path"/* "$work/bundle/$path/"
for file in "$work/bundle/$path"/*; do
    case "$file" in *.asc | *.md5 | *.sha1 | *.sha256 | *.sha512) continue ;; esac
    gpg --batch --yes --pinentry-mode loopback --passphrase "$MAVEN_GPG_PASSPHRASE" --armor --detach-sign "$file"
    [ -f "$file.md5" ] || md5sum "$file" | cut -d' ' -f1 >"$file.md5"
    [ -f "$file.sha1" ] || sha1sum "$file" | cut -d' ' -f1 >"$file.sha1"
done
(cd "$work/bundle" && zip -q -r "$work/bundle.zip" io)
authorization="$(printf '%s:%s' "$MAVEN_CENTRAL_USERNAME" "$MAVEN_CENTRAL_PASSWORD" | base64 -w0)"
deployment="$(curl -fsS -H "Authorization: Bearer $authorization" -F "bundle=@$work/bundle.zip" \
    "https://central.sonatype.com/api/v1/publisher/upload?publishingType=AUTOMATIC&name=fastslhdsa-$version")"
echo "maven central: deployment $deployment"
checks_max=60
for ((check = 0; check < checks_max; check++)); do
    state="$(curl -fsS -X POST -H "Authorization: Bearer $authorization" \
        "https://central.sonatype.com/api/v1/publisher/status?id=$deployment" |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["deploymentState"])')"
    echo "maven central: $state"
    case "$state" in
    PUBLISHED) exit 0 ;;
    FAILED) exit 1 ;;
    esac
    sleep 30
done
echo "maven central: not published after $checks_max checks; see https://central.sonatype.com/publishing/deployments" >&2
exit 1
