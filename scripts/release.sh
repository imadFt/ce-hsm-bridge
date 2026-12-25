#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Builds the archive of a release: the content of the repository at HEAD, plus
# prebuilt/ with the compiled classes and the source of the changed files, so that the image can be built without
# compiling. Publishes nothing.
#
# The same commit gives the same archive, byte for byte: anyone can build it
# again and compare its SHA-256 with the published one.
#
# Usage: scripts/release.sh [output directory]     (default: .work/release)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/.work/release}"
IMAGE=ce-hsm-bridge-release-build
CE_VERSION="$(sed -n 's/^ARG CE_VERSION=//p' "$ROOT/docker/Dockerfile" | head -1)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/p11v32-token/build.gradle.kts")"
OTHER="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/pkcs11-token/build.gradle.kts")"
NAME="ce-hsm-bridge-$VERSION-ce$CE_VERSION"

fail() { echo "release: $*" >&2; exit 1; }
[[ "$VERSION" == "$OTHER" ]] || fail "the two modules have different versions: $VERSION and $OTHER"
[[ -z "$(git -C "$ROOT" status --porcelain)" ]] || fail "there are uncommitted changes: the archive is made from HEAD"

tmp="$(mktemp -d)"
containers=()
cleanup() {
    [[ ${#containers[@]} -eq 0 ]] || docker rm -f "${containers[@]}" >/dev/null
    rm -rf "$tmp"
}
trap cleanup EXIT

# Build from the committed files, not from the working directory.
mkdir "$tmp/tree"
git -C "$ROOT" archive HEAD | tar -x -C "$tmp/tree"
docker build ${RELEASE_BUILD_ARGS:-} -f "$tmp/tree/docker/Dockerfile" --target build -t "$IMAGE" "$tmp/tree"

built="$(docker create "$IMAGE")"; containers+=("$built")
official="$(docker create "keyfactor/ejbca-ce:$CE_VERSION")"; containers+=("$official")
docker cp -q "$built:/out" "$tmp/built"
# The changed files of CE, complete, as they were compiled.
sed -n 's#^+++ b/##p' "$tmp/tree/ce-patches/r$CE_VERSION/"*.patch | sort -u > "$tmp/changed"
while IFS= read -r file; do
    mkdir -p "$tmp/tree/prebuilt/source/$(dirname "$file")"
    docker cp -q "$built:/src/ejbca-ce/$file" "$tmp/tree/prebuilt/source/$file"
done < "$tmp/changed"
docker cp -q "$official:/opt/keyfactor/ejbca/dist" "$tmp/official"

mkdir -p "$OUT"
python3 "$ROOT/scripts/release-archive.py" "$tmp/tree" "$tmp/built" "$tmp/official" \
    "$OUT/$NAME.tar.gz" "$NAME" "$(git -C "$ROOT" log -1 --format=%ct)"
(cd "$OUT" && openssl dgst -sha256 -r "$NAME.tar.gz" | sed 's/ \*/  /' > "$NAME.tar.gz.sha256" && cat "$NAME.tar.gz.sha256")
