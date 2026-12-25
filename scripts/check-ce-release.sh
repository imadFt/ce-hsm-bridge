#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Tells whether a CE release newer than the supported one exists, and whether
# the patches still apply to it.
#
#   scripts/check-ce-release.sh
#
# Prints the supported and the latest release tag. When a newer one exists,
# it clones that tag into a temporary directory, tries each patch of
# ce-patches/ on it, and exits with status 10. Exit status 0: up to date.
# Requirements: git.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO=https://github.com/Keyfactor/ejbca-ce.git

supported="r$(sed -n 's/^ARG CE_VERSION=//p' "$ROOT/docker/Dockerfile")"
[[ -d "$ROOT/ce-patches/$supported" ]] || { echo "No ce-patches/$supported directory" >&2; exit 2; }

# Release tags look like r9.6.3; the newest is the highest version number.
latest="$(git ls-remote --tags "$REPO" 'r[0-9]*' | sed -n 's#.*refs/tags/\(r[0-9][0-9.]*\)$#\1#p' \
    | sort -t. -k1.2,1n -k2,2n -k3,3n | tail -1)"
[[ -n "$latest" ]] || { echo "No release tag found in $REPO" >&2; exit 2; }

echo "supported: $supported"
echo "latest:    $latest"
newest="$(printf '%s\n%s\n' "$supported" "$latest" | sort -t. -k1.2,1n -k2,2n -k3,3n | tail -1)"
if [[ "$latest" == "$supported" || "$newest" == "$supported" ]]; then
    echo "Up to date."
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git clone --quiet --depth 1 --branch "$latest" "$REPO" "$work/ce" 2>/dev/null
echo
echo "Patches of ce-patches/$supported on $latest:"
# In order, each on top of the previous ones: a later patch may need an earlier one.
for patch in "$ROOT/ce-patches/$supported"/*.patch; do
    if git -C "$work/ce" apply "$patch" 2>/dev/null; then
        echo "- applies:        $(basename "$patch")"
    else
        echo "- DOES NOT APPLY: $(basename "$patch")"
    fi
done
exit 10
