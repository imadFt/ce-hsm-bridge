#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Runs the unit tests of both crypto tokens in a container that has
# a software HSM with ML-DSA (SoftHSM2 built from a pinned development commit).
#
# Usage: CE_HOME=/path/to/ejbca-ce scripts/test-p11v32.sh
#
# CE_HOME is an EJBCA CE source tree at the supported release tag; only its
# lib/ directory is read. The repository is mounted read-only and copied
# inside the container, so nothing is written to the working tree.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${CE_HOME:?Set CE_HOME to an EJBCA CE source tree}"
[[ -d "$CE_HOME/lib" ]] || { echo "No lib/ directory under CE_HOME=$CE_HOME" >&2; exit 2; }

IMAGE=ce-hsm-bridge-p11v32-test
# shellcheck source=scripts/build-lib.sh
source "$ROOT/scripts/build-lib.sh"
build_images docker build --target p11v32-test -t "$IMAGE" -f "$ROOT/docker/Dockerfile" "$ROOT"

exec docker run --rm \
    -v "$ROOT":/src:ro \
    -v "$CE_HOME/lib":/ce/lib:ro \
    -v ce-hsm-bridge-gradle-cache:/root/.gradle \
    "$IMAGE" sh -c '
        set -e
        mkdir /work && cd /src
        tar -c --exclude=.git --exclude=.work --exclude=build --exclude=.gradle . | tar -x -C /work
        cd /work
        status=0
        ./gradlew --no-daemon -q -PceHome=/ce -PrequireHsm=true \
            -Ppkcs11Library=/usr/lib64/pkcs11/libsofthsm2.so \
            --continue :pkcs11-token:test :p11v32-token:test :p11v32-token:jar || status=$?
        echo "--- test results"
        grep -ho "<testsuite [^>]*" *-token/build/test-results/test/*.xml \
            | sed -E "s/.*name=\"([^\"]*)\".*tests=\"([0-9]+)\".*skipped=\"([0-9]+)\".*failures=\"([0-9]+)\".*errors=\"([0-9]+)\".*/\1: \2 tests, \3 skipped, \4 failures, \5 errors/"
        if [ "$status" -ne 0 ]; then
            grep -h -B1 -A12 "<failure\|<error" *-token/build/test-results/test/*.xml | cut -c1-400
        fi
        exit "$status"
    '
