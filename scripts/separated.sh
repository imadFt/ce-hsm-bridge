#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# The separated environment: software HSM in one zone, CA in another, joined
# by a p11-kit socket. See docs/separated-hsm.md.
#
#   scripts/separated.sh up      generate the PINs, build, start, wait for the CA
#   scripts/separated.sh down    stop it and delete its data and PINs
#
# The PINs are random, in .work/separated/secrets (ignored by git).
# In the CA zone the PKCS#11 library is /usr/lib64/p11-kit-proxy.so.
set -euo pipefail

IT_NAME=separated
IT_COMPOSE_FILE=compose.separated.yaml
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
KEEP=1      # this script decides itself when to delete the environment

case "${1:-}" in
    up)
        start_environment
        log "ready: admin pages on https://127.0.0.1:${EJBCA_HTTPS_PORT:-18443}/ejbca/adminweb/ (https only) ; HSM PINs in $SECRETS_DIR"
        ;;
    down)
        KEEP=0  # the exit handler stops the environment and deletes its data
        ;;
    *)
        sed -n '3,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        exit 2
        ;;
esac
