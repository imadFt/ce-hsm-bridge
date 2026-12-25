#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Creates the slots of Bouncy HSM once, through its REST interface: it has no
# free slot that C_InitToken could initialise. The PINs are read from mounted
# secret files and sent in the body of the request, never as arguments.
set -eu

URL="${BOUNCYHSM_URL:?BOUNCYHSM_URL is not set}"
SO_PIN="$(cat "${HSM_SO_PIN_FILE:?HSM_SO_PIN_FILE is not set}")"
USER_PIN="$(cat "${HSM_USER_PIN_FILE:?HSM_USER_PIN_FILE is not set}")"

tries=0
until curl -fsS -o /dev/null "$URL/Slot" 2>/dev/null; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo "Bouncy HSM does not answer at $URL" >&2; exit 1; }
    sleep 1
done

for label in "${HSM_TOKEN_LABEL:?HSM_TOKEN_LABEL is not set}" ${HSM_EXTRA_TOKEN_LABELS:-}; do
    if curl -fsS "$URL/Slot" | grep -qi "\"label\":\"$label\""; then
        echo "Token '$label' already exists, nothing to do."
        continue
    fi
    printf '{"IsHwDevice":true,"Description":"%s","Token":{"Label":"%s","SimulateHwRng":true,"SimulateHwMechanism":true,"SoPin":"%s","UserPin":"%s"}}' \
        "$label" "$label" "$SO_PIN" "$USER_PIN" \
        | curl -fsS -o /dev/null -H 'Content-Type: application/json' --data-binary @- "$URL/Slot"
    echo "Token '$label' created."
done
