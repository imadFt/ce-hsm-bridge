#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Initialises the tokens of a software HSM once. PINs are read from mounted secret files
# and handed to pkcs11-tool through the environment, never as arguments.
set -eu

# HSM_LIB: the PKCS#11 library; SoftHSM2 by default.
LIB="${HSM_LIB:-/usr/lib64/pkcs11/libsofthsm2.so}"
LABEL="${HSM_TOKEN_LABEL:?HSM_TOKEN_LABEL is not set}"
SO_PIN_FILE="${HSM_SO_PIN_FILE:?HSM_SO_PIN_FILE is not set}"
USER_PIN_FILE="${HSM_USER_PIN_FILE:?HSM_USER_PIN_FILE is not set}"

HSM_SO_PIN="$(cat "$SO_PIN_FILE")"
HSM_USER_PIN="$(cat "$USER_PIN_FILE")"
export HSM_SO_PIN HSM_USER_PIN

# HSM_EXTRA_TOKEN_LABELS: more tokens (slots) with the same PINs, separated by spaces.
for label in "$LABEL" ${HSM_EXTRA_TOKEN_LABELS:-}; do
    if pkcs11-tool --module "$LIB" --list-token-slots 2>/dev/null | grep -q "token label *: *${label}\$"; then
        echo "Token '${label}' already exists, nothing to do."
        continue
    fi
    # The next free slot comes right after the initialised ones (SoftHSM2 always
    # shows one more; Kryoptic has the slots of its configuration, in order).
    # Only initialised ones have a label. Initialising an existing token would erase it.
    index="$(pkcs11-tool --module "$LIB" --list-token-slots 2>/dev/null | grep -c "token label" || true)"
    pkcs11-tool --module "$LIB" --init-token --slot-index "$index" --label "$label" --so-pin env:HSM_SO_PIN >/dev/null
    pkcs11-tool --module "$LIB" --token-label "$label" --init-pin --login --login-type so \
        --so-pin env:HSM_SO_PIN --pin env:HSM_USER_PIN >/dev/null
    echo "Token '${label}' initialised."
done
