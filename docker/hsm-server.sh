#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Serves the tokens of the software HSM on a Unix socket with p11-kit.
# HSM_SERVED_TOKENS: the labels of the tokens to serve, separated by spaces;
# a token that is not listed is not visible to the CA zone.
set -eu
LIB="${HSM_LIB:-/usr/lib64/pkcs11/libsofthsm2.so}"
SOCKET="${HSM_SOCKET:-/run/p11-kit/hsm.sock}"
set --
for label in ${HSM_SERVED_TOKENS:?HSM_SERVED_TOKENS is not set}; do
    set -- "$@" "pkcs11:token=${label}"
done
rm -f "$SOCKET"
echo "Serving tokens: ${HSM_SERVED_TOKENS} on ${SOCKET}"
exec p11-kit server --foreground --name "$SOCKET" --provider "$LIB" "$@"
