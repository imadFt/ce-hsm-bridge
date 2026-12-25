#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Starts the NetHSM test image, again if it stops within seconds. At start
# NetHSM reads the processor's clock eleven times and refuses to run when two
# readings are equal. The image is for x86-64 only, and the clock emulated on
# an arm64 machine is so coarse that this happens most of the time. On x86-64
# the first start succeeds.
n=0
while [ "$n" -lt 300 ]; do
    n=$((n + 1))
    begin=$(date +%s)
    /start.sh "$@"
    [ $(($(date +%s) - begin)) -le 5 ] || exit 1
done
echo "NetHSM did not start after $n attempts" >&2
exit 1
