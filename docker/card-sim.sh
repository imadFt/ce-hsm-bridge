#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Runs a simulated smart card: pcscd with a virtual reader, and a Java Card
# simulator (jCardSim) holding IsoApplet. The card is personalised once, with
# the PIN and PUK read from mounted secret files. The card lives in the memory
# of the simulator: it is gone when this container stops.
set -eu
CARD_PIN="$(cat "${CARD_PIN_FILE:?CARD_PIN_FILE is not set}")"
CARD_PUK="$(cat "${CARD_PUK_FILE:?CARD_PUK_FILE is not set}")"
export CARD_PIN CARD_PUK

rm -f /run/pcscd/pcscd.comm /run/pcscd/pcscd.pid /run/pcscd/ready
/usr/sbin/pcscd --foreground 2>&1 | sed 's/^/pcscd: /' &
until [ -S /run/pcscd/pcscd.comm ]; do sleep 1; done

cat > /tmp/jcardsim.cfg <<EOC
com.licel.jcardsim.card.applet.0.AID=F276A288BCFBA69D34F31001
com.licel.jcardsim.card.applet.0.Class=xyz.wendland.javacard.pki.isoapplet.IsoApplet
com.licel.jcardsim.card.ATR=3B80800101
com.licel.jcardsim.vsmartcard.host=localhost
com.licel.jcardsim.vsmartcard.port=35963
EOC
java -noverify -cp /opt/card-sim/applet:/opt/card-sim/jcardsim.jar \
    com.licel.jcardsim.remote.VSmartCard /tmp/jcardsim.cfg >/dev/null &
SIM=$!
until opensc-tool --list-readers 2>/dev/null | grep -q "Yes"; do sleep 1; done

# Installs the applet in the simulator, then creates the PKCS#15 structure on the card.
opensc-tool --card-driver default --send-apdu 80b800001a0cf276a288bcfba69d34f310010cf276a288bcfba69d34f3100100 >/dev/null
pkcs15-init --create-pkcs15 --so-pin env:CARD_PIN --so-puk env:CARD_PUK >/dev/null
pkcs11-tool --list-token-slots | grep "token label"
touch /run/pcscd/ready
echo "simulated card ready"
wait "$SIM"
