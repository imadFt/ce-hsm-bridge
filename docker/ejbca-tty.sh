#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Runs the EJBCA CLI attached directly to the terminal.
#
# The stock ejbca.sh pipes the CLI output through grep, which leaves the JVM
# without a console, so commands that prompt for a PIN fail. This wrapper runs
# the same CLI without the pipe so that a PIN can be typed at the prompt
# instead of being passed as an argument.
ejbcaHome="$(dirname "$(realpath "${0}")")/../ejbca"
exec java -Xms32m -Xmx64m \
    --add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED \
    -Dlog4j1.compatibility=true \
    -jar "${ejbcaHome}/dist/ejbca-ejb-cli/ejbca-ejb-cli.jar" "$@"
