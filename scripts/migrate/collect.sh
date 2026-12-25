#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Records what a CA installation knows about its crypto tokens, keys and CAs,
# so that the state before and after a migration can be compared with
# compare.sh. It reads only; with --new-crl it also makes every CA sign a new
# CRL, which proves that the CA can use its key.
#
# Run it where the CA's command line runs (on the CA host or inside its
# container), once before the migration and once after:
#   collect.sh /path/to/before
#   collect.sh /path/to/after --new-crl
#
# EJBCA_CLI   the command line script; default /opt/keyfactor/bin/ejbca.sh
#
# Crypto tokens must be active for their keys to be listed. No PIN is read,
# written or passed by this script.
set -eu

[ $# -ge 1 ] || { echo "usage: collect.sh <output directory> [--new-crl]" >&2; exit 2; }
OUT="$1"
NEW_CRL=0
[ "${2:-}" = "--new-crl" ] && NEW_CRL=1
CLI="${EJBCA_CLI:-/opt/keyfactor/bin/ejbca.sh}"
[ -x "$CLI" ] || { echo "collect.sh: $CLI is not executable; set EJBCA_CLI" >&2; exit 2; }

mkdir -p "$OUT"
rm -f "$OUT"/tokens.txt "$OUT"/keys-*.txt "$OUT"/cas.txt "$OUT"/ca-*.pem "$OUT"/crl-*.pem "$OUT"/errors.txt
: > "$OUT/errors.txt"

# The command line prints log lines: "<date> <level> [<class>] (main) <text>". Keep the text.
cli() {
    "$CLI" "$@" 2>&1 | sed -n 's/^[0-9-]* [0-9:,+]* *[A-Z]* *\[[^]]*\] (main) //p' | grep -v "PropertyDescriptor" || true
}

# --- crypto tokens: one line each, "NAME" (ID)<tab>TYPE, STATUS, AUTO-ACTIVATION, PROPERTIES
cli cryptotoken list | grep '^ *"' | grep -v '^ *"NAME" (ID)' | sed 's/^ *//' > "$OUT/tokens.txt"

# --- keys of every crypto token: alias, algorithm, specification, subject key identifier
while IFS= read -r line; do
    name="$(printf '%s\n' "$line" | sed 's/^"\(.*\)" (-\{0,1\}[0-9]*).*$/\1/')"
    id="$(printf '%s\n' "$line" | sed 's/^".*" (\(-\{0,1\}[0-9]*\)).*$/\1/')"
    cli cryptotoken listkeys --token "$name" > "$OUT/listkeys.tmp"
    if grep -q "ALIAS" "$OUT/listkeys.tmp"; then
        sed '1,/ALIAS/d' "$OUT/listkeys.tmp" | sed 's/^ *//' | grep -v '^$' | sort > "$OUT/keys-$id.txt" || true
    else
        echo "crypto token \"$name\": keys could not be listed (is it active?)" >> "$OUT/errors.txt"
    fi
    rm -f "$OUT/listkeys.tmp"
done < "$OUT/tokens.txt"

# --- CAs: number<tab>name, and the CA certificate of each
cli ca listcas | sed -n 's/^CA Name: //p' | awk '{ printf "%d\t%s\n", NR, $0 }' > "$OUT/cas.txt"
while IFS="$(printf '\t')" read -r number name; do
    cli ca getcacert --caname "$name" -f "$OUT/ca-$number.pem" > /dev/null
    [ -s "$OUT/ca-$number.pem" ] || echo "CA \"$name\": certificate could not be exported" >> "$OUT/errors.txt"
    if [ "$NEW_CRL" -eq 1 ]; then
        cli ca createcrl --caname "$name" > "$OUT/createcrl.tmp"
        grep -q "CRL with number" "$OUT/createcrl.tmp" || echo "CA \"$name\": a new CRL could not be created" >> "$OUT/errors.txt"
        rm -f "$OUT/createcrl.tmp"
        cli ca getcrl --caname "$name" -f "$OUT/crl-$number.pem" -pem > /dev/null
    fi
done < "$OUT/cas.txt"

echo "collected: $(wc -l < "$OUT/tokens.txt" | tr -d ' ') crypto tokens, $(wc -l < "$OUT/cas.txt" | tr -d ' ') CAs, $(wc -l < "$OUT/errors.txt" | tr -d ' ') problems (see $OUT/errors.txt)"
