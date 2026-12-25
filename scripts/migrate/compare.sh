#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Compares two directories written by collect.sh, one from before a migration
# and one from after (the latter with --new-crl), and reports whether the
# migrated installation uses the same crypto tokens, the same keys and the
# same CA certificates, and whether every CA can still sign.
#
#   compare.sh /path/to/before /path/to/after
#
# Needs bash and openssl. Exit status 0 when everything matches.
set -euo pipefail

[[ $# -eq 2 ]] || { echo "usage: compare.sh <before directory> <after directory>" >&2; exit 2; }
BEFORE="$1"; AFTER="$2"
for dir in "$BEFORE" "$AFTER"; do
    [[ -f "$dir/tokens.txt" && -f "$dir/cas.txt" ]] || { echo "compare.sh: $dir was not written by collect.sh" >&2; exit 2; }
done

problems=0
ok()  { printf 'ok    %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; problems=$((problems + 1)); }

# A token line is: "NAME" (ID)<tab>TYPE, STATUS, AUTO-ACTIVATION, PROPERTIES...
token_id()    { sed 's/^".*" (\(-\{0,1\}[0-9]*\)).*$/\1/' <<<"$1"; }
token_name()  { sed 's/^"\(.*\)" (-\{0,1\}[0-9]*).*$/\1/' <<<"$1"; }
token_type()  { cut -f2 <<<"$1" | cut -d, -f1 | tr -d ' '; }
# Everything after TYPE, STATUS and AUTO-ACTIVATION: library, slot, attributes file.
token_props() { cut -f2 <<<"$1" | cut -d, -f4- | sed 's/^ *//'; }
# A key line is: ALIAS<tab>ALGORITHM SPECIFICATION SUBJECTKEYID. The identifier is a hash of the
# public key; the wording of the specification is not stable (prime256v1, P-256).
key_ids()     { awk -F'\t' '{ n = split($2, f, " "); print $1 "\t" f[n] }' "$1"; }
fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }

if [[ -s "$BEFORE/errors.txt" ]]; then
    echo "note: problems recorded before the migration:"; sed 's/^/      /' "$BEFORE/errors.txt"
fi
if [[ -s "$AFTER/errors.txt" ]]; then
    while IFS= read -r line; do bad "after the migration: $line"; done < "$AFTER/errors.txt"
fi

echo "--- crypto tokens"
while IFS= read -r before_line; do
    id="$(token_id "$before_line")"; name="$(token_name "$before_line")"; type="$(token_type "$before_line")"
    after_line="$(grep -F "\" ($id)" "$AFTER/tokens.txt" || true)"
    if [[ -z "$after_line" ]]; then bad "crypto token \"$name\" ($id) is missing after the migration"; continue; fi
    if [[ "$(token_name "$after_line")" != "$name" ]]; then bad "crypto token $id changed its name"; fi
    if [[ "$(token_type "$after_line")" != "$type" ]]; then
        bad "crypto token \"$name\" changed its type from $type to $(token_type "$after_line")"
    elif [[ "$(token_props "$after_line")" != "$(token_props "$before_line")" ]]; then
        bad "crypto token \"$name\" changed its properties: '$(token_props "$before_line")' became '$(token_props "$after_line")'"
    else
        ok "crypto token \"$name\": same type ($type) and same properties"
    fi
    if [[ -f "$BEFORE/keys-$id.txt" ]]; then
        if [[ ! -f "$AFTER/keys-$id.txt" ]]; then
            bad "crypto token \"$name\": its keys could not be listed after the migration"
        elif [[ "$(key_ids "$BEFORE/keys-$id.txt")" != "$(key_ids "$AFTER/keys-$id.txt")" ]]; then
            bad "crypto token \"$name\": the keys differ"; diff "$BEFORE/keys-$id.txt" "$AFTER/keys-$id.txt" | sed 's/^/      /' || true
        else
            ok "crypto token \"$name\": same $(wc -l < "$BEFORE/keys-$id.txt" | tr -d ' ') keys, same aliases, same public key identifiers"
            if ! diff -q "$BEFORE/keys-$id.txt" "$AFTER/keys-$id.txt" >/dev/null; then
                echo "note  crypto token \"$name\": same keys, but some key specifications are worded differently:"
                diff "$BEFORE/keys-$id.txt" "$AFTER/keys-$id.txt" | grep '^[<>]' | sed 's/^/      /' || true
            fi
        fi
    fi
done < "$BEFORE/tokens.txt"

echo "--- CAs"
while IFS=$'\t' read -r number name; do
    after_number="$(awk -F'\t' -v n="$name" '$2 == n { print $1 }' "$AFTER/cas.txt")"
    if [[ -z "$after_number" ]]; then bad "CA \"$name\" is missing after the migration"; continue; fi
    if [[ ! -s "$BEFORE/ca-$number.pem" || ! -s "$AFTER/ca-$after_number.pem" ]]; then
        bad "CA \"$name\": its certificate was not exported on both sides"; continue
    fi
    if [[ "$(fingerprint "$BEFORE/ca-$number.pem")" == "$(fingerprint "$AFTER/ca-$after_number.pem")" ]]; then
        ok "CA \"$name\": same CA certificate"
    else
        bad "CA \"$name\": the CA certificate changed"
    fi
    crl="$AFTER/crl-$after_number.pem"
    if [[ ! -s "$crl" ]]; then
        bad "CA \"$name\": no CRL was created after the migration (run collect.sh with --new-crl)"
    # The CRL made after the migration must verify with the CA certificate from before it.
    elif openssl crl -in "$crl" -CAfile "$BEFORE/ca-$number.pem" -noout 2>&1 | grep -q "verify OK"; then
        ok "CA \"$name\": signed CRL number $(openssl crl -in "$crl" -noout -crlnumber | cut -d= -f2) after the migration with its original key"
    else
        bad "CA \"$name\": the CRL created after the migration does not verify with the original CA certificate"
    fi
done < "$BEFORE/cas.txt"

echo
if [[ $problems -eq 0 ]]; then
    echo "MIGRATION CHECK PASSED"
else
    echo "MIGRATION CHECK FAILED: $problems problem(s)"; exit 1
fi
