# SPDX-License-Identifier: LGPL-2.1-or-later
# Key and crypto token management, for one crypto token.
# Sourced by scripts/suite.sh.

# hsm_private_keys <slot label> <output file>
# In the separated stage the objects are listed in the HSM zone, with the HSM library itself (HSM_ZONE_LIB).
hsm_private_keys() {
    "${COMPOSE[@]}" run --rm -T -e SLOT_LABEL="$1" -e HSM_LIB="${HSM_ZONE_LIB:-$P11_LIB}" --entrypoint sh hsm-init -c \
        'HSM_USER_PIN="$(cat /run/secrets/hsm_user_pin)"; export HSM_USER_PIN;
         pkcs11-tool --module "${HSM_LIB:-/usr/lib64/pkcs11/libsofthsm2.so}" --token-label "$SLOT_LABEL" --login --pin env:HSM_USER_PIN --list-objects --type privkey' \
        > "$2" 2>"$2.err" || { cat "$2.err"; fail "the HSM objects could not be listed"; }
}
hsm_private_key_count() { hsm_private_keys "$1" "$CASE_DIR/objects.txt"; grep -c "Private Key Object" "$CASE_DIR/objects.txt" || true; }

# activate_with <token> <file holding the PIN>
activate_with() {
    python3 "$ROOT/scripts/answer-prompt.py" --secret-file "$2" -- \
        "${COMPOSE[@]}" exec "$CA_SERVICE" /opt/keyfactor/bin/ejbca-tty.sh cryptotoken activate --token "$1"
}
# The command line of CE 9.6.3 reports a failure when the deactivation worked
# (CryptoTokenDeactivateCommand returns its two results the wrong way round),
# so its exit status is ignored and the state is read back instead.
deactivate_token() { cli cryptotoken deactivate --token "$1" || true; }

# "active", "offline" or "" when the token is not listed.
token_status() { cli cryptotoken list 2>&1 | sed -n "s/^.*\"$1\" ([-0-9]*)[[:space:]]*[A-Za-z0-9]*, *\([a-z]*\),.*\$/\1/p" | head -1; }

# token_keys_case <token> <slot label> <key specification> <second key specification> <specification that must be refused>
#   generate, list, test, refuse a duplicate alias, refuse an unknown specification, remove:
#   the HSM object count follows exactly.
token_keys_case() {
    local token="$1" label="$2" keyspec="$3" other="$4" refused="$5" before after
    before="$(hsm_private_key_count "$label")"
    cli cryptotoken generatekey --token "$token" --alias "mgmtA" --keyspec "$keyspec"
    cli cryptotoken generatekey --token "$token" --alias "mgmtB" --keyspec "$other"
    after="$(hsm_private_key_count "$label")"
    [[ "$after" -eq $((before + 2)) ]] || fail "expected $((before + 2)) private keys in the HSM, found $after"
    cli_text cryptotoken listkeys --token "$token" | tee "$CASE_DIR/listkeys.txt"
    grep -q "mgmtA" "$CASE_DIR/listkeys.txt" && grep -q "mgmtB" "$CASE_DIR/listkeys.txt" || fail "the new keys are not listed"
    cli_text cryptotoken testkey --token "$token" --alias mgmtA | tee "$CASE_DIR/testkey.txt"
    grep -q -i "success" "$CASE_DIR/testkey.txt" || fail "the key test did not succeed"

    log "a second key with the same alias must be refused"
    cli_text cryptotoken generatekey --token "$token" --alias "mgmtA" --keyspec "$keyspec" | tee "$CASE_DIR/duplicate.txt" || true
    grep -q "Key pair generated successfully" "$CASE_DIR/duplicate.txt" && fail "a duplicate alias was accepted"
    log "an unknown key specification must be refused"
    cli_text cryptotoken generatekey --token "$token" --alias "mgmtBad" --keyspec "$refused" | tee "$CASE_DIR/bad.txt" || true
    grep -q "Key pair generated successfully" "$CASE_DIR/bad.txt" && fail "the key specification $refused was accepted"
    [[ "$(hsm_private_key_count "$label")" -eq "$after" ]] || fail "a refused generation left an object in the HSM"

    log "removing the keys removes the HSM objects"
    cli cryptotoken removekey --token "$token" --alias mgmtA
    cli cryptotoken removekey --token "$token" --alias mgmtB
    [[ "$(hsm_private_key_count "$label")" -eq "$before" ]] || fail "removing the keys did not remove the HSM objects"
    cli_text cryptotoken listkeys --token "$token" > "$CASE_DIR/listkeys-after.txt"
    grep -q "mgmtA\|mgmtB" "$CASE_DIR/listkeys-after.txt" && fail "removed keys are still listed"
    echo "keys: generate, list, test, refuse, remove -- HSM objects $before -> $after -> $before"
}

# small_ca <CA name> <token>: a root CA on a new ECDSA P-256 key of that token.
small_ca() {
    cli cryptotoken generatekey --token "$2" --alias "$1Key" --keyspec secp256r1
    init_ca "$1" "$2" "$1Key" suiteDefault secp256r1 SHA256withECDSA 365
}

# token_activation_case <token> <name of the CA to create on it>
#   deactivated: the CA cannot sign; a wrong PIN is refused and logged nowhere;
#   the right PIN brings the CA back.
token_activation_case() {
    local token="$1" ca="$2"
    small_ca "$ca" "$token"
    deactivate_token "$token"
    [[ "$(token_status "$token")" != "active" ]] || fail "the crypto token is still active after deactivation"
    cli_text ca createcrl --caname "$ca" | tee "$CASE_DIR/crl-offline.txt" || true
    grep -q "CRL with number" "$CASE_DIR/crl-offline.txt" && fail "the CA signed a CRL while its crypto token was deactivated"

    log "a wrong PIN must be refused"
    ( umask 077; printf 'wrong-%s\n' "$(random_secret)" > "$CASE_DIR/wrong-pin" )
    activate_with "$token" "$CASE_DIR/wrong-pin" | tee "$CASE_DIR/wrong.txt" || true
    rm -f "$CASE_DIR/wrong-pin"
    [[ "$(token_status "$token")" != "active" ]] || fail "the crypto token was activated with a wrong PIN"

    log "the right PIN activates it"
    cli_pin cryptotoken activate --token "$token"
    [[ "$(token_status "$token")" == "active" ]] || fail "the crypto token is not active after activation"
    cli_text ca createcrl --caname "$ca" | tee "$CASE_DIR/crl-online.txt"
    grep -q "CRL with number" "$CASE_DIR/crl-online.txt" || fail "the CA does not sign after reactivation"
    echo "activation: offline CA refuses to sign, wrong PIN refused, right PIN restores signing"
}

# key_attributes_case <slot label> <minimum number of keys>
#   every private key object of the slot was generated in the HSM and cannot leave it.
key_attributes_case() {
    local keys locked expected="always sensitive, never extractable, local"
    # The module of NetHSM does not answer for CKA_LOCAL.
    [[ "${HSM_STAGE:-}" == "nethsm" ]] && expected="always sensitive, never extractable"
    hsm_private_keys "$1" "$CASE_DIR/objects.txt"
    keys="$(grep -c "Private Key Object" "$CASE_DIR/objects.txt" || true)"
    locked="$(grep -c "$expected" "$CASE_DIR/objects.txt" || true)"
    echo "private keys in the HSM slot $1: $keys, generated on board and never extractable: $locked"
    [[ "$keys" -ge "$2" ]] || fail "expected at least $2 private keys, found $keys"
    [[ "$keys" -eq "$locked" ]] || fail "$((keys - locked)) private keys are extractable or were not generated in the HSM"
}

# restart_case <manually activated token> <auto-activated token> <prefix for the names of the two CAs to create>
#   after a restart of the CA: the auto-activated token signs at once, the
#   other one is offline until its PIN is typed.
restart_case() {
    local manual="$1" auto="$2" manual_ca="$3Manual" auto_ca="$3Auto"
    # An earlier restart may have left the token without its PIN.
    [[ "$(token_status "$manual")" == "active" ]] || cli_pin cryptotoken activate --token "$manual"
    small_ca "$manual_ca" "$manual"
    small_ca "$auto_ca" "$auto"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    [[ "$(token_status "$auto")" == "active" ]] || fail "the auto-activated crypto token is not active after the restart"
    cli_text ca createcrl --caname "$auto_ca" | tee "$CASE_DIR/auto.txt"
    grep -q "CRL with number" "$CASE_DIR/auto.txt" || fail "the CA on the auto-activated token does not sign after the restart"
    [[ "$(token_status "$manual")" != "active" ]] || fail "the manually activated crypto token is active without its PIN"
    cli_text ca createcrl --caname "$manual_ca" | tee "$CASE_DIR/manual-offline.txt" || true
    grep -q "CRL with number" "$CASE_DIR/manual-offline.txt" && fail "the CA signed without its crypto token being activated"
    cli_pin cryptotoken activate --token "$manual"
    cli_text ca createcrl --caname "$manual_ca" | tee "$CASE_DIR/manual-online.txt"
    grep -q "CRL with number" "$CASE_DIR/manual-online.txt" || fail "the CA does not sign after its token was reactivated"
    echo "restart: auto-activated token signs at once, the other one only after its PIN"
}

# refused_keygen_case <token> <slot label> <alias prefix> <key specification> <text expected in the refusal>
#   a known limit of the token or of the HSM: the generation is refused with
#   the expected message and leaves nothing in the HSM.
#   A composite key is two keys that CE asks for one after the other
#   (-COMPQ, the ML-DSA one, then -COMPC): when the second is refused CE keeps
#   the first. The case checks that it is the only one left and that the
#   administrator can remove it.
refused_keygen_case() {
    local token="$1" label="$2" alias="$3Root0001" keyspec="$4" expected="$5" before left=0
    case "$keyspec" in MLDSA*-*) [[ "${HSM_STAGE:-}" == "nethsm" ]] || left=1; alias="$alias-COMPOSITE" ;; esac
    before="$(hsm_private_key_count "$label")"
    cli_text cryptotoken generatekey --token "$token" --alias "$alias" --keyspec "$keyspec" | tee "$CASE_DIR/refused.txt" || true
    grep -q "Key pair generated successfully" "$CASE_DIR/refused.txt" \
        && fail "$keyspec is now accepted: remove it from KNOWN_REFUSALS"
    grep -q -- "$expected" "$CASE_DIR/refused.txt" || fail "refused, but not with '$expected'"
    [[ "$(hsm_private_key_count "$label")" -eq $((before + left)) ]] \
        || fail "after the refusal the HSM holds $(hsm_private_key_count "$label") private keys, expected $((before + left))"
    if [[ "$left" -eq 1 ]]; then
        grep -q -- "${alias%-COMPOSITE}-COMPQ" "$CASE_DIR/objects.txt" || fail "the key left behind is not ${alias%-COMPOSITE}-COMPQ"
        log "CE left the first component, ${alias%-COMPOSITE}-COMPQ: removing it"
        cli cryptotoken removekey --token "$token" --alias "${alias%-COMPOSITE}-COMPQ"
        [[ "$(hsm_private_key_count "$label")" -eq "$before" ]] || fail "the component key could not be removed"
    fi
    log "$keyspec refused as expected: $(grep -- "$expected" "$CASE_DIR/refused.txt" | head -1)"
}
