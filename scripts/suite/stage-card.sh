# SPDX-License-Identifier: LGPL-2.1-or-later
# Stage "card": both crypto tokens on a simulated smart card.
# The CA talks to OpenSC's PKCS#11 library, which talks PC/SC to a virtual
# reader, behind which jCardSim runs IsoApplet (a PKI applet for Java Card).
# Everything but the card is what a real card or USB token would use.
#
# A card is not an HSM: one slot, one PIN, room for a handful of keys, RSA and
# ECDSA only. The cases are therefore few.
# Sourced by scripts/suite.sh.

CARD_LIB=/usr/lib64/pkcs11/opensc-pkcs11.so

stage_card_env() {
    P11_LIB="$CARD_LIB"
    # IsoApplet takes a PIN of at most 16 characters and a PUK of exactly 16.
    SUITE_USER_PIN_BYTES=6 SUITE_SO_PIN_BYTES=8 env_up compose.card.yaml
}

card_objects() {
    "${COMPOSE[@]}" exec -T card-sim sh -c \
        'CARD_PIN="$(cat "$CARD_PIN_FILE")" pkcs11-tool --login --pin env:CARD_PIN --list-objects --type privkey' 2>&1
}

# card_ca <token> <token type> <CA name> <key specification> <signature algorithm>
#   crypto token on the card's slot (by index), one key generated on the card
#   (the card has little room, so each CA uses a single key for everything), a CA on it, a certificate and a CRL that verify.
card_ca() {
    local token="$1" type="$2" ca="$3" keyspec="$4" sigalg="$5" d="$CASE_DIR"
    # One crypto token of each type on the card's only slot: CE asks for a confirmation before a second one.
    if [[ -z "$(token_status "$token")" ]]; then
        cli_pin cryptotoken create --token "$token" --pin null --autoactivate false --type "$type" \
            --lib "$CARD_LIB" --slotlabeltype SLOT_INDEX --slotlabel 0
    fi
    [[ "$(token_status "$token")" == "active" ]] || cli_pin cryptotoken activate --token "$token"
    [[ "$(token_status "$token")" == "active" ]] || fail "the crypto token on the card is not active"
    cli cryptotoken generatekey --token "$token" --alias "${ca}Key" --keyspec "$keyspec"
    cli_text cryptotoken testkey --token "$token" --alias "${ca}Key" | tee "$d/testkey.txt"
    grep -q "tested successfully" "$d/testkey.txt" || fail "the key on the card does not sign"
    init_ca "$ca" "$token" "${ca}Key" "${ca}Key" "$keyspec" "$sigalg" 365
    fetch_ca_cert "$ca" "$d/ca.pem"
    issue_end_entity "$ca" "$(printf '%s' "$ca" | tr '[:upper:]' '[:lower:]')-user" "$d"
    fetch_new_crl "$ca" "$d/ca.crl"
    openssl verify -crl_check -CAfile "$d/ca.pem" -CRLfile "$d/ca.crl" "$d/ee.pem" || fail "the certificate signed by the card does not verify"
    card_objects > "$d/card-objects.txt"
    grep -q "label: *${ca}Key" "$d/card-objects.txt" || fail "the CA key is not on the card"
    echo "$type on the card: $(sig_alg x509 "$d/ee.pem"), keys generated on the card"
}

# After a restart of the CA the token needs its PIN again, then signs with the same card key.
card_restart() {
    local token="$1" ca="$2"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    [[ "$(token_status "$token")" == "offline" ]] || fail "the crypto token should be offline after a restart"
    cli_pin cryptotoken activate --token "$token"
    cli_text ca createcrl --caname "$ca" | tee "$CASE_DIR/crl.txt"
    grep -q "CRL with number" "$CASE_DIR/crl.txt" || fail "the CA does not sign after the restart"
}

# Fills the card: keys are generated until the card refuses one. That generation
# must fail with an error, leave nothing behind, and leave the token and its CA working.
card_full() {
    local token="$1" ca="$2" n before after
    for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
        before="$(card_objects | grep -c "Private Key Object")"
        cli_text cryptotoken generatekey --token "$token" --alias "fill$n" --keyspec RSA2048 > "$CASE_DIR/generate-$n.txt" || true
        grep -q "Key pair generated successfully" "$CASE_DIR/generate-$n.txt" || break
        before=""
    done
    [[ -n "$before" ]] || skip "the card still took a key after 16 more"
    cat "$CASE_DIR/generate-$n.txt"
    grep -q "Key pair generation failed" "$CASE_DIR/generate-$n.txt" || fail "the card refused a key and the crypto token did not report it"
    after="$(card_objects | grep -c "Private Key Object")"
    [[ "$after" -eq "$before" ]] || fail "the failed generation left a key on the card ($before before, $after after)"
    cli_text cryptotoken listkeys --token "$token" | grep -q "fill$n" && fail "the failed key is listed"
    cli_text ca createcrl --caname "$ca" | tee "$CASE_DIR/crl.txt"
    grep -q "CRL with number" "$CASE_DIR/crl.txt" || fail "the CA no longer signs after the failed generation"
    echo "card full with $before private keys: the next one is refused with an error, nothing left behind, the CA still signs"
}

stage_card_cases() {
    case_run -q card/classic/rsa2048-ca   card_ca CardClassic PKCS11CryptoToken CardClassicRsa RSA2048 SHA256WithRSA
    case_run -q card/v32/ec-p256-ca       card_ca CardV32 Pkcs11V32CryptoToken CardV32Ec secp256r1 SHA256withECDSA
    case_run -q card/v32/restart          card_restart CardV32 CardV32Ec
    # The restart left the classic token without its PIN: card_ca types it again.
    case_run    card/v32/rsa2048-pss-ca   card_ca CardV32 Pkcs11V32CryptoToken CardV32Pss RSA2048 SHA256withRSAandMGF1
    case_run    card/classic/ec-p256-ca   card_ca CardClassic PKCS11CryptoToken CardClassicEc secp256r1 SHA256withECDSA
    case_run    card/v32/card-full        card_full CardV32 CardV32Ec
}
