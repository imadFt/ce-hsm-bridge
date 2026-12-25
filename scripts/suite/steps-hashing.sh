# SPDX-License-Identifier: LGPL-2.1-or-later
# The option that lets the HSM hash RSA and ECDSA messages (hashing = hsm),
# on a PKCS#11 3.2 crypto token of its own.
# Sourced by scripts/suite.sh.

HSM_HASH_TOKEN="SuiteV32Hash"
# On the persistent volume: the crypto token reads it again at every start.
HASH_OPTIONS=/mnt/persistent/suite-hashing.properties

# hashing_token <slot label>: creates the crypto token on first use.
hashing_token() {
    if ! cli cryptotoken list | grep -q "\"$HSM_HASH_TOKEN\""; then
        printf '# options of the crypto token\nhashing = hsm\n' | to_container "$HASH_OPTIONS"
        cli_pin cryptotoken create --token "$HSM_HASH_TOKEN" --pin null --autoactivate true \
            --type Pkcs11V32CryptoToken --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$1" \
            --attr "$HASH_OPTIONS" --forceusedslots
        cli cryptotoken list | grep "\"$HSM_HASH_TOKEN\"" | grep -q Pkcs11V32CryptoToken || fail "crypto token $HSM_HASH_TOKEN was not created"
    fi
    # The crypto token says at start which way it hashes; the unit tests check the mechanism itself.
    # To a file first: grep -q would close the pipe on the log command.
    "${COMPOSE[@]}" logs --no-color ejbca > "$CASE_DIR/ca.log" 2>/dev/null
    grep -q "the HSM hashes the message of RSA and ECDSA signatures" "$CASE_DIR/ca.log" \
        || fail "the crypto token did not report that the HSM hashes"
}

# hashing_lifecycle <slot label> <the arguments of lifecycle after the token>
hashing_lifecycle() {
    hashing_token "$1"; shift
    lifecycle "$HSM_HASH_TOKEN" "$@"
}

# refused_hashing_case <slot label> <CA name> <key specification> <signature algorithm> <text expected in the refusal>
#   the HSM has the key type but not the mechanism that also hashes: no CA is created, and the message says what to do.
refused_hashing_case() {
    local ca="$2" keyspec="$3" sigalg="$4" expected="$5"
    hashing_token "$1"
    cli cryptotoken generatekey --token "$HSM_HASH_TOKEN" --alias "${ca}Key" --keyspec "$keyspec"
    if ( init_ca "$ca" "$HSM_HASH_TOKEN" "${ca}Key" suiteDefault "$keyspec" "$sigalg" 365 ) > "$CASE_DIR/refused.txt" 2>&1; then
        fail "$sigalg hashed by the HSM is now accepted: remove it from KNOWN_REFUSALS"
    fi
    grep -q -- "$expected" "$CASE_DIR/refused.txt" || { tail -20 "$CASE_DIR/refused.txt"; fail "refused, but not with '$expected'"; }
    cli cryptotoken removekey --token "$HSM_HASH_TOKEN" --alias "${ca}Key"
    log "$sigalg hashed by the HSM refused as expected: $(grep -o "with the message hashed by the HSM.*" "$CASE_DIR/refused.txt" | head -1)"
}

# hashing_options_case <slot label>: options that are not understood are refused when the token is created.
hashing_options_case() {
    local label="$1" name file text
    hashing_token "$label"
    while read -r name text <&3; do
        file="/mnt/persistent/suite-hashing-$name.properties"
        case "$name" in
            badvalue) printf 'hashing = token\n' | to_container "$file" ;;
            unknown)  printf 'hashing = hsm\nhashnig = ca\n' | to_container "$file" ;;
            missing)  ;;
        esac
        # CE asks whether to go on anyhow; nobody answers, and the command is stopped after 20 seconds.
        python3 "$ROOT/scripts/answer-prompt.py" --timeout 20 --secret-file "$SECRETS_DIR/hsm_user_pin" -- \
            "${COMPOSE[@]}" exec ejbca /opt/keyfactor/bin/ejbca-tty.sh cryptotoken create --token "SuiteHash$name" --pin null --autoactivate false \
            --type Pkcs11V32CryptoToken --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$label" \
            --attr "$file" --forceusedslots > "$CASE_DIR/$name.log" 2>&1 || true
        cat "$CASE_DIR/$name.log"
        cli cryptotoken list | grep -q "\"SuiteHash$name\"" && fail "a crypto token was created with the options '$name'"
        grep -q "$text" "$CASE_DIR/$name.log" \
            || fail "the refusal of the options '$name' does not say: $text"
    done 3<<'CASES'
badvalue must be ca or hsm
unknown Unknown option 'hashnig'
missing does not exist
CASES
    echo "options refused: wrong value, unknown option, missing file"
}

# hashing_after_restart <CA prefix of an earlier hashing case> <id of that case>: restarts the CA;
# the option is read again from its file and the CA signs as before.
hashing_after_restart() {
    local sub="$1Sub" d="$CASE_DIR" from; from="$(case_dir_of "$2")"
    [[ -f "$from/sub-rekeyed.pem" ]] || skip "the case $2 did not run"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    [[ "$(token_status "$HSM_HASH_TOKEN")" == "active" ]] || fail "the auto-activated crypto token is not active"
    cp "$from/root.pem" "$from/root.crl" "$d/"
    issue_end_entity "$sub" "hash-restart-user" "$d"
    fetch_new_crl "$sub" "$d/sub.crl"
    verify_chain "$d" "$from/sub-rekeyed.pem" false both
    echo "after the restart: $(sig_alg x509 "$d/ee.pem")"
}
