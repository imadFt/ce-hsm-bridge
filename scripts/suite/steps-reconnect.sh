# SPDX-License-Identifier: LGPL-2.1-or-later
# The HSM restarts while the CA runs. Only for an HSM that is a server of its own.
# Sourced by scripts/suite.sh.

# NetHSM is locked after a restart: its operator gives the unlock passphrase. Nothing is done on the CA.
reconnect_unlock() { [[ "${HSM_STAGE:-}" != "nethsm" ]] || "${COMPOSE[@]}" run --rm -T --no-deps hsm-init; }

# reconnect_wait <CA> <seconds>: signs again and again until it works, without
# any action on the crypto token; prints how long it took.
reconnect_wait() {
    local ca="$1" limit="$2" started=$SECONDS refused=0
    until signs "$ca"; do
        refused=$((refused + 1))
        if [[ $((SECONDS - started)) -ge "$limit" ]]; then
            echo "no signature $limit s after the HSM came back ($refused attempts)"
            return 1
        fi
        sleep 2
    done
    echo "signs again $((SECONDS - started)) s after the HSM was back, $refused attempts refused before"
}

# reconnect_case <auto-activated crypto token> <CA to create> <seconds>
#   an auto-activated crypto token signs again by itself after a restart of the
#   HSM, whether the CA was idle or tried to sign in the meantime.
reconnect_case() {
    local token="$1" name="$2" limit="$3" since n
    init_ca "$name" "$token" suiteDefault suiteDefault secp256r1 SHA256withECDSA 3650
    signs "$name" || fail "the CA does not sign before the test"
    since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    log "the HSM restarts while the CA is idle"
    "${COMPOSE[@]}" restart hsm
    reconnect_unlock
    reconnect_wait "$name" "$limit" || reconnect_failed "$token" "$name" "$since" "after a restart of the HSM"

    log "the HSM stops, the CA tries to sign, the HSM starts"
    "${COMPOSE[@]}" stop hsm
    for n in 1 2 3; do signs "$name" && fail "the CA signed without its HSM"; done
    [[ "$(ca_healthy)" == "200" || "$(ca_healthy)" == "500" ]] || fail "the CA no longer answers"
    "${COMPOSE[@]}" start hsm
    reconnect_unlock
    reconnect_wait "$name" "$limit" || reconnect_failed "$token" "$name" "$since" "after signatures were asked without the HSM"

    fetch_ca_cert "$name" "$CASE_DIR/ca.pem"
    fetch_new_crl "$name" "$CASE_DIR/ca.crl"
    openssl crl -in "$CASE_DIR/ca.crl" -CAfile "$CASE_DIR/ca.pem" -noout 2>&1 | grep -q "verify OK" || fail "the CRL signed after the restart does not verify"
    echo "the crypto token came back by itself, twice"
}

# reconnect_failed <crypto token> <CA> <since> <when>: what an operator can do then, and what the CA logged.
reconnect_failed() {
    local token="$1" name="$2" how="nothing tried"
    "${COMPOSE[@]}" logs --no-color --since "$3" ejbca > "$CASE_DIR/ca.log" 2>&1
    grep -oE "CKR_[A-Z_]+|[A-Za-z.]*Exception: .{0,160}|lost its HSM session.*|Auto-activation.*" "$CASE_DIR/ca.log" | sort | uniq -c | sort -rn | head -20 || true
    cli_pin cryptotoken activate --token "$token" || true
    if signs "$name"; then how="an activation repairs it"
    else
        "${COMPOSE[@]}" restart ejbca; wait_for_ejbca
        if signs "$name"; then how="a restart of the CA repairs it"; else how="even a restart of the CA does not repair it"; fi
    fi
    fail "the crypto token did not come back by itself $4; $how"
}

# reconnect_classic_case <classic crypto token> <CA to create>
#   known limit: Java's own PKCS#11 provider keeps the sessions it had before the
#   HSM restarted. The CA does not sign until it is restarted itself; then it does.
reconnect_classic_case() {
    local token="$1" name="$2"
    [[ "$(token_status "$token")" == "active" ]] || cli_pin cryptotoken activate --token "$token"
    init_ca "$name" "$token" suiteDefault suiteDefault secp256r1 SHA256withECDSA 3650
    signs "$name" || fail "the CA does not sign before the test"
    "${COMPOSE[@]}" restart hsm
    reconnect_unlock
    if reconnect_wait "$name" 20; then
        echo "the classic token came back by itself on this HSM"
        return 0
    fi
    echo "as documented: no signature until the CA is restarted"
    [[ "$(ca_healthy)" == "200" || "$(ca_healthy)" == "500" ]] || fail "the CA no longer answers"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    cli_pin cryptotoken activate --token "$token"
    signs "$name" || fail "the CA does not sign after its own restart"
    echo "HSM restarted, then the CA: the CA signs again"
}
