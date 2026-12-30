# SPDX-License-Identifier: LGPL-2.1-or-later
# Stage "resilience": load and failures, on SoftHSM2 with the embedded database.
#   load/*     certificates issued in parallel, long runs of signatures
#   failure/*  HSM storage unreachable at startup or lost while running,
#              wrong or moved library path, wrong PIN stored for auto-activation
# The failure cases break the environment on purpose and repair it; they run last.
# Sourced by scripts/suite.sh.

RES_V32_TOKEN="ResV32"          # PKCS#11 3.2 token, first slot, auto-activated
RES_CLASSIC_TOKEN="ResClassic"  # classic token, second slot, auto-activated

stage_resilience_env() {
    P11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
    export HSM_LIB="$P11_LIB" HSM_EXTRA_TOKEN_LABELS="$SLOT_B $SLOT_C"
    env_up compose.test.yaml
    SUITE_FORCE=1 case_run resilience/setup/tokens-and-cas res_setup
}

res_setup() {
    create_token "$RES_V32_TOKEN" Pkcs11V32CryptoToken true "$HSM_TOKEN_LABEL"
    create_token "$RES_CLASSIC_TOKEN" PKCS11CryptoToken true "$SLOT_B"
    cli cryptotoken generatekey --token "$RES_V32_TOKEN" --alias suiteDefault --keyspec secp256r1
    cli cryptotoken generatekey --token "$RES_CLASSIC_TOKEN" --alias suiteDefault --keyspec secp256r1
    cli cryptotoken generatekey --token "$RES_V32_TOKEN" --alias resMlDsaKey --keyspec ML-DSA-65
    init_ca ResMlDsa "$RES_V32_TOKEN" resMlDsaKey suiteDefault ML-DSA-65 ML-DSA-65 3650
    cli cryptotoken generatekey --token "$RES_V32_TOKEN" --alias resEcKey --keyspec secp256r1
    init_ca ResEc "$RES_V32_TOKEN" resEcKey suiteDefault secp256r1 SHA256withECDSA 3650
    cli cryptotoken generatekey --token "$RES_CLASSIC_TOKEN" --alias resRsaKey --keyspec RSA2048
    init_ca ResClassicRsa "$RES_CLASSIC_TOKEN" resRsaKey suiteDefault RSA2048 SHA256WithRSA 3650
}

# res_parallel_issuance <CA> <workers> <certificates per worker>
#   every certificate is issued, verifies, and has its own serial number.
res_parallel_issuance() {
    local ca="$1" workers="$2" each="$3" w n pids=() failed=0 d="$CASE_DIR" total
    fetch_ca_cert "$ca" "$d/ca.pem"
    for w in $(seq 1 "$workers"); do
        (
            for n in $(seq 1 "$each"); do
                mkdir -p "$d/w$w-$n"
                issue_end_entity "$ca" "load-$(printf '%s' "$ca" | tr '[:upper:]' '[:lower:]')-$w-$n" "$d/w$w-$n" > "$d/w$w-$n/issue.log" 2>&1 || exit 1
            done
        ) &
        pids+=($!)
    done
    for w in "${pids[@]}"; do wait "$w" || failed=$((failed + 1)); done
    [[ "$failed" -eq 0 ]] || fail "$failed of $workers parallel workers failed to get their certificates"
    total=$((workers * each))
    for w in "$d"/w*/ee.pem; do
        openssl verify -CAfile "$d/ca.pem" "$w" > /dev/null || fail "a certificate issued under load does not verify: $w"
        cert_serial "$w"
    done | sort -u > "$d/serials.txt"
    [[ "$(wc -l < "$d/serials.txt" | tr -d ' ')" -eq "$total" ]] || fail "expected $total distinct certificates, found $(wc -l < "$d/serials.txt" | tr -d ' ')"
    echo "$ca: $total certificates issued by $workers parallel clients, all valid, all distinct"
}

# res_many_signatures <count> <CA>...: CRL after CRL; the last one verifies and the CA logged no PKCS#11 error.
res_many_signatures() {
    local count="$1" ca n; shift
    local since; since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    for n in $(seq 1 "$count"); do
        for ca in "$@"; do
            cli_text ca createcrl --caname "$ca" | grep -q "CRL with number" || fail "$ca stopped signing at round $n of $count"
        done
    done
    for ca in "$@"; do
        fetch_ca_cert "$ca" "$CASE_DIR/$ca.pem"
        fetch_new_crl "$ca" "$CASE_DIR/$ca.crl"
        openssl crl -in "$CASE_DIR/$ca.crl" -CAfile "$CASE_DIR/$ca.pem" -noout 2>&1 | grep -q "verify OK" || fail "the last CRL of $ca does not verify"
    done
    "${COMPOSE[@]}" logs --no-color --since "$since" ejbca > "$CASE_DIR/ca.log" 2>&1
    if grep -E "CKR_[A-Z_]+|P11Exception|PKCS11Exception" "$CASE_DIR/ca.log" > "$CASE_DIR/p11-errors.txt"; then
        head -5 "$CASE_DIR/p11-errors.txt"; fail "the CA logged PKCS#11 errors during the run"
    fi
    echo "$count rounds of CRLs on $# CAs, no PKCS#11 error logged"
}

# SoftHSM2 keeps each token in a directory; taking the permissions away makes the HSM unreachable.
hsm_storage() {
    "${COMPOSE[@]}" run --rm -T --entrypoint sh hsm-init -c "chmod $1 /var/lib/softhsm/tokens/*/"
}
ca_healthy() { curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${CA_PORT:-$EJBCA_HTTP_PORT}/ejbca/publicweb/healthcheck/ejbcahealth"; }
signs() { cli_text ca createcrl --caname "$1" 2>/dev/null | grep -q "CRL with number"; }

# The HSM is unreachable when the CA starts: the CA must start anyway, stay up,
# keep its CAs offline, and sign again once the HSM is back.
res_hsm_down_at_startup() {
    hsm_storage 000
    # "restart" and not stop and start: starting the CA service would run the
    # HSM initialisation again, which would create new, empty tokens.
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    [[ "$(token_status "$RES_V32_TOKEN")" != "active" ]] || fail "the PKCS#11 3.2 crypto token is active without its HSM"
    [[ "$(token_status "$RES_CLASSIC_TOKEN")" != "active" ]] || fail "the classic crypto token is active without its HSM"
    signs ResEc && fail "a CA signed without its HSM"
    cli_pin cryptotoken activate --token "$RES_V32_TOKEN" > "$CASE_DIR/activate-without-hsm.txt" 2>&1 || true
    [[ "$(token_status "$RES_V32_TOKEN")" != "active" ]] || fail "the crypto token was activated without its HSM"
    [[ "$(ca_healthy)" == "200" || "$(ca_healthy)" == "500" ]] || fail "the CA no longer answers"

    log "the HSM is back"
    hsm_storage 770
    res_recover
}

# Brings both tokens back after the HSM returned, and says what it took.
res_recover() {
    local how="activation"
    cli_pin cryptotoken activate --token "$RES_V32_TOKEN" > "$CASE_DIR/reactivate-v32.txt" 2>&1 || true
    cli_pin cryptotoken activate --token "$RES_CLASSIC_TOKEN" > "$CASE_DIR/reactivate-classic.txt" 2>&1 || true
    if ! signs ResEc || ! signs ResClassicRsa; then
        how="a restart of the CA"
        "${COMPOSE[@]}" restart ejbca
        wait_for_ejbca
    fi
    signs ResEc || fail "the CA on the PKCS#11 3.2 token does not sign after the HSM came back"
    signs ResMlDsa || fail "the ML-DSA CA does not sign after the HSM came back"
    signs ResClassicRsa || fail "the CA on the classic token does not sign after the HSM came back"
    echo "recovered by $how: all three CAs sign again"
}

# The HSM disappears while the CA runs: no crash, and the CAs sign again once it is back.
res_hsm_lost_while_running() {
    signs ResEc || fail "the CA does not sign before the test"
    hsm_storage 000
    local n outcome="kept signing from what was already loaded"
    for n in 1 2 3; do signs ResEc || outcome="stopped signing"; done
    echo "while the HSM storage was unreachable, the CA $outcome"
    [[ "$(ca_healthy)" == "200" || "$(ca_healthy)" == "500" ]] || fail "the CA no longer answers"
    cli cryptotoken list > /dev/null 2>&1 || fail "the command line of the CA no longer answers"
    hsm_storage 770
    res_recover
}

# A crypto token that points to a library that does not exist must be refused and leave nothing behind.
res_wrong_library() {
    local type
    for type in Pkcs11V32CryptoToken PKCS11CryptoToken; do
        cli_pin cryptotoken create --token "Broken$type" --pin null --autoactivate false --type "$type" \
            --lib /usr/lib64/pkcs11/no-such-library.so --slotlabeltype SLOT_LABEL --slotlabel "$SLOT_C" > "$CASE_DIR/$type.txt" 2>&1 || true
        cli cryptotoken list 2>&1 | grep -q "\"Broken$type\"" && fail "a $type crypto token was created with a library that does not exist"
    done
    echo "both token types refuse a library that does not exist"
}

# The PIN of the HSM was changed and the one stored for auto-activation is now
# wrong. Many HSMs lock a partition after a few wrong PINs, so the CA must not
# send it again and again. Giving the right PIN once must repair everything.
# res_wrong_auto_pin <crypto token> <CA> <message logged for each refused login>
res_wrong_auto_pin() {
    local token="$1" ca="$2" message="$3" n tries wrong="$CASE_DIR/wrong-pin" since
    random_secret > "$wrong"
    python3 "$ROOT/scripts/answer-prompt.py" --secret-file "$wrong" -- \
        "${COMPOSE[@]}" exec ejbca /opt/keyfactor/bin/ejbca-tty.sh cryptotoken setpin --token "$token" --newpin null
    since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    for n in 1 2 3 4 5; do cli cryptotoken list > /dev/null 2>&1; signs "$ca" && fail "the CA signs with a wrong PIN"; done
    [[ "$(token_status "$token")" != "active" ]] || fail "the crypto token is active with a wrong PIN"
    "${COMPOSE[@]}" logs --no-color --since "$since" ejbca > "$CASE_DIR/ca.log" 2>&1
    tries="$(grep -c "$message" "$CASE_DIR/ca.log" || true)"
    echo "logins refused by the HSM: $tries"
    cli_pin cryptotoken activate --token "$token"
    signs "$ca" || fail "the CA does not sign after the right PIN was given"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    signs "$ca" || fail "the right PIN was not kept for auto-activation"
    [[ "$tries" -eq 1 ]] || fail "the wrong PIN was sent $tries times to the HSM"
}

# The CA moved to a server where the library is elsewhere. Two ways out: point the
# crypto tokens to the new path in the administration pages, or put a link at the old path.
res_library_moved() {
    local dir=/usr/lib64/pkcs11 new=/usr/lib64/pkcs11/moved-hsm.so ca n
    "${COMPOSE[@]}" exec -T -u 0 ejbca mv "$dir/libsofthsm2.so" "$new"
    "${COMPOSE[@]}" exec -T ejbca sh -c "printf '\ncryptotoken.p11.lib.85.name=Moved HSM\ncryptotoken.p11.lib.85.file=$new\n' >> /opt/keyfactor/ejbca/conf/web.properties"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    signs ResEc && fail "a CA signs without the library of its HSM"
    for n in $(seq 1 30); do "${COMPOSE[@]}" exec -T ejbca curl -sk -o /dev/null https://127.0.0.1:8443/ejbca/ && break; sleep 2; done

    log "the crypto tokens are pointed to the new path"
    web_change_library "$RES_V32_TOKEN" "$new" "$HSM_TOKEN_LABEL"
    web_change_library "$RES_CLASSIC_TOKEN" "$new" "$SLOT_B"
    for ca in ResEc ResMlDsa ResClassicRsa; do signs "$ca" || fail "$ca does not sign with the new path"; done

    log "the library moves back, with a link at the path the crypto tokens know"
    "${COMPOSE[@]}" exec -T -u 0 ejbca sh -c "mv $new $dir/libsofthsm2.so && ln -s $dir/libsofthsm2.so $new"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    for ca in ResEc ResMlDsa ResClassicRsa; do signs "$ca" || fail "$ca does not sign through the link"; done
    echo "library moved: repaired by changing the path in the pages, and by a link at the old path"
}

stage_resilience_cases() {
    case_run -q resilience/load/parallel-issuance-ecdsa   res_parallel_issuance ResEc 6 4
    case_run    resilience/load/parallel-issuance-mldsa   res_parallel_issuance ResMlDsa 6 4
    case_run    resilience/load/parallel-issuance-classic res_parallel_issuance ResClassicRsa 6 4
    case_run -q resilience/load/many-signatures-quick     res_many_signatures 10 ResEc ResMlDsa ResClassicRsa
    case_run    resilience/load/many-signatures           res_many_signatures 100 ResEc ResMlDsa ResClassicRsa
    case_run -q resilience/failure/wrong-library-path     res_wrong_library
    case_run -q resilience/failure/wrong-auto-pin-v32     res_wrong_auto_pin "$RES_V32_TOKEN" ResEc "Auto-activation of crypto token .* failed"
    case_run -q resilience/failure/wrong-auto-pin-classic res_wrong_auto_pin "$RES_CLASSIC_TOKEN" ResClassicRsa "Failed to initialize PKCS11 provider slot"
    case_run -q resilience/failure/library-moved          res_library_moved
    case_run -q resilience/failure/hsm-lost-while-running res_hsm_lost_while_running
    case_run -q resilience/failure/hsm-down-at-startup    res_hsm_down_at_startup
}
