# SPDX-License-Identifier: LGPL-2.1-or-later
# Stage "separated": the software HSM in its own zone, the CA in another,
# joined only by a p11-kit socket (docker/compose.separated.yaml, see
# docs/separated-hsm.md). The CA uses p11-kit-proxy.so and has no
# token files. Every algorithm of both crypto tokens is tried through the
# socket: the classic ones go through the whole CA life cycle; the
# post-quantum ones, which p11-kit does not relay, must be refused cleanly.
# Sourced by scripts/suite.sh.

SEP_V32_TOKEN="SepV32"          # PKCS#11 3.2 token, slot root-ca
SEP_CLASSIC_TOKEN="SepClassic"  # classic token, slot issuing-ca
SEP_AUTO_TOKEN="SepAuto"        # PKCS#11 3.2 token, auto-activated, slot ocsp
SEP_V32_SLOT=root-ca; SEP_CLASSIC_SLOT=issuing-ca; SEP_AUTO_SLOT=ocsp

# What p11-kit 0.26.4 does not relay: no ML-DSA, SLH-DSA or EdDSA mechanism.
# A composite pair starts with its ML-DSA key, so it is refused at once.
separated_refusal() {
    case "$2" in
        MlDsa*|Slh*|Comp*) printf 'MECHANISM_INVALID' ;;
        Ed25519) [[ "$1" == classic ]] && printf 'was not recognized' || printf 'MECHANISM_INVALID' ;;
        *) return 1 ;;
    esac
}

stage_separated_env() {
    P11_LIB=/usr/lib64/p11-kit-proxy.so
    HSM_ZONE_LIB=/usr/lib64/pkcs11/libsofthsm2.so
    env_up compose.separated.yaml
    SUITE_FORCE=1 case_run separated/setup/tokens separated_setup
}

separated_setup() {
    create_token "$SEP_V32_TOKEN" Pkcs11V32CryptoToken false "$SEP_V32_SLOT"
    cli cryptotoken generatekey --token "$SEP_V32_TOKEN" --alias suiteDefault --keyspec secp256r1
    create_token "$SEP_CLASSIC_TOKEN" PKCS11CryptoToken false "$SEP_CLASSIC_SLOT"
    cli cryptotoken generatekey --token "$SEP_CLASSIC_TOKEN" --alias suiteDefault --keyspec secp256r1
    create_token "$SEP_AUTO_TOKEN" Pkcs11V32CryptoToken true "$SEP_AUTO_SLOT"
    cli cryptotoken generatekey --token "$SEP_AUTO_TOKEN" --alias suiteDefault --keyspec secp256r1
}

# separated_refused_case <token> <slot label> <alias> <key specification> <expected text>
#   refused with the expected text, and nothing left in the HSM.
separated_refused_case() {
    local token="$1" label="$2" alias="$3Root0001" keyspec="$4" expected="$5" before
    case "$keyspec" in MLDSA*-*) alias="$alias-COMPOSITE" ;; esac
    before="$(hsm_private_key_count "$label")"
    cli_text cryptotoken generatekey --token "$token" --alias "$alias" --keyspec "$keyspec" | tee "$CASE_DIR/refused.txt" || true
    grep -q "Key pair generated successfully" "$CASE_DIR/refused.txt" \
        && fail "$keyspec now goes through the socket: update separated_refusal and the documentation"
    grep -q -- "$expected" "$CASE_DIR/refused.txt" || fail "refused, but not with '$expected'"
    [[ "$(hsm_private_key_count "$label")" -eq "$before" ]] || fail "the refusal left an object in the HSM"
    echo "$keyspec refused through the socket: $(grep -- "$expected" "$CASE_DIR/refused.txt" | head -1)"
}

# separated_algorithm_case <group> <token> <slot> <CA prefix> <step> <name> <key spec> <signature algorithm> <verifiers> <level>
separated_algorithm_case() {
    local group="$1" token="$2" slot="$3" prefix="$4" step="$5" name="$6" keyspec="$7" sigalg="$8" verifiers="$9" level="${10}"
    local quick=(); [[ "$level" == "q" ]] && quick=(-q)
    local refusal
    if refusal="$(separated_refusal "$group" "$name")"; then
        [[ "$step" == "lifecycle" ]] && case_run ${quick[@]+"${quick[@]}"} "separated/$group-refused/$name" \
            separated_refused_case "$token" "$slot" "$prefix$name" "$keyspec" "$refusal"
        return 0
    fi
    case "$step" in
        lifecycle) case_run ${quick[@]+"${quick[@]}"} "separated/$group-lifecycle/$name" lifecycle "$token" "$prefix$name" suiteDefault "$keyspec" "$sigalg" "$verifiers" ;;
        ocsp)      case_run ${quick[@]+"${quick[@]}"} "separated/$group-ocsp/$name" ocsp_case "separated/$group-lifecycle/$name" ;;
    esac
}

separated_hashing_case() {
    local quick=(); [[ "$5" == "q" ]] && quick=(-q)
    case "$3" in
        # p11-kit 0.26 does not relay the SHA-3 mechanisms (CKM_ECDSA_SHA3_*,
        # CKM_SHA3_*_RSA_PKCS...): with hashing = hsm the CA cannot sign.
        SHA3-*) case_run ${quick[@]+"${quick[@]}"} "separated/v32-hsm-hashing-refused/$1" separated_hsm_hashing_refused_case "$1" "$2" "$3" "$4" ;;
        *)      case_run ${quick[@]+"${quick[@]}"} "separated/v32-hsm-hashing/$1" hashing_lifecycle "$SEP_AUTO_SLOT" "H$1" suiteDefault "$2" "$3" "$4" ;;
    esac
}

# A mechanism that the socket does not relay, with hashing = hsm: the CA is
# not created, and the CLI gets a message that it can read and that names the
# mechanism and the remedy (hashing = ca).
separated_hsm_hashing_refused_case() {
    if (hashing_lifecycle "$SEP_AUTO_SLOT" "H$1" suiteDefault "$2" "$3" "$4") > "$CASE_DIR/refused.txt" 2>&1; then
        cat "$CASE_DIR/refused.txt"
        fail "$3 hashed by the HSM now goes through the socket: update separated_hashing_case and the documentation"
    fi
    cat "$CASE_DIR/refused.txt"
    grep -q "ClassNotFoundException" "$CASE_DIR/refused.txt" && fail "the CLI cannot read the exception of the token"
    grep -q "with the message hashed by the HSM (mechanism 0x" "$CASE_DIR/refused.txt" \
        || fail "refused, but the message does not name the mechanism"
    grep -q "hashing = ca" "$CASE_DIR/refused.txt" || fail "refused, but the message does not give the remedy"
    echo "$3 with hashing = hsm refused through the socket: $(grep -o 'mechanism 0x[0-9a-f]*) failed: [^.]*' "$CASE_DIR/refused.txt" | head -1)"
}

# The CA zone holds no token file and no HSM volume; the HSM zone has no
# network and no PIN.
separated_isolation_case() {
    local files ca hsm
    files="$("${COMPOSE[@]}" exec -T ejbca sh -c 'find / -xdev \( -path /proc -o -path /sys \) -prune -o -name "*.object" -print 2>/dev/null; find /var/lib/softhsm /var/lib/kryoptic -type f 2>/dev/null' | wc -l | tr -d ' ')"
    echo "token files in the CA zone: $files"
    [[ "$files" -eq 0 ]] || fail "the CA zone holds token files"
    ca="$("${COMPOSE[@]}" ps -q ejbca)"; hsm="$("${COMPOSE[@]}" ps -q hsm)"
    docker inspect --format '{{range .Mounts}}{{.Name}}:{{.Destination}} {{end}}' "$ca" | tee "$CASE_DIR/ca-mounts.txt"
    grep -q "hsm-tokens" "$CASE_DIR/ca-mounts.txt" && fail "the token volume is mounted in the CA zone"
    docker inspect --format '{{.HostConfig.NetworkMode}} {{range .Mounts}}{{.Destination}} {{end}}' "$hsm" | tee "$CASE_DIR/hsm.txt"
    grep -q "^none " "$CASE_DIR/hsm.txt" || fail "the HSM zone has a network"
    grep -q "/run/secrets" "$CASE_DIR/hsm.txt" && fail "a PIN file is mounted in the HSM server"
    echo "isolation: no token file in the CA zone, no network and no PIN in the HSM server"
}

# After a restart of the HSM zone the tokens lose the socket. They do not get
# it back by themselves: the CA zone must be restarted, then the manually
# activated tokens activated again. The case checks that this procedure works.
separated_hsm_restart_case() {
    local token
    # The case before restarted the CA zone: the tokens that are activated by hand are not active.
    for token in "$SEP_V32_TOKEN" "$SEP_CLASSIC_TOKEN"; do cli_pin cryptotoken activate --token "$token"; done
    small_ca SepHsmRestart "$SEP_CLASSIC_TOKEN"
    "${COMPOSE[@]}" restart hsm
    sleep 3
    cli_text ca createcrl --caname SepHsmRestart | tee "$CASE_DIR/after-hsm-restart.txt" || true
    if grep -q "CRL with number" "$CASE_DIR/after-hsm-restart.txt"; then
        echo "the CA signs at once after the HSM zone restarted: the documented limit has gone"
    else
        echo "as documented: no signature until the CA zone is restarted"
    fi
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    [[ "$(token_status "$SEP_AUTO_TOKEN")" == "active" ]] || fail "the auto-activated token is not active after the restart of the CA zone"
    for token in "$SEP_V32_TOKEN" "$SEP_CLASSIC_TOKEN"; do cli_pin cryptotoken activate --token "$token"; done
    cli_text ca createcrl --caname SepHsmRestart | tee "$CASE_DIR/after-ca-restart.txt"
    grep -q "CRL with number" "$CASE_DIR/after-ca-restart.txt" || fail "the CA does not sign after the procedure"
    echo "HSM zone restart: CA zone restarted, tokens activated, the CA signs again"
}

# The administration pages offer p11-kit-proxy.so and create both types of crypto
# token with it; a key generated on them is usable. The case after this one
# restarts the CA zone and activates the other tokens of these slots again.
separated_web_create_case() {
    local token
    web_create_token SepWebV32     Pkcs11V32CryptoToken "$P11_LIB" "$SEP_V32_SLOT"
    web_create_token SepWebClassic PKCS11CryptoToken    "$P11_LIB" "$SEP_CLASSIC_SLOT"
    for token in SepWebV32 SepWebClassic; do
        cli cryptotoken generatekey --token "$token" --alias "key$token" --keyspec secp256r1
        cli cryptotoken testkey --token "$token" --alias "key$token" | tee "$CASE_DIR/$token-testkey.log"
        grep -q -i "tested successfully" "$CASE_DIR/$token-testkey.log" || fail "the key of $token does not work"
        cli cryptotoken removekey --token "$token" --alias "key$token"
    done
}

# A token that the HSM zone does not serve does not exist for the CA.
separated_unserved_case() {
    HSM_SERVED_TOKENS="issuing-ca ocsp" "${COMPOSE[@]}" up -d --no-deps hsm
    "${COMPOSE[@]}" restart ejbca; wait_for_ejbca
    cli_text cryptotoken list | tee "$CASE_DIR/tokens.txt"
    grep "\"$SEP_V32_TOKEN\"" "$CASE_DIR/tokens.txt" | grep -q active && fail "the token on the slot that is not served is active"
    cli_pin cryptotoken activate --token "$SEP_V32_TOKEN" > "$CASE_DIR/activate.txt" 2>&1 || true
    [[ "$(token_status "$SEP_V32_TOKEN")" != "active" ]] || fail "the token on the slot that is not served could be activated"
    echo "slot root-ca not served: its token cannot be activated"
    # Serve it again, as at the start.
    "${COMPOSE[@]}" up -d --no-deps hsm
    "${COMPOSE[@]}" restart ejbca; wait_for_ejbca
    local token
    for token in "$SEP_V32_TOKEN" "$SEP_CLASSIC_TOKEN"; do cli_pin cryptotoken activate --token "$token"; done
    [[ "$(token_status "$SEP_V32_TOKEN")" == "active" ]] || fail "the token is not active once its slot is served again"
    echo "slot root-ca served again: its token is active again"
}

stage_separated_cases() {
    case_run -q separated/isolation/zones separated_isolation_case
    each_algorithm "$V32_ALGORITHMS"     separated_algorithm_case v32     "$SEP_V32_TOKEN"     "$SEP_V32_SLOT"     SV lifecycle
    each_algorithm "$CLASSIC_ALGORITHMS" separated_algorithm_case classic "$SEP_CLASSIC_TOKEN" "$SEP_CLASSIC_SLOT" SC lifecycle
    each_algorithm "$HASHING_ALGORITHMS" separated_hashing_case
    case_run -q separated/ocsp/responder-knows-new-cas ocsp_wait separated/v32-lifecycle/EcP256 separated/classic-lifecycle/EcP256
    each_algorithm "$V32_ALGORITHMS"     separated_algorithm_case v32     "$SEP_V32_TOKEN"     "$SEP_V32_SLOT"     SV ocsp
    each_algorithm "$CLASSIC_ALGORITHMS" separated_algorithm_case classic "$SEP_CLASSIC_TOKEN" "$SEP_CLASSIC_SLOT" SC ocsp
    case_run -q separated/v32-token/keys           token_keys_case "$SEP_V32_TOKEN" "$SEP_V32_SLOT" secp384r1 RSA2048 no-such-curve
    case_run -q separated/classic-token/keys       token_keys_case "$SEP_CLASSIC_TOKEN" "$SEP_CLASSIC_SLOT" RSA2048 secp384r1 no-such-curve
    case_run -q separated/v32-token/activation     token_activation_case "$SEP_V32_TOKEN" SepActV32
    case_run -q separated/classic-token/activation token_activation_case "$SEP_CLASSIC_TOKEN" SepActClassic
    case_run -q separated/v32-token/key-attributes     key_attributes_case "$SEP_V32_SLOT" 2
    case_run -q separated/classic-token/key-attributes key_attributes_case "$SEP_CLASSIC_SLOT" 2
    case_run -q separated/restart/ca-zone   restart_case "$SEP_V32_TOKEN" "$SEP_AUTO_TOKEN" SepRestart
    case_run -q separated/restart/hsm-zone  separated_hsm_restart_case
    case_run -q separated/web/create-tokens separated_web_create_case
    case_run -q separated/isolation/unserved-slot separated_unserved_case
}
