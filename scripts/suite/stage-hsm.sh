# SPDX-License-Identifier: LGPL-2.1-or-later
# Stages "softhsm", "kryoptic", "bouncyhsm" and "nethsm": CE 9.6.3 + ce-hsm-bridge on a software HSM,
# embedded database. Every algorithm of both crypto tokens goes through the
# whole CA life cycle; then OCSP; then key and token management.
#   softhsm   SoftHSM2, development build (C++, on OpenSSL)
#   kryoptic  Kryoptic (Rust, on OpenSSL): the same cases on a second,
#             independent implementation of PKCS#11 3.2
#   bouncyhsm Bouncy HSM (C#, on Bouncy Castle): a third implementation, which
#             the CA reaches over the network
#   nethsm    NetHSM (OCaml): the software of a network HSM on sale, in its
#             makers' test image. Classic algorithms only.
# Sourced by scripts/suite.sh.

HSM_V32_TOKEN="SuiteV32"
HSM_CLASSIC_TOKEN="SuiteClassic"
HSM_AUTO_TOKEN="SuiteV32Auto"

# hsm_stage_env <stage> <PKCS#11 library in the containers> [Compose file]
hsm_stage_env() {
    HSM_STAGE="$1"; P11_LIB="$2"
    export HSM_LIB="$2" HSM_EXTRA_TOKEN_LABELS="$SLOT_B $SLOT_C"
    env_up "${3:-compose.test.yaml}"
    SUITE_FORCE=1 case_run $HSM_STAGE/setup/tokens hsm_setup
}

# The command line ends with 0 when the crypto token went offline during the generation: its message decides.
hsm_default_key() {
    cli_text cryptotoken generatekey --token "$1" --alias suiteDefault --keyspec secp256r1 | tee "$CASE_DIR/default-key.txt"
    grep -q "Key pair generated successfully" "$CASE_DIR/default-key.txt" || fail "no key could be generated on the crypto token $1"
}

# One crypto token of each type and an auto-activated one, each on its own HSM slot, with a default key.
hsm_setup() {
    create_token "$HSM_V32_TOKEN" Pkcs11V32CryptoToken false "$HSM_TOKEN_LABEL"
    hsm_default_key "$HSM_V32_TOKEN"
    create_token "$HSM_CLASSIC_TOKEN" PKCS11CryptoToken false "$SLOT_B"
    hsm_default_key "$HSM_CLASSIC_TOKEN"
    create_token "$HSM_AUTO_TOKEN" Pkcs11V32CryptoToken true "$SLOT_C"
    hsm_default_key "$HSM_AUTO_TOKEN"
}

# hsm_algorithm_case <group> <token> <CA name prefix> <step> <name> <key specification> <signature algorithm> <verifiers> <level>
hsm_algorithm_case() {
    local group="$1" token="$2" prefix="$3" step="$4" name="$5" keyspec="$6" sigalg="$7" verifiers="$8" level="$9"
    local quick=(); [[ "$level" == "q" ]] && quick=(-q)
    local refusal label="$HSM_TOKEN_LABEL"; [[ "$group" == "classic" ]] && label="$SLOT_B"
    if refusal="$(known_refusal "$HSM_STAGE" "$group" "$name")"; then
        [[ "$step" == "lifecycle" ]] && case_run ${quick[@]+"${quick[@]}"} "$HSM_STAGE/$group-refused/$name" \
            refused_keygen_case "$token" "$label" "$prefix$name" "$keyspec" "$refusal"
        return 0
    fi
    case "$step" in
        lifecycle) case_run ${quick[@]+"${quick[@]}"} "$HSM_STAGE/$group-lifecycle/$name" lifecycle "$token" "$prefix$name" suiteDefault "$keyspec" "$sigalg" "$verifiers" ;;
        ocsp)      case_run ${quick[@]+"${quick[@]}"} "$HSM_STAGE/$group-ocsp/$name" ocsp_case "$HSM_STAGE/$group-lifecycle/$name" ;;
    esac
}

# hsm_hashing_case <name> <key specification> <signature algorithm> <verifiers> <level>
# On the slot of the auto-activated token: the cases that deactivate a token do not touch it.
hsm_hashing_case() {
    local quick=(); [[ "$5" == "q" ]] && quick=(-q)
    local refusal
    if refusal="$(known_refusal "$HSM_STAGE" hashing "$1")"; then
        case_run ${quick[@]+"${quick[@]}"} "$HSM_STAGE/v32-hsm-hashing-refused/$1" refused_hashing_case "$SLOT_C" "H$1" "$2" "$3" "$refusal"
        return 0
    fi
    case_run ${quick[@]+"${quick[@]}"} "$HSM_STAGE/v32-hsm-hashing/$1" hashing_lifecycle "$SLOT_C" "H$1" suiteDefault "$2" "$3" "$4"
}

# With the module of NetHSM, a search for a certificate by its content returns any certificate of the slot. The JDK's
# provider, from Java 21 on, does that search before it stores the certificate of a new key: with a second key it finds
# the certificate of the first one and tries to rename that key. NetHSM refuses. The first key must come out unharmed.
nethsm_classic_case() {
    local before; before="$(hsm_private_key_count "$SLOT_B")"
    cli_text cryptotoken testkey --token "$HSM_CLASSIC_TOKEN" --alias suiteDefault | tee "$CASE_DIR/first.txt"
    grep -q "Key pair tested successfully" "$CASE_DIR/first.txt" || fail "the first key does not sign"
    cli_text cryptotoken generatekey --token "$HSM_CLASSIC_TOKEN" --alias second --keyspec secp256r1 | tee "$CASE_DIR/second.txt" || true
    grep -q "Key pair generated successfully" "$CASE_DIR/second.txt" && fail "a second key is now accepted: run the classic cases on this HSM"
    # The failure takes the token offline.
    [[ "$(token_status "$HSM_CLASSIC_TOKEN")" == "active" ]] || cli_pin cryptotoken activate --token "$HSM_CLASSIC_TOKEN"
    cli_text cryptotoken testkey --token "$HSM_CLASSIC_TOKEN" --alias suiteDefault | tee "$CASE_DIR/after.txt"
    grep -q "Key pair tested successfully" "$CASE_DIR/after.txt" || fail "the refused generation damaged the first key"
    echo "classic token on this HSM: one key signs, a second one is refused and leaves the first one intact"
    echo "private keys in the slot: $before before the refusal, $(hsm_private_key_count "$SLOT_B") after"
}

hsm_stage_cases() {
    HSM_STAGE="$1"
    # An HSM without post-quantum algorithms: the classic ones, and one of each kind that it must refuse.
    local v32="$V32_ALGORITHMS" classic="$CLASSIC_ALGORITHMS" sample=MlDsa65 keyspec=ML-DSA-44
    if [[ "$HSM_STAGE" == "nethsm" ]]; then
        v32="$(printf '%s\n' "$V32_ALGORITHMS" | grep -E '^(Rsa|Ec|Ed|MlDsa65 |SlhSha2128f |Comp65P256 )')"
        sample=EcP256 keyspec=RSA2048
        # Its PKCS#11 module takes one key per slot from the classic token, no more: see nethsm_classic_case.
        classic=""
    fi
    each_algorithm "$v32"                hsm_algorithm_case v32     "$HSM_V32_TOKEN"     V lifecycle
    each_algorithm "$classic"            hsm_algorithm_case classic "$HSM_CLASSIC_TOKEN" C lifecycle
    each_algorithm "$HASHING_ALGORITHMS" hsm_hashing_case
    case_run -q $HSM_STAGE/v32-hsm-hashing/options-refused hashing_options_case "$SLOT_C"

    # What CE itself does with its own software token, to tell CE's limits from ours.
    case_run -q $HSM_STAGE/ce-reference/soft-token-slhdsa-rekey-fails reference_soft_slhdsa_rekey

    case_run -q $HSM_STAGE/ocsp/responder-knows-new-cas ocsp_wait \
        $HSM_STAGE/v32-lifecycle/MlDsa65 $HSM_STAGE/v32-lifecycle/EcP256 $HSM_STAGE/classic-lifecycle/EcP256 $HSM_STAGE/v32-lifecycle/MlDsa44
    each_algorithm "$v32"                hsm_algorithm_case v32     "$HSM_V32_TOKEN"     V ocsp
    each_algorithm "$classic"            hsm_algorithm_case classic "$HSM_CLASSIC_TOKEN" C ocsp

    case_run -q $HSM_STAGE/web/admin-pages-v32     web_token_pages "$HSM_V32_TOKEN" Pkcs11V32CryptoToken suiteDefault
    case_run -q $HSM_STAGE/web/admin-pages-classic web_token_pages "$HSM_CLASSIC_TOKEN" PKCS11CryptoToken suiteDefault
    case_run -q $HSM_STAGE/web/token-types-offered web_token_types
    case_run -q $HSM_STAGE/web/http-distribution-v32     web_distribution $HSM_STAGE/v32-lifecycle/$sample both
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/web/http-distribution-classic web_distribution $HSM_STAGE/classic-lifecycle/EcP256 both
    case_run -q $HSM_STAGE/web/rest-api            web_rest

    case_run -q $HSM_STAGE/v32-token/keys           token_keys_case "$HSM_V32_TOKEN" "$HSM_TOKEN_LABEL" "$keyspec" secp384r1 RSA1024
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/classic-token/keys       token_keys_case "$HSM_CLASSIC_TOKEN" "$SLOT_B" RSA2048 secp384r1 no-such-curve
    case_run -q $HSM_STAGE/v32-token/activation     token_activation_case "$HSM_V32_TOKEN" ActV32
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/classic-token/activation token_activation_case "$HSM_CLASSIC_TOKEN" ActClassic
    case_run -q $HSM_STAGE/v32-token/slot-by-number-and-index     slot_reference_case Pkcs11V32CryptoToken "$HSM_TOKEN_LABEL" SlotV32
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/classic-token/slot-by-number-and-index slot_reference_case PKCS11CryptoToken "$SLOT_B" SlotClassic
    [[ -n "$classic" ]] || case_run -q $HSM_STAGE/classic-token/one-key-per-slot nethsm_classic_case
    # On the slot that has no classic token yet: a second classic token on a slot shares the first one's attributes.
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/classic-token/attributes-file          attributes_file_case "$SLOT_C" AttrClassic
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/move-ca/classic-to-v32-and-back-rsa   change_token_case "$HSM_CLASSIC_TOKEN" "$SLOT_B" MoveRsa RSA2048 SHA256WithRSA
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/move-ca/classic-to-v32-and-back-ecdsa change_token_case "$HSM_CLASSIC_TOKEN" "$SLOT_B" MoveEc secp384r1 SHA384withECDSA
    case_run -q $HSM_STAGE/move-ca/v32-key-not-seen-by-classic   v32_key_classic_case "$HSM_V32_TOKEN" "$HSM_TOKEN_LABEL" V32Only
    # Restarts the CA: the manually activated tokens are offline afterwards, the restart cases below bring them back.
    case_run -q $HSM_STAGE/web/rest-api-client-certificate rest_client_cert_case "$HSM_AUTO_TOKEN" RestAdminCa
    case_run -q $HSM_STAGE/v32-token/restart        restart_case "$HSM_V32_TOKEN" "$HSM_AUTO_TOKEN" RestartV32
    # The restart deactivated the classic token too.
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/classic-token/restart    restart_case "$HSM_CLASSIC_TOKEN" "$HSM_AUTO_TOKEN" RestartClassic
    case_run -q $HSM_STAGE/v32-hsm-hashing/after-restart hashing_after_restart HEcP256 $HSM_STAGE/v32-hsm-hashing/EcP256
    case_run -q $HSM_STAGE/v32-token/key-attributes     key_attributes_case "$HSM_TOKEN_LABEL" 2
    [[ -z "$classic" ]] || case_run -q $HSM_STAGE/classic-token/key-attributes key_attributes_case "$SLOT_B" 2
    # The HSMs that are servers of their own are restarted while the CA runs.
    if [[ "$HSM_STAGE" == "bouncyhsm" || "$HSM_STAGE" == "nethsm" ]]; then
        # The classic token first: it needs a restart of the CA, which leaves a sound library to the other one.
        case_run -q $HSM_STAGE/classic-token/hsm-restart reconnect_classic_case "$HSM_CLASSIC_TOKEN" ReconnectClassic
        case_run -q $HSM_STAGE/v32-token/hsm-restart     reconnect_case "$HSM_AUTO_TOKEN" ReconnectV32 240
    fi
}

stage_softhsm_env()    { hsm_stage_env softhsm /usr/lib64/pkcs11/libsofthsm2.so; }
stage_softhsm_cases()  { hsm_stage_cases softhsm; }
stage_kryoptic_env()   { hsm_stage_env kryoptic /usr/lib64/pkcs11/libkryoptic_pkcs11.so; }
stage_kryoptic_cases() { hsm_stage_cases kryoptic; }
stage_bouncyhsm_env()   { hsm_stage_env bouncyhsm /usr/lib64/pkcs11/libbouncyhsm.so compose.bouncyhsm.yaml; }
stage_bouncyhsm_cases() { hsm_stage_cases bouncyhsm; }
stage_nethsm_env()      { hsm_stage_env nethsm /usr/lib64/pkcs11/libnethsm_pkcs11.so compose.nethsm.yaml; }
stage_nethsm_cases()    { hsm_stage_cases nethsm; }
