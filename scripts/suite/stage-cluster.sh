# SPDX-License-Identifier: LGPL-2.1-or-later
# Stage "cluster": two CA nodes on one database (MariaDB) and one HSM (Bouncy
# HSM, reached over the network by both), with both crypto tokens.
#   sign/*      each node signs with the same keys, one after the other and at the same time
#   token/*     activation is per node; a PIN stored on one node reaches the other
#   new-key/*   a CA gets a new key on one node; the other node signs with it
#   failure/*   a node is killed; the HSM restarts
#   upgrade/*   the nodes are replaced one after the other while the other one
#               signs; a node with the official CE joins by mistake
# Not covered: a replicated database, two HSMs kept in sync, a load balancer.
# Sourced by scripts/suite.sh.

CLU_V32_TOKEN="CluV32"            # PKCS#11 3.2 token, auto-activated
CLU_CLASSIC_TOKEN="CluClassic"    # classic token, auto-activated
CLU_V32_MANUAL="CluV32Manual"     # the same types, activated by hand
CLU_CLASSIC_MANUAL="CluClassicManual"
SLOT_D="suite-d"
CLU_CAS="CluEc CluMlDsa CluClassicEc"

# on_a, on_b <function> [arguments...]: runs a helper of the suite against that node.
on_a() { local CA_SERVICE=ejbca CA_PORT="$EJBCA_HTTP_PORT"; "$@"; }
on_b() { local CA_SERVICE=ejbca-b CA_PORT="$EJBCA_B_HTTP_PORT"; "$@"; }

stage_cluster_env() {
    P11_LIB=/usr/lib64/pkcs11/libbouncyhsm.so
    export HSM_LIB="$P11_LIB" HSM_EXTRA_TOKEN_LABELS="$SLOT_B $SLOT_C $SLOT_D" EJBCA_B_HTTP_PORT="${EJBCA_B_HTTP_PORT:-18082}"
    unset NODE_B_IMAGE
    env_up compose.cluster.yaml
    on_b wait_for_ejbca
    SUITE_FORCE=1 case_run cluster/setup/tokens-and-cas clu_setup
}

# clu_token <name> <type> <autoactivate> <slot>: created on node A, with a default key.
clu_token() {
    create_token "$1" "$2" "$3" "$4"
    cli cryptotoken generatekey --token "$1" --alias suiteDefault --keyspec secp256r1
}
# clu_ca <name> <token> <key specification> <signature algorithm>
clu_ca() {
    cli cryptotoken generatekey --token "$2" --alias "$1Key0001" --keyspec "$3"
    init_ca "$1" "$2" "$1Key0001" suiteDefault "$3" "$4" 3650
}

# Everything is created on node A.
clu_setup() {
    clu_token "$CLU_V32_TOKEN"      Pkcs11V32CryptoToken true  "$HSM_TOKEN_LABEL"
    clu_token "$CLU_CLASSIC_TOKEN"  PKCS11CryptoToken    true  "$SLOT_B"
    clu_token "$CLU_V32_MANUAL"     Pkcs11V32CryptoToken false "$SLOT_C"
    clu_token "$CLU_CLASSIC_MANUAL" PKCS11CryptoToken    false "$SLOT_D"
    clu_ca CluEc              "$CLU_V32_TOKEN"      secp256r1 SHA256withECDSA
    clu_ca CluMlDsa           "$CLU_V32_TOKEN"      ML-DSA-65 ML-DSA-65
    clu_ca CluClassicEc       "$CLU_CLASSIC_TOKEN"  secp256r1 SHA256withECDSA
    clu_ca CluV32ManualCa     "$CLU_V32_MANUAL"     secp256r1 SHA256withECDSA
    clu_ca CluClassicManualCa "$CLU_CLASSIC_MANUAL" secp256r1 SHA256withECDSA
}

# clu_crl_verifies <CA> <CA certificate>: the node makes a CRL that verifies with that certificate.
clu_crl_verifies() {
    local out="$CASE_DIR/$1-$CA_SERVICE.crl"
    rm -f "$out"
    signs "$1" || return 1
    cli ca getcrl --caname "$1" -f "/tmp/$1.crl" -pem > /dev/null 2>&1 || return 1
    from_container "/tmp/$1.crl" > "$out"
    openssl crl -in "$out" -CAfile "$2" -noout 2>&1 | grep -q "verify OK"
}
# clu_wait <seconds> <command...>: tries until it succeeds; says how long it took.
clu_wait() {
    local limit="$1" started=$SECONDS; shift
    until "$@"; do
        [[ $((SECONDS - started)) -lt "$limit" ]] || return 1
        sleep 2
    done
    echo "$CA_SERVICE: yes, after $((SECONDS - started)) s"
}

clu_both_sign() {
    local ca
    for ca in $CLU_CAS; do
        on_a fetch_ca_cert "$ca" "$CASE_DIR/$ca.pem"
        on_a clu_crl_verifies "$ca" "$CASE_DIR/$ca.pem" || fail "node A does not sign for $ca"
        on_b clu_wait 60 clu_crl_verifies "$ca" "$CASE_DIR/$ca.pem" || fail "node B does not sign for $ca"
    done
    echo "both nodes sign for $CLU_CAS with the same keys"
}

# clu_issue <CA> <node: a|b> <number>: certificates issued one after the other on one node.
clu_issue() {
    local ca="$1" node="$2" n dir user
    for n in $(seq 1 "$3"); do
        dir="$CASE_DIR/$ca-$node-$n"; mkdir -p "$dir"
        user="clu-$(printf '%s' "$ca" | tr '[:upper:]' '[:lower:]')-$node-$n"
        "on_$node" issue_end_entity "$ca" "$user" "$dir" > "$dir/issue.log" 2>&1 || return 1
    done
}
clu_issue_at_the_same_time() {
    local ca node pids=() pid failed=0 file each=4 count=0 since
    since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    for ca in CluEc CluClassicEc; do
        on_a fetch_ca_cert "$ca" "$CASE_DIR/$ca.pem"
        for node in a b; do clu_issue "$ca" "$node" "$each" & pids+=($!); done
    done
    for pid in "${pids[@]}"; do wait "$pid" || failed=$((failed + 1)); done
    [[ "$failed" -eq 0 ]] || fail "$failed of ${#pids[@]} parallel clients failed to get their certificates"
    for ca in CluEc CluClassicEc; do
        for file in "$CASE_DIR/$ca"-*/ee.pem; do
            openssl verify -CAfile "$CASE_DIR/$ca.pem" "$file" > /dev/null || fail "a certificate does not verify: $file"
            count=$((count + 1)); cert_serial "$file" >> "$CASE_DIR/serials.txt"
        done
    done
    [[ "$count" -eq $((each * 4)) && "$(sort -u "$CASE_DIR/serials.txt" | wc -l | tr -d ' ')" -eq "$count" ]] || fail "expected $((each * 4)) distinct certificates"
    "${COMPOSE[@]}" logs --no-color --since "$since" ejbca ejbca-b > "$CASE_DIR/ca.log" 2>&1
    if grep -E "CKR_[A-Z_]+|P11Exception|PKCS11Exception" "$CASE_DIR/ca.log" > "$CASE_DIR/p11-errors.txt"; then
        head -5 "$CASE_DIR/p11-errors.txt"; fail "the nodes logged PKCS#11 errors"
    fi
    echo "$count certificates issued by both nodes at the same time, all valid and distinct"
}

# clu_activation <crypto token> <CA>: each node is activated, and deactivated, for itself.
clu_activation() {
    local token="$1" ca="$2"
    [[ "$(on_a token_status "$token")" == "active" ]] || on_a cli_pin cryptotoken activate --token "$token"
    [[ "$(on_b token_status "$token")" != "active" ]] || fail "node B has the token active without its PIN"
    on_b signs "$ca" && fail "node B signs without its PIN"
    on_b cli_pin cryptotoken activate --token "$token"
    on_b signs "$ca" || fail "node B does not sign after its activation"
    on_a deactivate_token "$token"
    on_a signs "$ca" && fail "node A signs after its deactivation"
    on_b signs "$ca" || fail "the deactivation on node A stopped node B"
    on_a cli_pin cryptotoken activate --token "$token"
    on_a signs "$ca" || fail "node A does not sign after its reactivation"
    on_b signs "$ca" || fail "the reactivation on node A stopped node B"
    echo "$token: each node needs the PIN once, and neither disturbs the other"
}

# clu_store_pin <crypto token> <CA>: the PIN is stored on node A. The settings of the
# token change in the database; node B reloads them and must keep signing.
clu_store_pin() {
    local token="$1" ca="$2"
    on_b signs "$ca" || on_b cli_pin cryptotoken activate --token "$token"
    on_a cli_pin cryptotoken setpin --token "$token" --newpin null
    sleep 15   # the nodes read the settings again every 10 s
    on_a signs "$ca" || fail "node A does not sign after the PIN was stored"
    on_b signs "$ca" || fail "node B does not sign after the PIN was stored on node A"
    "${COMPOSE[@]}" restart ejbca-b
    on_b wait_for_ejbca
    on_b signs "$ca" || fail "node B does not use the stored PIN after its restart"
    echo "$token: the PIN stored on node A serves node B too"
}

# clu_new_key <CA> <node that makes the key: a|b> <the other one>
clu_new_key() {
    local ca="$1" here="$2" there="$3" d="$CASE_DIR"
    "on_$there" signs "$ca" || fail "node $there does not sign before the test"
    "on_$here" fetch_ca_cert "$ca" "$d/old.pem"
    "on_$here" cli ca renewca --caname "$ca" -R
    "on_$here" fetch_ca_cert "$ca" "$d/new.pem"
    [[ "$(openssl x509 -in "$d/old.pem" -noout -pubkey)" != "$(openssl x509 -in "$d/new.pem" -noout -pubkey)" ]] || fail "the CA still has its old key"
    "on_$here" clu_crl_verifies "$ca" "$d/new.pem" || fail "node $here does not sign with the new key"
    if "on_$there" clu_wait 60 clu_crl_verifies "$ca" "$d/new.pem"; then
        echo "the new key made on node $here signs on node $there, without any action"
        return 0
    fi
    local how="nothing tried" token
    "on_$there" cli_text cryptotoken list || true
    token="$CLU_V32_TOKEN"; [[ "$ca" == CluClassic* ]] && token="$CLU_CLASSIC_TOKEN"
    "on_$there" deactivate_token "$token" > /dev/null 2>&1
    "on_$there" cli_pin cryptotoken activate --token "$token" || true
    if "on_$there" clu_crl_verifies "$ca" "$d/new.pem"; then how="a new activation on that node repairs it"
    else
        "${COMPOSE[@]}" restart "$([[ "$there" == a ]] && echo ejbca || echo ejbca-b)"; "on_$there" wait_for_ejbca
        "on_$there" clu_crl_verifies "$ca" "$d/new.pem" && how="a restart of that node repairs it"
    fi
    fail "node $there does not sign with the key made on node $here; $how"
}

clu_node_killed() {
    local ca dir
    "${COMPOSE[@]}" kill ejbca
    for ca in $CLU_CAS; do on_b signs "$ca" || fail "node B does not sign for $ca without node A"; done
    dir="$CASE_DIR/alone"; mkdir -p "$dir"
    on_b fetch_ca_cert CluEc "$CASE_DIR/CluEc.pem"
    on_b issue_end_entity CluEc clu-alone "$dir"
    openssl verify -CAfile "$CASE_DIR/CluEc.pem" "$dir/ee.pem" || fail "the certificate issued without node A does not verify"
    "${COMPOSE[@]}" start ejbca
    on_a wait_for_ejbca
    for ca in $CLU_CAS; do on_a signs "$ca" || fail "node A does not sign for $ca after its return"; done
    echo "node A killed: node B kept signing and issuing; node A came back by itself"
}

# The HSM restarts under both nodes. The PKCS#11 3.2 token comes back by itself on each.
# Known limit of the classic token on this HSM: each node must be restarted, one after the other.
clu_hsm_restart() {
    local node ca
    "${COMPOSE[@]}" restart hsm
    for ca in CluEc CluMlDsa; do
        on_a reconnect_wait "$ca" 120 || fail "node A does not come back for $ca"
        on_b reconnect_wait "$ca" 120 || fail "node B does not come back for $ca"
    done
    for node in a b; do
        if "on_$node" signs CluClassicEc; then echo "node $node: the classic token came back by itself"; continue; fi
        "${COMPOSE[@]}" restart "$([[ "$node" == a ]] && echo ejbca || echo ejbca-b)"
        "on_$node" wait_for_ejbca
        "on_$node" signs CluClassicEc || fail "node $node does not sign with the classic token after its restart"
        echo "node $node: the classic token signs again after a restart of the node"
        "on_$([[ "$node" == a ]] && echo b || echo a)" signs CluEc || fail "the other node stopped signing"
    done
}

# clu_sign_until <stop file> <output>: one line for each signature asked, OK or KO.
clu_sign_until() {
    local ca
    while [[ ! -e "$1" ]]; do
        for ca in CluEc CluClassicEc; do
            if signs "$ca"; then echo "OK $ca"; else echo "KO $ca"; fi >> "$2"
        done
    done
}
# clu_replace <service> <node> <other node>: a new container for one node while the other one signs.
clu_replace() {
    local service="$1" node="$2" other="$3" stop="$CASE_DIR/stop-$2" out="$CASE_DIR/signatures-$3.txt" pid
    "on_$other" clu_sign_until "$stop" "$out" & pid=$!
    "${COMPOSE[@]}" up -d --no-deps --no-build --force-recreate "$service"
    "on_$node" wait_for_ejbca
    touch "$stop"; wait "$pid"
    echo "node $node replaced; meanwhile node $other: $(grep -c OK "$out") signatures, $(grep -c KO "$out" || true) refused"
    grep -q KO "$out" && fail "node $other refused signatures while node $node was replaced"
    "on_$node" signs CluEc && "on_$node" signs CluClassicEc || fail "node $node does not sign after its replacement"
}
clu_rolling() {
    clu_replace ejbca-b b a
    clu_replace ejbca a b
}

# A node with the official image joins the cluster: it refuses to start and node A does not notice.
clu_official_node() {
    local official="keyfactor/ejbca-ce:9.6.3" deadline=$((SECONDS + 300)) ca
    docker image inspect "$official" > /dev/null 2>&1 || docker pull -q "$official"
    NODE_B_IMAGE="$official" "${COMPOSE[@]}" up -d --no-deps --no-build --force-recreate ejbca-b
    until "${COMPOSE[@]}" logs --no-color ejbca-b 2>&1 | grep "does not support HSM crypto tokens" > "$CASE_DIR/refusal.txt"; do
        (( SECONDS < deadline )) || fail "the official CE did not refuse the HSM crypto tokens"
        sleep 5
    done
    for ca in $CLU_CAS; do on_a signs "$ca" || fail "node A does not sign for $ca next to the official node"; done
    "${COMPOSE[@]}" up -d --no-deps --no-build --force-recreate ejbca-b
    on_b wait_for_ejbca
    for ca in $CLU_CAS; do on_b signs "$ca" || fail "node B does not sign for $ca once it has ce-hsm-bridge again"; done
    echo "the official node refused to start, node A kept signing, node B came back with ce-hsm-bridge"
}

stage_cluster_cases() {
    case_run -q cluster/sign/both-nodes              clu_both_sign
    case_run -q cluster/sign/issue-at-the-same-time  clu_issue_at_the_same_time
    case_run -q cluster/token/activation-v32         clu_activation "$CLU_V32_MANUAL" CluV32ManualCa
    case_run -q cluster/token/activation-classic     clu_activation "$CLU_CLASSIC_MANUAL" CluClassicManualCa
    case_run -q cluster/token/store-pin-v32          clu_store_pin "$CLU_V32_MANUAL" CluV32ManualCa
    case_run -q cluster/token/store-pin-classic      clu_store_pin "$CLU_CLASSIC_MANUAL" CluClassicManualCa
    case_run -q cluster/new-key/v32-ecdsa            clu_new_key CluEc a b
    case_run -q cluster/new-key/v32-mldsa            clu_new_key CluMlDsa b a
    case_run -q cluster/new-key/classic              clu_new_key CluClassicEc a b
    case_run -q cluster/failure/node-killed          clu_node_killed
    case_run -q cluster/failure/hsm-restart          clu_hsm_restart
    case_run -q cluster/upgrade/one-node-at-a-time   clu_rolling
    case_run -q cluster/upgrade/official-node-joins  clu_official_node
}
