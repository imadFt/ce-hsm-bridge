# SPDX-License-Identifier: LGPL-2.1-or-later
# The algorithms the crypto tokens are tested with.
# Sourced by scripts/suite.sh.
#
# One line per algorithm:
#   <name> <key specification> <signature algorithm> <verifiers> <level>
# name       short name used in case ids and CA names (letters and digits)
# verifiers  both = OpenSSL and Bouncy Castle; bc = Bouncy Castle only
#            (OpenSSL does not know the composite signatures)
# level      q = also in the quick level; f = full level only

V32_ALGORITHMS="
MlDsa44        ML-DSA-44          ML-DSA-44          both f
MlDsa65        ML-DSA-65          ML-DSA-65          both q
MlDsa87        ML-DSA-87          ML-DSA-87          both f
SlhSha2128s    SLH-DSA-SHA2-128S  SLH-DSA-SHA2-128S  both f
SlhSha2128f    SLH-DSA-SHA2-128F  SLH-DSA-SHA2-128F  both q
SlhSha2192s    SLH-DSA-SHA2-192S  SLH-DSA-SHA2-192S  both f
SlhSha2192f    SLH-DSA-SHA2-192F  SLH-DSA-SHA2-192F  both f
SlhSha2256s    SLH-DSA-SHA2-256S  SLH-DSA-SHA2-256S  both f
SlhSha2256f    SLH-DSA-SHA2-256F  SLH-DSA-SHA2-256F  both f
SlhShake128s   SLH-DSA-SHAKE-128S SLH-DSA-SHAKE-128S both f
SlhShake128f   SLH-DSA-SHAKE-128F SLH-DSA-SHAKE-128F both f
SlhShake192s   SLH-DSA-SHAKE-192S SLH-DSA-SHAKE-192S both f
SlhShake192f   SLH-DSA-SHAKE-192F SLH-DSA-SHAKE-192F both f
SlhShake256s   SLH-DSA-SHAKE-256S SLH-DSA-SHAKE-256S both f
SlhShake256f   SLH-DSA-SHAKE-256F SLH-DSA-SHAKE-256F both f
Comp44Rsa2048  MLDSA44-RSA2048-PSS-SHA256            MLDSA44-RSA2048-PSS-SHA256            bc f
Comp44Ed25519  MLDSA44-Ed25519-SHA512                MLDSA44-Ed25519-SHA512                bc f
Comp44P256     MLDSA44-ECDSA-P256-SHA256             MLDSA44-ECDSA-P256-SHA256             bc f
Comp65Rsa3072  MLDSA65-RSA3072-PSS-SHA512            MLDSA65-RSA3072-PSS-SHA512            bc f
Comp65Rsa4096  MLDSA65-RSA4096-PSS-SHA512            MLDSA65-RSA4096-PSS-SHA512            bc f
Comp65P256     MLDSA65-ECDSA-P256-SHA512             MLDSA65-ECDSA-P256-SHA512             bc q
Comp65P384     MLDSA65-ECDSA-P384-SHA512             MLDSA65-ECDSA-P384-SHA512             bc f
Comp65Bp256    MLDSA65-ECDSA-brainpoolP256r1-SHA512  MLDSA65-ECDSA-brainpoolP256r1-SHA512  bc f
Comp65Ed25519  MLDSA65-Ed25519-SHA512                MLDSA65-Ed25519-SHA512                bc f
Comp87P384     MLDSA87-ECDSA-P384-SHA512             MLDSA87-ECDSA-P384-SHA512             bc f
Comp87Bp384    MLDSA87-ECDSA-brainpoolP384r1-SHA512  MLDSA87-ECDSA-brainpoolP384r1-SHA512  bc f
Comp87P521     MLDSA87-ECDSA-P521-SHA512             MLDSA87-ECDSA-P521-SHA512             bc f
Comp87Rsa3072  MLDSA87-RSA3072-PSS-SHA512            MLDSA87-RSA3072-PSS-SHA512            bc f
Comp87Rsa4096  MLDSA87-RSA4096-PSS-SHA512            MLDSA87-RSA4096-PSS-SHA512            bc f
Rsa2048Sha256  RSA2048   SHA256WithRSA         both q
Rsa3072Sha384  RSA3072   SHA384WithRSA         both f
Rsa4096Sha512  RSA4096   SHA512WithRSA         both f
Rsa2048Pss256  RSA2048   SHA256withRSAandMGF1  both f
Rsa3072Pss384  RSA3072   SHA384withRSAandMGF1  both f
Rsa4096Pss512  RSA4096   SHA512withRSAandMGF1  both f
EcP256         secp256r1        SHA256withECDSA  both q
EcP384         secp384r1        SHA384withECDSA  both f
EcP521         secp521r1        SHA512withECDSA  both f
EcBp256        brainpoolP256r1  SHA256withECDSA  both f
EcBp384        brainpoolP384r1  SHA384withECDSA  both f
EcP256Sha3     secp256r1        SHA3-256withECDSA both f
Ed25519        Ed25519   Ed25519               both f
"

# The classic token goes through the JDK's SunPKCS11 provider: no post-quantum algorithm.
CLASSIC_ALGORITHMS="
Rsa2048Sha256  RSA2048   SHA256WithRSA         both q
Rsa4096Sha512  RSA4096   SHA512WithRSA         both f
Rsa2048Pss256  RSA2048   SHA256withRSAandMGF1  both f
EcP256         secp256r1 SHA256withECDSA       both q
EcP384         secp384r1 SHA384withECDSA       both f
EcP521         secp521r1 SHA512withECDSA       both f
Ed25519        Ed25519   Ed25519               both f
"

# The PKCS#11 3.2 token with the option that lets the HSM hash (hashing = hsm):
# every RSA and ECDSA way of signing once, the other algorithms are not affected.
HASHING_ALGORITHMS="
Rsa2048Sha256  RSA2048   SHA256WithRSA         both q
Rsa4096Sha512  RSA4096   SHA512WithRSA         both f
Rsa3072Pss384  RSA3072   SHA384withRSAandMGF1  both f
EcP256         secp256r1 SHA256withECDSA       both q
EcP384         secp384r1 SHA384withECDSA       both f
EcP521         secp521r1 SHA512withECDSA       both f
EcP256Sha3     secp256r1 SHA3-256withECDSA     both f
"

# What a token or an HSM is known not to do. Such an algorithm gets one case
# that expects the key generation to be refused with this message, and no
# OCSP case; the day the refusal disappears, the case fails and says so.
#   <stage> <group> <name> <text expected in the refusal>
KNOWN_REFUSALS="
softhsm   classic  Ed25519      was not recognized
kryoptic  classic  Ed25519      was not recognized
kryoptic  v32      EcBp256      CKR_CURVE_NOT_SUPPORTED
kryoptic  v32      EcBp384      CKR_CURVE_NOT_SUPPORTED
kryoptic  v32      Comp65Bp256  CKR_CURVE_NOT_SUPPORTED
kryoptic  v32      Comp87Bp384  CKR_CURVE_NOT_SUPPORTED
nethsm    v32      MlDsa65      MECHANISM_INVALID
nethsm    v32      SlhSha2128f  MECHANISM_INVALID
nethsm    v32      Comp65P256   MECHANISM_INVALID
nethsm    hashing  EcP256Sha3   let the CA hash
bouncyhsm classic  Ed25519      was not recognized
"

# known_refusal <stage> <group> <name>: prints the expected text, fails when there is none.
known_refusal() {
    local stage group name text
    while read -r stage group name text; do
        if [[ "$stage" == "$1" && "$group" == "$2" && "$name" == "$3" ]]; then printf '%s' "$text"; return 0; fi
    done <<< "$KNOWN_REFUSALS"
    return 1
}

# each_algorithm <table> <function> [arguments...]
# Calls the function with: [arguments...] <name> <key specification> <signature algorithm> <verifiers> <level>
each_algorithm() {
    local table="$1"; shift
    local name keyspec sigalg verifiers level
    # On descriptor 3: the commands of a case may read standard input.
    while read -r name keyspec sigalg verifiers level <&3; do
        [[ -n "$name" ]] || continue
        "$@" "$name" "$keyspec" "$sigalg" "$verifiers" "$level"
    done 3<<< "$table"
}
