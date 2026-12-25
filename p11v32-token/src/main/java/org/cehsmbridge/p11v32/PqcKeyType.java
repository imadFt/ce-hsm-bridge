/*************************************************************************
 *                                                                       *
 *  ce-hsm-bridge                                                        *
 *                                                                       *
 *  This software is free software; you can redistribute it and/or       *
 *  modify it under the terms of the GNU Lesser General Public           *
 *  License as published by the Free Software Foundation; either         *
 *  version 2.1 of the License, or any later version.                    *
 *                                                                       *
 *  See terms of license at gnu.org.                                     *
 *                                                                       *
 *************************************************************************/
package org.cehsmbridge.p11v32;

import java.util.Locale;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;

/**
 * The post-quantum signature key types this crypto token handles: the
 * parameter sets of ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), and how
 * PKCS#11 3.2 and X.509 name them.
 */
enum PqcKeyType {

    ML_DSA_44(Family.ML_DSA, "ML-DSA-44", Ck.CKP_ML_DSA_44, NISTObjectIdentifiers.id_ml_dsa_44),
    ML_DSA_65(Family.ML_DSA, "ML-DSA-65", Ck.CKP_ML_DSA_65, NISTObjectIdentifiers.id_ml_dsa_65),
    ML_DSA_87(Family.ML_DSA, "ML-DSA-87", Ck.CKP_ML_DSA_87, NISTObjectIdentifiers.id_ml_dsa_87),
    SLH_DSA_SHA2_128S(Family.SLH_DSA, "SLH-DSA-SHA2-128S", Ck.CKP_SLH_DSA_SHA2_128S, NISTObjectIdentifiers.id_slh_dsa_sha2_128s),
    SLH_DSA_SHA2_128F(Family.SLH_DSA, "SLH-DSA-SHA2-128F", Ck.CKP_SLH_DSA_SHA2_128F, NISTObjectIdentifiers.id_slh_dsa_sha2_128f),
    SLH_DSA_SHA2_192S(Family.SLH_DSA, "SLH-DSA-SHA2-192S", Ck.CKP_SLH_DSA_SHA2_192S, NISTObjectIdentifiers.id_slh_dsa_sha2_192s),
    SLH_DSA_SHA2_192F(Family.SLH_DSA, "SLH-DSA-SHA2-192F", Ck.CKP_SLH_DSA_SHA2_192F, NISTObjectIdentifiers.id_slh_dsa_sha2_192f),
    SLH_DSA_SHA2_256S(Family.SLH_DSA, "SLH-DSA-SHA2-256S", Ck.CKP_SLH_DSA_SHA2_256S, NISTObjectIdentifiers.id_slh_dsa_sha2_256s),
    SLH_DSA_SHA2_256F(Family.SLH_DSA, "SLH-DSA-SHA2-256F", Ck.CKP_SLH_DSA_SHA2_256F, NISTObjectIdentifiers.id_slh_dsa_sha2_256f),
    SLH_DSA_SHAKE_128S(Family.SLH_DSA, "SLH-DSA-SHAKE-128S", Ck.CKP_SLH_DSA_SHAKE_128S, NISTObjectIdentifiers.id_slh_dsa_shake_128s),
    SLH_DSA_SHAKE_128F(Family.SLH_DSA, "SLH-DSA-SHAKE-128F", Ck.CKP_SLH_DSA_SHAKE_128F, NISTObjectIdentifiers.id_slh_dsa_shake_128f),
    SLH_DSA_SHAKE_192S(Family.SLH_DSA, "SLH-DSA-SHAKE-192S", Ck.CKP_SLH_DSA_SHAKE_192S, NISTObjectIdentifiers.id_slh_dsa_shake_192s),
    SLH_DSA_SHAKE_192F(Family.SLH_DSA, "SLH-DSA-SHAKE-192F", Ck.CKP_SLH_DSA_SHAKE_192F, NISTObjectIdentifiers.id_slh_dsa_shake_192f),
    SLH_DSA_SHAKE_256S(Family.SLH_DSA, "SLH-DSA-SHAKE-256S", Ck.CKP_SLH_DSA_SHAKE_256S, NISTObjectIdentifiers.id_slh_dsa_shake_256s),
    SLH_DSA_SHAKE_256F(Family.SLH_DSA, "SLH-DSA-SHAKE-256F", Ck.CKP_SLH_DSA_SHAKE_256F, NISTObjectIdentifiers.id_slh_dsa_shake_256f);

    /** An algorithm with its PKCS#11 key type and mechanisms. */
    enum Family {
        ML_DSA("ML-DSA", Ck.CKK_ML_DSA, Ck.CKM_ML_DSA_KEY_PAIR_GEN, Ck.CKM_ML_DSA),
        SLH_DSA("SLH-DSA", Ck.CKK_SLH_DSA, Ck.CKM_SLH_DSA_KEY_PAIR_GEN, Ck.CKM_SLH_DSA);

        private final String algorithmName;
        private final long ckk;
        private final long keyPairGenMechanism;
        private final long signMechanism;

        Family(final String algorithmName, final long ckk, final long keyPairGenMechanism, final long signMechanism) {
            this.algorithmName = algorithmName;
            this.ckk = ckk;
            this.keyPairGenMechanism = keyPairGenMechanism;
            this.signMechanism = signMechanism;
        }

        /** @return the generic JCA algorithm name, ML-DSA or SLH-DSA. */
        String algorithmName() {
            return algorithmName;
        }

        /** @return the CKK_ key type. */
        long ckk() {
            return ckk;
        }

        /** @return the family with that generic algorithm name, or null. */
        static Family fromName(final String name) {
            for (final Family family : values()) {
                if (family.algorithmName.equalsIgnoreCase(name)) {
                    return family;
                }
            }
            return null;
        }
    }

    private final Family family;
    private final String algorithmName;
    private final long ckp;
    private final ASN1ObjectIdentifier oid;

    PqcKeyType(final Family family, final String algorithmName, final long ckp, final ASN1ObjectIdentifier oid) {
        this.family = family;
        this.algorithmName = algorithmName;
        this.ckp = ckp;
        this.oid = oid;
    }

    Family family() {
        return family;
    }

    /** @return the JCA algorithm name, for example ML-DSA-65 or SLH-DSA-SHA2-128S. */
    String algorithmName() {
        return algorithmName;
    }

    /** @return the value of CKA_PARAMETER_SET for this parameter set. */
    long ckp() {
        return ckp;
    }

    /** @return the CKM_ mechanism that generates a key pair of this type. */
    long keyPairGenMechanism() {
        return family.keyPairGenMechanism;
    }

    /** @return the CKM_ mechanism that signs a message as is (no pre-hash). */
    long signMechanism() {
        return family.signMechanism;
    }

    ASN1ObjectIdentifier oid() {
        return oid;
    }

    /** @return the key type with that algorithm name, or null. */
    static PqcKeyType fromName(final String name) {
        if (name != null) {
            final String wanted = name.trim().toUpperCase(Locale.ROOT);
            for (final PqcKeyType type : values()) {
                if (type.algorithmName.equals(wanted)) {
                    return type;
                }
            }
        }
        return null;
    }

    /** @return the key type with that CKA_KEY_TYPE and CKA_PARAMETER_SET, or null. */
    static PqcKeyType fromCk(final Long ckk, final Long ckp) {
        if (ckk != null && ckp != null) {
            for (final PqcKeyType type : values()) {
                if (type.family.ckk == ckk && type.ckp == ckp) {
                    return type;
                }
            }
        }
        return null;
    }
}
