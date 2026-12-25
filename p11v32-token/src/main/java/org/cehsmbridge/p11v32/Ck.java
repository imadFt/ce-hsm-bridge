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

/**
 * PKCS#11 3.2 constants that the native binding does not define yet.
 *
 * Values are taken from the OASIS header pkcs11t.h published with
 * PKCS #11 Specification Version 3.2.
 */
final class Ck {

    static final long CKK_EC_EDWARDS = 0x00000040L;
    static final long CKK_ML_DSA = 0x0000004aL;
    static final long CKK_SLH_DSA = 0x0000004bL;

    static final long CKA_PARAMETER_SET = 0x0000061dL;

    static final long CKM_ML_DSA_KEY_PAIR_GEN = 0x0000001cL;
    static final long CKM_ML_DSA = 0x0000001dL;
    static final long CKM_SLH_DSA_KEY_PAIR_GEN = 0x0000002dL;
    static final long CKM_SLH_DSA = 0x0000002eL;

    /** Hedging variants of ML-DSA and SLH-DSA signing (CK_HEDGE_TYPE). */
    static final long CKH_HEDGE_PREFERRED = 0x00000000L;

    /** Signature mechanisms that hash the message with SHA-3 in the HSM. */
    static final long CKM_SHA3_256_RSA_PKCS = 0x00000060L;
    static final long CKM_SHA3_384_RSA_PKCS = 0x00000061L;
    static final long CKM_SHA3_512_RSA_PKCS = 0x00000062L;
    static final long CKM_ECDSA_SHA3_256 = 0x00001048L;
    static final long CKM_ECDSA_SHA3_384 = 0x00001049L;
    static final long CKM_ECDSA_SHA3_512 = 0x0000104aL;

    /** Mask generation functions of RSA-PSS (CK_RSA_PKCS_MGF_TYPE). */
    static final long CKG_MGF1_SHA256 = 0x00000002L;
    static final long CKG_MGF1_SHA384 = 0x00000003L;
    static final long CKG_MGF1_SHA512 = 0x00000004L;

    static final long CKP_ML_DSA_44 = 0x00000001L;
    static final long CKP_ML_DSA_65 = 0x00000002L;
    static final long CKP_ML_DSA_87 = 0x00000003L;

    static final long CKP_SLH_DSA_SHA2_128S = 0x00000001L;
    static final long CKP_SLH_DSA_SHAKE_128S = 0x00000002L;
    static final long CKP_SLH_DSA_SHA2_128F = 0x00000003L;
    static final long CKP_SLH_DSA_SHAKE_128F = 0x00000004L;
    static final long CKP_SLH_DSA_SHA2_192S = 0x00000005L;
    static final long CKP_SLH_DSA_SHAKE_192S = 0x00000006L;
    static final long CKP_SLH_DSA_SHA2_192F = 0x00000007L;
    static final long CKP_SLH_DSA_SHAKE_192F = 0x00000008L;
    static final long CKP_SLH_DSA_SHA2_256S = 0x00000009L;
    static final long CKP_SLH_DSA_SHAKE_256S = 0x0000000aL;
    static final long CKP_SLH_DSA_SHA2_256F = 0x0000000bL;
    static final long CKP_SLH_DSA_SHAKE_256F = 0x0000000cL;

    /** Session state of a read/write session with the normal user logged in. */
    static final long CKS_RW_USER_FUNCTIONS = 3L;

    private Ck() {
    }
}
