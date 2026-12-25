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

import org.pkcs11.jacknji11.CKK;

/** The pre-quantum signature key types this crypto token handles. */
enum ClassicKeyType {

    RSA("RSA", CKK.RSA),
    EC("EC", CKK.EC),
    ED25519("Ed25519", Ck.CKK_EC_EDWARDS);

    private final String algorithmName;
    private final long ckk;

    ClassicKeyType(final String algorithmName, final long ckk) {
        this.algorithmName = algorithmName;
        this.ckk = ckk;
    }

    /** @return the JCA key algorithm name. */
    String algorithmName() {
        return algorithmName;
    }

    /** @return the CKK_ key type. */
    long ckk() {
        return ckk;
    }

    /** @return the key type with that CKA_KEY_TYPE, or null. */
    static ClassicKeyType fromCkk(final Long ckk) {
        if (ckk != null) {
            for (final ClassicKeyType type : values()) {
                if (type.ckk == ckk) {
                    return type;
                }
            }
        }
        return null;
    }
}
