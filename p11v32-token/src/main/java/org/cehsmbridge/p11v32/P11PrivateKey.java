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

import java.security.PrivateKey;
import java.security.SignatureException;

/**
 * A reference to a private key that lives in the HSM. It carries no key
 * material: it only knows the alias of the key and who can sign with it.
 */
final class P11PrivateKey implements PrivateKey {

    private static final long serialVersionUID = 1L;

    /** The crypto token side of a signature operation. */
    @FunctionalInterface
    interface Signer {
        /**
         * @param mechanism the CKM_ signature mechanism
         * @param parameter the mechanism parameter, or null
         * @param data what the mechanism signs: a message or a digest
         */
        byte[] sign(String alias, long mechanism, byte[] parameter, byte[] data) throws SignatureException;
    }

    private final String alias;
    private final String algorithm;
    private final PqcKeyType pqcType;
    private final ClassicKeyType classicType;
    private final transient Signer signer;
    private final boolean hashInHsm;

    /**
     * One of pqcType and classicType is null.
     *
     * @param hashInHsm true when RSA and ECDSA signatures of this key are to be hashed by the HSM
     */
    P11PrivateKey(final String alias, final PqcKeyType pqcType, final ClassicKeyType classicType, final Signer signer,
            final boolean hashInHsm) {
        this.hashInHsm = hashInHsm;
        this.alias = alias;
        this.pqcType = pqcType;
        this.classicType = classicType;
        this.algorithm = pqcType != null ? pqcType.algorithmName() : classicType.algorithmName();
        this.signer = signer;
    }

    /** @return the ML-DSA or SLH-DSA parameter set, or null for another kind of key. */
    PqcKeyType pqcType() {
        return pqcType;
    }

    /** @return RSA, EC or Ed25519, or null for a post-quantum key. */
    ClassicKeyType classicType() {
        return classicType;
    }

    /** @return true when the HSM hashes the message of an RSA or ECDSA signature, false when the caller does. */
    boolean hashInHsm() {
        return hashInHsm;
    }

    byte[] sign(final long mechanism, final byte[] parameter, final byte[] data) throws SignatureException {
        if (signer == null) {
            throw new SignatureException("This key reference is detached from its crypto token");
        }
        return signer.sign(alias, mechanism, parameter, data);
    }

    @Override
    public String getAlgorithm() {
        return algorithm;
    }

    /** @return null: the key cannot leave the HSM. */
    @Override
    public String getFormat() {
        return null;
    }

    /** @return null: the key cannot leave the HSM. */
    @Override
    public byte[] getEncoded() {
        return null;
    }

    @Override
    public String toString() {
        return "HSM private key '" + alias + "' (" + algorithm + ")";
    }
}
