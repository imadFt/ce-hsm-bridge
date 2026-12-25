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

import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Composite ML-DSA signatures whose two component keys live in the HSM.
 *
 * Nothing of the composite construction is implemented here. Bouncy Castle
 * builds the message representative and joins the two component signatures,
 * and it obtains each component signature from the provider that supports the
 * component key, which is this crypto token's provider: an ML-DSA signature
 * with the composite algorithm's context string and an RSA, ECDSA or Ed25519
 * signature, both made by the HSM.
 *
 * The CA software asks the crypto token's provider for the composite
 * algorithm by name; this class only passes the request on.
 */
final class CompositeSignatureSpi extends SignatureSpi {

    private final String algorithm;
    private Signature delegate;

    CompositeSignatureSpi(final String algorithm) {
        this.algorithm = algorithm;
    }

    private Signature newDelegate() throws InvalidKeyException {
        try {
            return Signature.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME);
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new InvalidKeyException("Bouncy Castle does not offer " + algorithm, e);
        }
    }

    private Signature delegate() throws SignatureException {
        if (delegate == null) {
            throw new SignatureException("Signature is not initialised");
        }
        return delegate;
    }

    @Override
    protected void engineInitSign(final PrivateKey privateKey) throws InvalidKeyException {
        final Signature signature = newDelegate();
        try {
            signature.initSign(privateKey);
        } catch (IllegalStateException e) {
            throw new InvalidKeyException(e.getMessage(), e);
        }
        delegate = signature;
    }

    @Override
    protected void engineInitVerify(final PublicKey publicKey) throws InvalidKeyException {
        final Signature signature = newDelegate();
        signature.initVerify(publicKey);
        delegate = signature;
    }

    @Override
    protected void engineUpdate(final byte b) throws SignatureException {
        engineUpdate(new byte[] { b }, 0, 1);
    }

    @Override
    protected void engineUpdate(final byte[] b, final int off, final int len) throws SignatureException {
        try {
            delegate().update(b, off, len);
        } catch (IllegalStateException e) {
            // Bouncy Castle reports a component that refuses its parameters this way.
            throw new SignatureException(e.getMessage(), e);
        }
    }

    @Override
    protected byte[] engineSign() throws SignatureException {
        return delegate().sign();
    }

    @Override
    protected boolean engineVerify(final byte[] sigBytes) throws SignatureException {
        return delegate().verify(sigBytes);
    }

    @Override
    protected void engineSetParameter(final AlgorithmParameterSpec params) throws InvalidAlgorithmParameterException {
        if (delegate == null) {
            throw new InvalidAlgorithmParameterException("Signature is not initialised");
        }
        delegate.setParameter(params);
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        return delegate == null ? null : delegate.getParameters();
    }

    @Override
    @Deprecated
    protected void engineSetParameter(final String param, final Object value) {
        throw new InvalidParameterException("Not supported");
    }

    @Override
    @Deprecated
    protected Object engineGetParameter(final String param) {
        throw new InvalidParameterException("Not supported");
    }
}
