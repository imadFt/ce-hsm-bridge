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

import java.io.ByteArrayOutputStream;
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

import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * ML-DSA and SLH-DSA signatures made by the HSM.
 *
 * Signing collects the message and hands it to the HSM in one call. The
 * signature is computed entirely inside the HSM. Verification needs no secret
 * and is delegated to Bouncy Castle.
 *
 * A context string may be set; composite signatures use one to bind the
 * ML-DSA component to the composite algorithm.
 */
final class PqcSignatureSpi extends SignatureSpi {

    private static final int MAX_CONTEXT_BYTES = 255;

    /** Algorithm name this instance was requested under: ML-DSA, SLH-DSA or one specific parameter set. */
    private final String requestedAlgorithm;
    private P11PrivateKey signingKey;
    private ByteArrayOutputStream message;
    private Signature verifier;
    /** Context string of FIPS 204 and FIPS 205, or null for the empty context that plain X.509 signatures use. */
    private byte[] context;

    PqcSignatureSpi(final String requestedAlgorithm) {
        this.requestedAlgorithm = requestedAlgorithm;
    }

    @Override
    protected void engineInitSign(final PrivateKey privateKey) throws InvalidKeyException {
        if (!(privateKey instanceof P11PrivateKey)) {
            throw new InvalidKeyException("Not a key of this crypto token type");
        }
        final P11PrivateKey key = (P11PrivateKey) privateKey;
        final PqcKeyType requested = PqcKeyType.fromName(requestedAlgorithm);
        final PqcKeyType.Family requestedFamily = PqcKeyType.Family.fromName(requestedAlgorithm);
        if (key.pqcType() == null || (requested != null && requested != key.pqcType())
                || (requestedFamily != null && requestedFamily != key.pqcType().family())) {
            throw new InvalidKeyException("Key is " + key.getAlgorithm() + " but the signature algorithm is " + requestedAlgorithm);
        }
        signingKey = key;
        message = new ByteArrayOutputStream();
        verifier = null;
        context = null;
    }

    @Override
    protected void engineInitVerify(final PublicKey publicKey) throws InvalidKeyException {
        try {
            verifier = Signature.getInstance(requestedAlgorithm, BouncyCastleProvider.PROVIDER_NAME);
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new InvalidKeyException("Bouncy Castle cannot verify " + requestedAlgorithm, e);
        }
        verifier.initVerify(publicKey);
        signingKey = null;
        message = null;
        context = null;
    }

    @Override
    protected void engineUpdate(final byte b) throws SignatureException {
        if (verifier != null) {
            verifier.update(b);
        } else if (message != null) {
            message.write(b);
        } else {
            throw new SignatureException("Signature is not initialised");
        }
    }

    @Override
    protected void engineUpdate(final byte[] b, final int off, final int len) throws SignatureException {
        if (verifier != null) {
            verifier.update(b, off, len);
        } else if (message != null) {
            message.write(b, off, len);
        } else {
            throw new SignatureException("Signature is not initialised");
        }
    }

    @Override
    protected byte[] engineSign() throws SignatureException {
        if (signingKey == null || message == null) {
            throw new SignatureException("Signature is not initialised for signing");
        }
        final byte[] toSign = message.toByteArray();
        message.reset();
        // For these mechanisms the parameter slot carries the context string; see TokenConnection.sign.
        return signingKey.sign(signingKey.pqcType().signMechanism(), context, toSign);
    }

    @Override
    protected boolean engineVerify(final byte[] sigBytes) throws SignatureException {
        if (verifier == null) {
            throw new SignatureException("Signature is not initialised for verification");
        }
        return verifier.verify(sigBytes);
    }

    @Override
    protected void engineSetParameter(final AlgorithmParameterSpec params) throws InvalidAlgorithmParameterException {
        if (params == null) {
            context = null;
            return;
        }
        if (!(params instanceof ContextParameterSpec)) {
            // A forced signing variant or a pre-hash would change the signature and is not used in X.509.
            throw new InvalidAlgorithmParameterException("Only a context string is supported as a signature parameter");
        }
        final byte[] value = ((ContextParameterSpec) params).getContext();
        if (value != null && value.length > MAX_CONTEXT_BYTES) {
            throw new InvalidAlgorithmParameterException("A context string is at most " + MAX_CONTEXT_BYTES + " bytes long");
        }
        if (verifier != null) {
            verifier.setParameter(params);
        }
        context = value == null || value.length == 0 ? null : value.clone();
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        return null;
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
