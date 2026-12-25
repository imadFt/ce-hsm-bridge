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
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.DigestInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.pkcs11.jacknji11.CKM;

import com.sun.jna.NativeLong;

/**
 * RSA, ECDSA and Ed25519 signatures made by the HSM.
 *
 * For RSA and ECDSA there are two ways, chosen per crypto token. By default
 * the message is hashed here, with the digest of the Java platform, and the
 * HSM signs the digest with its plain mechanism (CKM_RSA_PKCS,
 * CKM_RSA_PKCS_PSS or CKM_ECDSA). A digest needs no secret, every HSM offers
 * the plain mechanisms, and the message never has to be held in memory.
 * Otherwise the whole message goes to the HSM, which hashes and signs it
 * with one mechanism (CKM_SHA256_RSA_PKCS, CKM_ECDSA_SHA384 and so on): some
 * HSM policies allow nothing else. The signature is the same kind either
 * way. Ed25519 has no pre-hash step in X.509: the whole message
 * goes to the HSM. Verification needs no secret and is delegated to
 * Bouncy Castle.
 */
final class ClassicSignatureSpi extends SignatureSpi {

    /** How the signature is built from the digest. */
    enum Scheme {
        RSA_PKCS1(ClassicKeyType.RSA),
        RSA_PSS(ClassicKeyType.RSA),
        ECDSA(ClassicKeyType.EC),
        ED25519(ClassicKeyType.ED25519);

        private final ClassicKeyType keyType;

        Scheme(final ClassicKeyType keyType) {
            this.keyType = keyType;
        }
    }

    /** The digests offered, with their names in signature algorithm names and in PKCS#11. */
    enum Digest {
        SHA256("SHA256", "SHA-256", NISTObjectIdentifiers.id_sha256, 32, CKM.SHA256, Ck.CKG_MGF1_SHA256,
                CKM.SHA256_RSA_PKCS, CKM.SHA256_RSA_PKCS_PSS, CKM.ECDSA_SHA256),
        SHA384("SHA384", "SHA-384", NISTObjectIdentifiers.id_sha384, 48, CKM.SHA384, Ck.CKG_MGF1_SHA384,
                CKM.SHA384_RSA_PKCS, CKM.SHA384_RSA_PKCS_PSS, CKM.ECDSA_SHA384),
        SHA512("SHA512", "SHA-512", NISTObjectIdentifiers.id_sha512, 64, CKM.SHA512, Ck.CKG_MGF1_SHA512,
                CKM.SHA512_RSA_PKCS, CKM.SHA512_RSA_PKCS_PSS, CKM.ECDSA_SHA512),
        SHA3_256("SHA3-256", "SHA3-256", NISTObjectIdentifiers.id_sha3_256, 32, -1, -1,
                Ck.CKM_SHA3_256_RSA_PKCS, -1, Ck.CKM_ECDSA_SHA3_256),
        SHA3_384("SHA3-384", "SHA3-384", NISTObjectIdentifiers.id_sha3_384, 48, -1, -1,
                Ck.CKM_SHA3_384_RSA_PKCS, -1, Ck.CKM_ECDSA_SHA3_384),
        SHA3_512("SHA3-512", "SHA3-512", NISTObjectIdentifiers.id_sha3_512, 64, -1, -1,
                Ck.CKM_SHA3_512_RSA_PKCS, -1, Ck.CKM_ECDSA_SHA3_512);

        private final String prefix;
        private final String jcaName;
        private final ASN1ObjectIdentifier oid;
        private final int length;
        private final long ckm;
        private final long mgf;
        /** The mechanisms with which the HSM hashes the message itself: PKCS #1 v1.5, PSS, ECDSA. */
        private final long rsaPkcsWithHash;
        private final long rsaPssWithHash;
        private final long ecdsaWithHash;

        Digest(final String prefix, final String jcaName, final ASN1ObjectIdentifier oid, final int length, final long ckm, final long mgf,
                final long rsaPkcsWithHash, final long rsaPssWithHash, final long ecdsaWithHash) {
            this.rsaPkcsWithHash = rsaPkcsWithHash;
            this.rsaPssWithHash = rsaPssWithHash;
            this.ecdsaWithHash = ecdsaWithHash;
            this.prefix = prefix;
            this.jcaName = jcaName;
            this.oid = oid;
            this.length = length;
            this.ckm = ckm;
            this.mgf = mgf;
        }

        /** @return the digest as written at the start of a signature algorithm name, for example SHA256. */
        String prefix() {
            return prefix;
        }

        /** @return the digest name of the Java platform, for example SHA-256. */
        String jcaName() {
            return jcaName;
        }

        ASN1ObjectIdentifier oid() {
            return oid;
        }

        /** @return true when RSA-PSS is offered with this digest. */
        boolean supportsPss() {
            return ckm != -1;
        }
    }

    private final String algorithm;
    private final Scheme scheme;
    /** Null for Ed25519, and for RSASSA-PSS until its parameters are set. */
    private Digest digest;
    /** True when the digest comes from the signature parameters and not from the algorithm name. */
    private final boolean digestFromParameters;

    private P11PrivateKey signingKey;
    /** True when the HSM hashes the message of this RSA or ECDSA signature. */
    private boolean hashInHsm;
    private MessageDigest hash;
    private ByteArrayOutputStream message;
    private Signature verifier;

    /**
     * @param algorithm the signature algorithm name this instance was requested under
     * @param digest the digest; null for Ed25519, and for RSA-PSS when the digest comes with the parameters
     */
    ClassicSignatureSpi(final String algorithm, final Scheme scheme, final Digest digest) {
        this.algorithm = algorithm;
        this.scheme = scheme;
        this.digest = digest;
        this.digestFromParameters = scheme == Scheme.RSA_PSS && digest == null;
    }

    @Override
    protected void engineInitSign(final PrivateKey privateKey) throws InvalidKeyException {
        if (!(privateKey instanceof P11PrivateKey)) {
            throw new InvalidKeyException("Not a key of this crypto token type");
        }
        final P11PrivateKey key = (P11PrivateKey) privateKey;
        if (key.classicType() != scheme.keyType) {
            throw new InvalidKeyException("Key is " + key.getAlgorithm() + " but the signature algorithm is " + algorithm);
        }
        verifier = null;
        hash = null;
        message = null;
        hashInHsm = scheme != Scheme.ED25519 && key.hashInHsm();
        if (digestFromParameters) {
            digest = null;
        } else if (digest == null || hashInHsm) {
            message = new ByteArrayOutputStream();
        } else {
            try {
                hash = platformDigest(digest.jcaName);
            } catch (NoSuchAlgorithmException e) {
                throw new InvalidKeyException("The Java platform has no " + digest.jcaName + " digest", e);
            }
        }
        signingKey = key;
    }

    @Override
    protected void engineInitVerify(final PublicKey publicKey) throws InvalidKeyException {
        try {
            verifier = Signature.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME);
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new InvalidKeyException("Bouncy Castle cannot verify " + algorithm, e);
        }
        verifier.initVerify(publicKey);
        signingKey = null;
        hash = null;
        message = null;
    }

    @Override
    protected void engineUpdate(final byte b) throws SignatureException {
        engineUpdate(new byte[] { b }, 0, 1);
    }

    @Override
    protected void engineUpdate(final byte[] b, final int off, final int len) throws SignatureException {
        if (verifier != null) {
            verifier.update(b, off, len);
        } else if (hash != null) {
            hash.update(b, off, len);
        } else if (message != null) {
            message.write(b, off, len);
        } else if (signingKey != null && digestFromParameters) {
            throw new SignatureException(algorithm + " needs its parameters before any data");
        } else {
            throw new SignatureException("Signature is not initialised");
        }
    }

    @Override
    protected byte[] engineSign() throws SignatureException {
        if (signingKey == null) {
            throw new SignatureException("Signature is not initialised for signing");
        }
        if (scheme != Scheme.ED25519 && hash == null && message == null) {
            throw new SignatureException(algorithm + " needs its parameters before signing");
        }
        if (hashInHsm) {
            return signHashedByHsm();
        }
        switch (scheme) {
        case ED25519: {
            final byte[] toSign = message.toByteArray();
            message.reset();
            // Without a mechanism parameter CKM_EDDSA is pure Ed25519, as RFC 8410 requires for X.509.
            return signingKey.sign(CKM.EDDSA, null, toSign);
        }
        case RSA_PKCS1:
            try {
                final byte[] digestInfo = new DigestInfo(new AlgorithmIdentifier(digest.oid, DERNull.INSTANCE), hash.digest()).getEncoded("DER");
                return signingKey.sign(CKM.RSA_PKCS, null, digestInfo);
            } catch (IOException e) {
                throw new SignatureException(e);
            }
        case RSA_PSS:
            // Salt as long as the digest and MGF1 with the same digest: the parameters that are written into certificates.
            return signingKey.sign(CKM.RSA_PKCS_PSS, pssParameter(), hash.digest());
        case ECDSA:
            return derEncode(signingKey.sign(CKM.ECDSA, null, hash.digest()));
        default:
            throw new SignatureException("Unknown signature scheme");
        }
    }

    /** Sends the whole message to the HSM, with the mechanism that hashes it and signs the digest. */
    private byte[] signHashedByHsm() throws SignatureException {
        final byte[] toSign = message.toByteArray();
        message.reset();
        final long mechanism;
        final byte[] parameter;
        switch (scheme) {
        case RSA_PKCS1:
            mechanism = digest.rsaPkcsWithHash;
            parameter = null;
            break;
        case RSA_PSS:
            mechanism = digest.rsaPssWithHash;
            parameter = pssParameter();
            break;
        case ECDSA:
            mechanism = digest.ecdsaWithHash;
            parameter = null;
            break;
        default:
            throw new SignatureException("Unknown signature scheme");
        }
        final byte[] signature;
        try {
            signature = signingKey.sign(mechanism, parameter, toSign);
        } catch (SignatureException | RuntimeException e) {
            throw new SignatureException(algorithm + " with the message hashed by the HSM (mechanism 0x" + Long.toHexString(mechanism)
                    + ") failed: " + e.getMessage() + ". If the HSM does not offer this mechanism, let the CA hash (hashing = ca).", e);
        }
        return scheme == Scheme.ECDSA ? derEncode(signature) : signature;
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
            return;
        }
        if (scheme == Scheme.RSA_PSS && params instanceof PSSParameterSpec) {
            final PSSParameterSpec pss = (PSSParameterSpec) params;
            Digest wanted = digest;
            if (digestFromParameters) {
                wanted = null;
                for (final Digest candidate : Digest.values()) {
                    if (candidate.supportsPss() && sameDigest(candidate, pss.getDigestAlgorithm())) {
                        wanted = candidate;
                    }
                }
                if (wanted == null) {
                    throw new InvalidAlgorithmParameterException("RSA-PSS is not offered with the digest " + pss.getDigestAlgorithm());
                }
            }
            final boolean sameMgf = "MGF1".equalsIgnoreCase(pss.getMGFAlgorithm()) && pss.getMGFParameters() instanceof MGF1ParameterSpec
                    && sameDigest(wanted, ((MGF1ParameterSpec) pss.getMGFParameters()).getDigestAlgorithm());
            if (!sameMgf || !sameDigest(wanted, pss.getDigestAlgorithm()) || pss.getSaltLength() != wanted.length || pss.getTrailerField() != 1) {
                throw new InvalidAlgorithmParameterException(
                        algorithm + " is only offered with MGF1 on the same digest and a salt of " + wanted.length + " bytes");
            }
            if (verifier != null) {
                verifier.setParameter(params);
            } else if (digestFromParameters && signingKey != null && hashInHsm) {
                message = new ByteArrayOutputStream();
                digest = wanted;
            } else if (digestFromParameters && signingKey != null) {
                try {
                    hash = platformDigest(wanted.jcaName);
                } catch (NoSuchAlgorithmException e) {
                    throw new InvalidAlgorithmParameterException("The Java platform has no " + wanted.jcaName + " digest", e);
                }
                digest = wanted;
            }
            return;
        }
        throw new InvalidAlgorithmParameterException("Signature parameters are not supported for " + algorithm);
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

    /** The crypto token's own provider also lists the digests, by delegation: take one from another provider. */
    static MessageDigest platformDigest(final String name) throws NoSuchAlgorithmException {
        final Provider[] providers = Security.getProviders("MessageDigest." + name);
        if (providers != null) {
            for (final Provider provider : providers) {
                if (!(provider instanceof P11Provider)) {
                    return MessageDigest.getInstance(name, provider);
                }
            }
        }
        throw new NoSuchAlgorithmException(name);
    }

    private static boolean sameDigest(final Digest digest, final String name) {
        return name != null && name.replace("-", "").equalsIgnoreCase(digest.jcaName.replace("-", ""));
    }

    /** @return a CK_RSA_PKCS_PSS_PARAMS structure: hashAlg, mgf and sLen, three native unsigned longs. */
    private byte[] pssParameter() {
        final ByteBuffer buffer = ByteBuffer.allocate(3 * NativeLong.SIZE).order(ByteOrder.nativeOrder());
        for (final long value : new long[] { digest.ckm, digest.mgf, digest.length }) {
            if (NativeLong.SIZE == Long.BYTES) {
                buffer.putLong(value);
            } else {
                buffer.putInt((int) value);
            }
        }
        return buffer.array();
    }

    /** Turns the fixed-length r || s that PKCS#11 returns into the DER SEQUENCE that X.509 uses. */
    private static byte[] derEncode(final byte[] rs) throws SignatureException {
        if (rs == null || rs.length == 0 || rs.length % 2 != 0) {
            throw new SignatureException("The HSM returned an ECDSA signature of unexpected length");
        }
        final int half = rs.length / 2;
        try {
            return new DERSequence(new ASN1Integer[] {
                    new ASN1Integer(new BigInteger(1, Arrays.copyOfRange(rs, 0, half))),
                    new ASN1Integer(new BigInteger(1, Arrays.copyOfRange(rs, half, rs.length))),
            }).getEncoded("DER");
        } catch (IOException e) {
            throw new SignatureException(e);
        }
    }
}
