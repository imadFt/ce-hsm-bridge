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

import java.io.IOException;
import java.math.BigInteger;
import java.security.PublicKey;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.pkcs11.jacknji11.CKA;

/** Builds RSA, EC and Ed25519 public keys from what a token stores. No secret is involved. */
final class PublicKeys {

    private static final int ED25519_KEY_BYTES = 32;

    /** Reads one attribute of a key object; null when the token has no value for it. */
    @FunctionalInterface
    interface AttributeReader {
        byte[] read(long attribute);
    }

    private PublicKeys() {
    }

    /**
     * @param attributes reads the attributes of a public key object (or, for RSA, of a private key object)
     * @throws P11Exception when the attributes are missing or describe a key this crypto token type does not handle
     */
    static PublicKey fromAttributes(final ClassicKeyType type, final AttributeReader attributes) {
        try {
            switch (type) {
            case RSA: {
                final byte[] modulus = required(attributes.read(CKA.MODULUS), "CKA_MODULUS");
                final byte[] exponent = required(attributes.read(CKA.PUBLIC_EXPONENT), "CKA_PUBLIC_EXPONENT");
                return toKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE),
                        new RSAPublicKey(new BigInteger(1, modulus), new BigInteger(1, exponent))));
            }
            case EC: {
                final ASN1Primitive parameters = ASN1Primitive.fromByteArray(required(attributes.read(CKA.EC_PARAMS), "CKA_EC_PARAMS"));
                if (!(parameters instanceof ASN1ObjectIdentifier)) {
                    throw new P11Exception("Only elliptic curve keys on a named curve are handled");
                }
                final X9ECParameters curve = ECNamedCurveTable.getByOID((ASN1ObjectIdentifier) parameters);
                if (curve == null) {
                    throw new P11Exception("Unknown elliptic curve " + parameters);
                }
                final int pointBytes = 1 + 2 * ((curve.getCurve().getFieldSize() + 7) / 8);
                final byte[] point = unwrap(required(attributes.read(CKA.EC_POINT), "CKA_EC_POINT"), pointBytes);
                return toKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, parameters), point));
            }
            case ED25519: {
                final byte[] point = unwrap(required(attributes.read(CKA.EC_POINT), "CKA_EC_POINT"), ED25519_KEY_BYTES);
                return toKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), point));
            }
            default:
                throw new P11Exception("Unknown key type " + type);
            }
        } catch (IOException e) {
            throw new P11Exception("The public key returned by the token cannot be decoded: " + e.getMessage());
        }
    }

    /** @return the public key of a DER encoded X.509 certificate */
    static PublicKey fromCertificate(final byte[] encodedCertificate) {
        try {
            return toKey(Certificate.getInstance(required(encodedCertificate, "CKA_VALUE of the certificate")).getSubjectPublicKeyInfo());
        } catch (IOException | IllegalArgumentException e) {
            throw new P11Exception("The certificate stored with the key cannot be decoded: " + e.getMessage());
        }
    }

    /** @return true when the public key is of the algorithm that the key type stands for */
    static boolean matches(final ClassicKeyType type, final PublicKey key) {
        final String algorithm = key.getAlgorithm();
        switch (type) {
        case RSA:
            return "RSA".equalsIgnoreCase(algorithm);
        case EC:
            return "EC".equalsIgnoreCase(algorithm) || "ECDSA".equalsIgnoreCase(algorithm);
        case ED25519:
            return "Ed25519".equalsIgnoreCase(algorithm);
        default:
            return false;
        }
    }

    private static PublicKey toKey(final SubjectPublicKeyInfo info) throws IOException {
        final PublicKey key = BouncyCastleProvider.getPublicKey(info);
        if (key == null) {
            throw new P11Exception("Bouncy Castle does not handle public keys of algorithm " + info.getAlgorithm().getAlgorithm());
        }
        return key;
    }

    /**
     * PKCS#11 says CKA_EC_POINT holds the point wrapped in a DER OCTET STRING,
     * but some tokens return the bare point. The expected length tells the two apart.
     */
    private static byte[] unwrap(final byte[] value, final int expectedBytes) throws IOException {
        if (value.length == expectedBytes) {
            return value;
        }
        final byte[] inner = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(value)).getOctets();
        if (inner.length != expectedBytes) {
            throw new P11Exception("The public key point has " + inner.length + " bytes, expected " + expectedBytes);
        }
        return inner;
    }

    private static byte[] required(final byte[] value, final String name) {
        if (value == null || value.length == 0) {
            throw new P11Exception("The token returned no " + name);
        }
        return value;
    }
}
