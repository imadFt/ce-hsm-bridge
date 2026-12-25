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
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.pkcs11.jacknji11.CKA;
import org.pkcs11.jacknji11.CKM;

/**
 * What to ask the HSM for when generating a key pair: the mechanism and the
 * attributes of the public key that select the algorithm parameters.
 */
final class KeyGenSpec {

    static final int RSA_MIN_BITS = 2048;
    static final int RSA_MAX_BITS = 8192;
    static final BigInteger RSA_PUBLIC_EXPONENT = BigInteger.valueOf(65537);

    private static final Pattern RSA_SPEC = Pattern.compile("(?:RSA)?(\\d{3,5})");

    private final String description;
    private final long mechanism;
    private final List<CKA> publicAttributes;

    private KeyGenSpec(final String description, final long mechanism, final List<CKA> publicAttributes) {
        this.description = description;
        this.mechanism = mechanism;
        this.publicAttributes = publicAttributes;
    }

    /** @return a name for messages, for example ML-DSA-65, RSA 3072 or EC secp256r1. */
    String description() {
        return description;
    }

    /** @return the CKM_ key pair generation mechanism. */
    long mechanism() {
        return mechanism;
    }

    /** @return the attributes to add to the public key template. */
    List<CKA> publicAttributes() {
        return publicAttributes;
    }

    /**
     * Understands the key specifications the CA software uses: an ML-DSA or
     * SLH-DSA parameter set, an RSA modulus size ("3072" or "RSA3072"),
     * "Ed25519", or the name of an elliptic curve.
     *
     * @return the specification, or null when the text names nothing this crypto token type handles
     * @throws IllegalArgumentException when the key is of a handled type but its size is not accepted
     */
    static KeyGenSpec parse(final String keySpec) {
        if (keySpec == null || keySpec.trim().isEmpty()) {
            return null;
        }
        final String spec = keySpec.trim();
        final PqcKeyType pqc = PqcKeyType.fromName(spec);
        if (pqc != null) {
            return new KeyGenSpec(pqc.algorithmName(), pqc.keyPairGenMechanism(), List.of(new CKA(Ck.CKA_PARAMETER_SET, pqc.ckp())));
        }
        final Matcher rsa = RSA_SPEC.matcher(spec.toUpperCase(Locale.ROOT));
        if (rsa.matches()) {
            return rsa(Integer.parseInt(rsa.group(1)), RSA_PUBLIC_EXPONENT);
        }
        if (spec.equalsIgnoreCase(ClassicKeyType.ED25519.algorithmName())) {
            return new KeyGenSpec("Ed25519", CKM.EC_EDWARDS_KEY_PAIR_GEN, List.of(new CKA(CKA.EC_PARAMS, der(EdECObjectIdentifiers.id_Ed25519))));
        }
        final ASN1ObjectIdentifier curve = ECNamedCurveTable.getOID(spec);
        if (curve != null) {
            return new KeyGenSpec("EC " + spec, CKM.EC_KEY_PAIR_GEN, List.of(new CKA(CKA.EC_PARAMS, der(curve))));
        }
        return null;
    }

    /** @throws IllegalArgumentException when the size or the exponent is not accepted */
    static KeyGenSpec rsa(final int bits, final BigInteger publicExponent) {
        if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS || bits % 8 != 0) {
            throw new IllegalArgumentException(
                    "RSA keys of " + bits + " bits are not accepted; use " + RSA_MIN_BITS + " to " + RSA_MAX_BITS + " bits");
        }
        if (!RSA_PUBLIC_EXPONENT.equals(publicExponent)) {
            throw new IllegalArgumentException("Only the RSA public exponent 65537 is accepted");
        }
        return new KeyGenSpec("RSA " + bits, CKM.RSA_PKCS_KEY_PAIR_GEN,
                List.of(new CKA(CKA.MODULUS_BITS, Long.valueOf(bits)), new CKA(CKA.PUBLIC_EXPONENT, publicExponent.toByteArray())));
    }

    private static byte[] der(final ASN1ObjectIdentifier oid) {
        try {
            return oid.getEncoded("DER");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
