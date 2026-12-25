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

import java.io.File;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.SignatureSpi;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * JCA provider through which the CA signs with keys held in an HSM.
 *
 * There is one provider per slot of a PKCS#11 library, named after both. The
 * CA software tells slots apart by the name of their provider, for example to
 * warn when two crypto tokens point at the same slot.
 */
public final class P11Provider extends Provider {

    /** Every provider name starts with this. */
    public static final String NAME_PREFIX = "CeHsmBridgeP11-";

    /**
     * The composite ML-DSA algorithms of the IETF LAMPS draft that the CA software offers and whose
     * components this provider signs. Left out: ML-DSA-87 with Ed448 (Ed448 keys are not handled) and
     * the RSA PKCS#1 v1.5 variants (the CA software does not treat them as composite).
     */
    static final List<String> COMPOSITE_ALGORITHMS = List.of(
            "MLDSA44-RSA2048-PSS-SHA256", "MLDSA44-Ed25519-SHA512", "MLDSA44-ECDSA-P256-SHA256",
            "MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA4096-PSS-SHA512",
            "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512", "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "MLDSA65-Ed25519-SHA512",
            "MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-brainpoolP384r1-SHA512", "MLDSA87-ECDSA-P521-SHA512",
            "MLDSA87-RSA3072-PSS-SHA512", "MLDSA87-RSA4096-PSS-SHA512");

    private static final String BC_SIGNATURE_ALIAS = "Alg.Alias.Signature.";

    private static final long serialVersionUID = 1L;
    private static final Map<String, P11Provider> PROVIDERS = new HashMap<>();

    private P11Provider(final String name) {
        super(name, "0.2", "ce-hsm-bridge PKCS#11 3.2 provider (signatures in an HSM: ML-DSA, SLH-DSA, RSA, ECDSA, Ed25519 and composite ML-DSA)");
        for (final PqcKeyType.Family family : PqcKeyType.Family.values()) {
            add(family.algorithmName(), PqcSignatureSpi::new);
        }
        for (final PqcKeyType set : PqcKeyType.values()) {
            add(set.algorithmName(), PqcSignatureSpi::new, set.oid());
        }
        final ASN1ObjectIdentifier[][] oids = {
                { PKCSObjectIdentifiers.sha256WithRSAEncryption, X9ObjectIdentifiers.ecdsa_with_SHA256 },
                { PKCSObjectIdentifiers.sha384WithRSAEncryption, X9ObjectIdentifiers.ecdsa_with_SHA384 },
                { PKCSObjectIdentifiers.sha512WithRSAEncryption, X9ObjectIdentifiers.ecdsa_with_SHA512 },
                { NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_256, NISTObjectIdentifiers.id_ecdsa_with_sha3_256 },
                { NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_384, NISTObjectIdentifiers.id_ecdsa_with_sha3_384 },
                { NISTObjectIdentifiers.id_rsassa_pkcs1_v1_5_with_sha3_512, NISTObjectIdentifiers.id_ecdsa_with_sha3_512 },
        };
        for (final ClassicSignatureSpi.Digest digest : ClassicSignatureSpi.Digest.values()) {
            add(digest.prefix() + "withRSA", n -> new ClassicSignatureSpi(n, ClassicSignatureSpi.Scheme.RSA_PKCS1, digest), oids[digest.ordinal()][0]);
            add(digest.prefix() + "withECDSA", n -> new ClassicSignatureSpi(n, ClassicSignatureSpi.Scheme.ECDSA, digest), oids[digest.ordinal()][1]);
            // Bouncy Castle asks the signature provider for the digest when it checks RSA-PSS parameters.
            putService(new DigestService(this, digest.jcaName(), List.of(digest.prefix(), digest.oid().getId(), "OID." + digest.oid().getId())));
            if (digest.supportsPss()) {
                // No object identifier alias: every RSA-PSS variant shares one, and the digest is in its parameters.
                add(digest.prefix() + "withRSAandMGF1", n -> new ClassicSignatureSpi(n, ClassicSignatureSpi.Scheme.RSA_PSS, digest));
            }
        }
        add("Ed25519", n -> new ClassicSignatureSpi(n, ClassicSignatureSpi.Scheme.ED25519, null), EdECObjectIdentifiers.id_Ed25519);
        // RSA-PSS whose digest comes with the parameters: the name composite signatures ask their RSA-PSS component under.
        add("RSASSA-PSS", n -> new ClassicSignatureSpi(n, ClassicSignatureSpi.Scheme.RSA_PSS, null));
        final Provider bouncyCastle = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
        for (final String composite : COMPOSITE_ALGORITHMS) {
            final List<String> aliases = new ArrayList<>();
            if (bouncyCastle != null) {
                // The object identifiers of the composite algorithms, as Bouncy Castle lists them.
                for (final String key : bouncyCastle.stringPropertyNames()) {
                    if (key.startsWith(BC_SIGNATURE_ALIAS) && composite.equalsIgnoreCase(bouncyCastle.getProperty(key))) {
                        aliases.add(key.substring(BC_SIGNATURE_ALIAS.length()));
                    }
                }
            }
            putService(new SignatureService(this, composite, aliases, CompositeSignatureSpi::new));
        }
    }

    private void add(final String algorithm, final Function<String, SignatureSpi> factory, final ASN1ObjectIdentifier... oids) {
        final List<String> aliases = new ArrayList<>();
        for (final ASN1ObjectIdentifier oid : oids) {
            aliases.add(oid.getId());
            aliases.add("OID." + oid.getId());
        }
        putService(new SignatureService(this, algorithm, aliases, factory));
    }

    /**
     * @param library path of the PKCS#11 library
     * @param slotId slot identifier, or null when the slot could not be resolved
     * @return the provider for that slot; the same instance on every call
     */
    static synchronized P11Provider forSlot(final String library, final Long slotId) {
        String file = new File(library).getName();
        if (file.indexOf('.') > 0) {
            file = file.substring(0, file.indexOf('.'));
        }
        final String name = NAME_PREFIX + file + "-slot" + (slotId == null ? "-unresolved" : slotId.toString());
        return PROVIDERS.computeIfAbsent(name, P11Provider::new);
    }

    /** A digest of the Java platform, offered under this provider's name. Digests involve no key. */
    private static final class DigestService extends Service {

        DigestService(final Provider provider, final String algorithm, final List<String> aliases) {
            super(provider, "MessageDigest", algorithm, MessageDigest.class.getName(), aliases, null);
        }

        @Override
        public Object newInstance(final Object constructorParameter) throws NoSuchAlgorithmException {
            return ClassicSignatureSpi.platformDigest(getAlgorithm());
        }
    }

    private static final class SignatureService extends Service {

        private final transient Function<String, SignatureSpi> factory;

        SignatureService(final Provider provider, final String algorithm, final List<String> aliases, final Function<String, SignatureSpi> factory) {
            super(provider, "Signature", algorithm, SignatureSpi.class.getName(), aliases, null);
            this.factory = factory;
        }

        @Override
        public Object newInstance(final Object constructorParameter) {
            return factory.apply(getAlgorithm());
        }

        @Override
        public boolean supportsParameter(final Object parameter) {
            return parameter instanceof P11PrivateKey || parameter instanceof PublicKey;
        }
    }
}
