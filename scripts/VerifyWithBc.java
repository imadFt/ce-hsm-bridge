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
import java.io.FileReader;
import java.security.PublicKey;
import java.security.Security;
import java.util.List;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/**
 * Verifies a CA certificate, an end entity certificate and a CRL with Bouncy
 * Castle only, for signature algorithms that OpenSSL does not know yet
 * (composite ML-DSA). Used by the end-to-end tests; it touches no HSM.
 *
 * Usage: java -cp bcprov.jar:bcpkix.jar:bcutil.jar VerifyWithBc.java ca.pem ee.pem ca.crl expected-algorithm
 */
public final class VerifyWithBc {

    private VerifyWithBc() {
    }

    public static void main(final String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        final X509CertificateHolder ca = (X509CertificateHolder) read(args[0]);
        final X509CertificateHolder endEntity = (X509CertificateHolder) read(args[1]);
        final X509CRLHolder crl = (X509CRLHolder) read(args[2]);
        final String expected = args[3];

        final SubjectPublicKeyInfo caKeyInfo = ca.getSubjectPublicKeyInfo();
        final PublicKey caKey = BouncyCastleProvider.getPublicKey(caKeyInfo);
        require(caKey instanceof CompositePublicKey, "the CA key is not a composite key");
        final List<PublicKey> components = ((CompositePublicKey) caKey).getPublicKeys();
        require(components.size() == 2, "the CA key does not have two components");
        final ContentVerifierProvider verifier = new JcaContentVerifierProviderBuilder().setProvider(BouncyCastleProvider.PROVIDER_NAME).build(caKey);

        // A composite algorithm has one object identifier for its keys and its signatures.
        require(expected.equalsIgnoreCase(caKey.getAlgorithm()), "the CA key is " + caKey.getAlgorithm() + ", expected " + expected);
        final ASN1ObjectIdentifier algorithm = caKeyInfo.getAlgorithm().getAlgorithm();
        require(algorithm.equals(ca.getSignatureAlgorithm().getAlgorithm()), "the CA certificate is not signed with " + expected);
        require(algorithm.equals(endEntity.getSignatureAlgorithm().getAlgorithm()), "the end entity certificate is not signed with " + expected);
        require(algorithm.equals(crl.toASN1Structure().getSignatureAlgorithm().getAlgorithm()), "the CRL is not signed with " + expected);
        require(ca.isSignatureValid(verifier), "the CA certificate signature is not valid");
        require(endEntity.isSignatureValid(verifier), "the end entity certificate signature is not valid");
        require(crl.isSignatureValid(verifier), "the CRL signature is not valid");
        require(endEntity.getIssuer().equals(ca.getSubject()) && crl.getIssuer().equals(ca.getSubject()), "issuer names do not match the CA");
        require(crl.getRevokedCertificate(endEntity.getSerialNumber()) == null, "the end entity certificate is revoked");
        System.out.println("verified by Bouncy Castle: " + expected + " (" + algorithm + ", components " + components.get(0).getAlgorithm() + " + "
                + components.get(1).getAlgorithm() + "), CA certificate, end entity certificate and CRL");
    }

    private static Object read(final String file) throws Exception {
        try (PEMParser parser = new PEMParser(new FileReader(file))) {
            return parser.readObject();
        }
    }

    private static void require(final boolean condition, final String message) {
        if (!condition) {
            System.err.println("FAIL: " + message);
            System.exit(1);
        }
    }
}
