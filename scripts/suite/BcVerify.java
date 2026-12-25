// SPDX-License-Identifier: LGPL-2.1-or-later
import java.io.FileReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.security.Security;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/**
 * Verifies what a CA produced with Bouncy Castle only, without any HSM. It is
 * the second, independent verifier next to OpenSSL, and the only one for the
 * algorithms OpenSSL does not know (composite signatures).
 *
 *   chain &lt;root.pem&gt; &lt;sub.pem&gt; &lt;ee.pem&gt; &lt;root.crl&gt; &lt;sub.crl&gt;
 *       Signatures of the three certificates and the two CRLs, issuer names,
 *       and whether the end entity certificate is on the subordinate CRL.
 *       Prints "revoked=true|false".
 *   ocsp &lt;issuer.pem&gt; &lt;ee.pem&gt; &lt;response.der&gt;
 *       Signature of an OCSP response by the issuer key; prints "status=good|revoked|unknown".
 *   samekey &lt;a.pem&gt; &lt;b.pem&gt;
 *       Prints "samekey=true|false" for the public keys of two certificates.
 */
public class BcVerify {

    public static void main(final String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        switch (args[0]) {
        case "chain": chain(args); break;
        case "ocsp": ocsp(args); break;
        case "samekey":
            System.out.println("samekey=" + cert(args[1]).getSubjectPublicKeyInfo().equals(cert(args[2]).getSubjectPublicKeyInfo()));
            break;
        default: throw new IllegalArgumentException("unknown mode " + args[0]);
        }
    }

    private static void chain(final String[] args) throws Exception {
        final X509CertificateHolder root = cert(args[1]);
        final X509CertificateHolder sub = cert(args[2]);
        final X509CertificateHolder endEntity = cert(args[3]);
        final X509CRLHolder rootCrl = crl(args[4]);
        final X509CRLHolder subCrl = crl(args[5]);
        final ContentVerifierProvider byRoot = verifier(root);
        final ContentVerifierProvider bySub = verifier(sub);

        require(root.getIssuer().equals(root.getSubject()), "the root certificate is not self-issued");
        require(sub.getIssuer().equals(root.getSubject()), "the subordinate certificate was not issued by the root");
        require(endEntity.getIssuer().equals(sub.getSubject()), "the end entity certificate was not issued by the subordinate CA");
        require(root.isSignatureValid(byRoot), "the signature of the root certificate is not valid");
        require(sub.isSignatureValid(byRoot), "the signature of the subordinate certificate is not valid");
        require(endEntity.isSignatureValid(bySub), "the signature of the end entity certificate is not valid");
        require(rootCrl.getIssuer().equals(root.getSubject()), "the root CRL has another issuer");
        require(subCrl.getIssuer().equals(sub.getSubject()), "the subordinate CRL has another issuer");
        require(rootCrl.isSignatureValid(byRoot), "the signature of the root CRL is not valid");
        require(subCrl.isSignatureValid(bySub), "the signature of the subordinate CRL is not valid");
        require(rootCrl.getRevokedCertificate(sub.getSerialNumber()) == null, "the subordinate CA certificate is revoked");

        System.out.println("root=" + root.getSignatureAlgorithm().getAlgorithm()
                + " sub=" + sub.getSignatureAlgorithm().getAlgorithm()
                + " endentity=" + endEntity.getSignatureAlgorithm().getAlgorithm()
                + " subcrl=" + subCrl.toASN1Structure().getSignatureAlgorithm().getAlgorithm());
        System.out.println("revoked=" + (subCrl.getRevokedCertificate(endEntity.getSerialNumber()) != null));
        System.out.println("verified by Bouncy Castle");
    }

    private static void ocsp(final String[] args) throws Exception {
        final X509CertificateHolder issuer = cert(args[1]);
        final BigInteger serial = cert(args[2]).getSerialNumber();
        final OCSPResp response = new OCSPResp(Files.readAllBytes(Paths.get(args[3])));
        require(response.getStatus() == OCSPResp.SUCCESSFUL, "the OCSP response status is " + response.getStatus());
        final BasicOCSPResp basic = (BasicOCSPResp) response.getResponseObject();
        require(basic.isSignatureValid(verifier(issuer)), "the signature of the OCSP response is not valid for the issuer key");
        for (final SingleResp single : basic.getResponses()) {
            if (single.getCertID().getSerialNumber().equals(serial)) {
                final CertificateStatus status = single.getCertStatus();
                System.out.println("status=" + (status == CertificateStatus.GOOD ? "good" : status instanceof RevokedStatus ? "revoked" : "unknown"));
                System.out.println("verified by Bouncy Castle");
                return;
            }
        }
        throw new IllegalStateException("FAIL: the OCSP response does not cover the certificate");
    }

    private static ContentVerifierProvider verifier(final X509CertificateHolder certificate) throws Exception {
        final SubjectPublicKeyInfo info = certificate.getSubjectPublicKeyInfo();
        final PublicKey key = new JcaPEMKeyConverter().setProvider("BC").getPublicKey(info);
        return new JcaContentVerifierProviderBuilder().setProvider("BC").build(key);
    }

    private static X509CertificateHolder cert(final String file) throws Exception {
        return (X509CertificateHolder) read(file);
    }

    private static X509CRLHolder crl(final String file) throws Exception {
        return (X509CRLHolder) read(file);
    }

    private static Object read(final String file) throws Exception {
        try (PEMParser parser = new PEMParser(new FileReader(file))) {
            final Object object = parser.readObject();
            if (object == null) {
                throw new IllegalStateException("FAIL: nothing to read in " + file);
            }
            return object;
        }
    }

    private static void require(final boolean condition, final String message) {
        if (!condition) {
            System.err.println("FAIL: " + message);
            System.exit(1);
        }
    }
}
