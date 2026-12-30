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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jcajce.CompositePublicKey;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.cesecore.keys.token.CryptoTokenCompositeWrapper;
import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.pkcs11.jacknji11.CKA;
import org.pkcs11.jacknji11.CKO;
import org.pkcs11.jacknji11.CKR;
import org.pkcs11.jacknji11.CKRException;
import org.pkcs11.jacknji11.CryptokiE;

import org.pkcs11.jacknji11.CKM;

import com.keyfactor.util.crypto.algorithm.AlgorithmTools;
import com.keyfactor.util.keys.token.BaseCryptoToken;
import com.keyfactor.util.keys.token.CryptoToken;
import com.keyfactor.util.keys.token.CryptoTokenAuthenticationFailedException;
import com.keyfactor.util.keys.token.CryptoTokenOfflineException;
import com.keyfactor.util.keys.token.pkcs11.NoSuchSlotException;
import com.keyfactor.util.keys.token.pkcs11.Pkcs11SlotLabelType;

/**
 * Exercises {@link Pkcs11V32CryptoToken} against a throwaway software HSM
 * token that implements the PKCS#11 3.2 ML-DSA and SLH-DSA mechanisms.
 *
 * The test creates its own token store under the build directory and uses
 * random PINs that are handed to the tools through the environment only. It
 * is skipped when no suitable library is available, unless the system
 * property require.hsm is true, in which case that is a failure.
 */
public class Pkcs11V32CryptoTokenHsmTest {

    private static final String TOKEN_LABEL = "ce-hsm-bridge-pqc-test";
    private static final String[] LIBRARY_CANDIDATES = {
            "/usr/lib64/pkcs11/libsofthsm2.so",
            "/usr/lib64/softhsm/libsofthsm2.so",
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/local/lib/softhsm/libsofthsm2.so",
            "/opt/homebrew/lib/softhsm/libsofthsm2.so",
    };
    private static final String[] PARAMETER_SETS = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
    private static final int[] PUBLIC_KEY_BYTES = { 1312, 1952, 2592 };
    private static final int[] SIGNATURE_BYTES = { 2420, 3309, 4627 };

    private static String library;
    private static char[] userPin;
    private static Pkcs11V32CryptoToken token;

    @BeforeClass
    public static void setUpToken() throws Exception {
        final boolean required = Boolean.getBoolean("require.hsm");
        library = findLibrary();
        final String softhsmDir = System.getProperty("softhsm.dir");
        final String softhsmConf = System.getenv("SOFTHSM2_CONF");
        skipOrFail(required, library != null, "No PKCS#11 library found; set -Ppkcs11Library");
        skipOrFail(required, softhsmDir != null && softhsmConf != null, "softhsm.dir / SOFTHSM2_CONF not set; run through Gradle");

        final Path tokenDir = Path.of(softhsmDir, "tokens");
        deleteRecursively(Path.of(softhsmDir).toFile());
        Files.createDirectories(tokenDir);
        Files.writeString(Path.of(softhsmConf),
                "directories.tokendir = " + tokenDir + "\nobjectstore.backend = file\nlog.level = ERROR\n",
                StandardCharsets.UTF_8);

        userPin = randomPin();
        final char[] soPin = randomPin();
        // PINs are handed to pkcs11-tool through its environment, never as arguments.
        final Map<String, String> pins = Map.of("TEST_SO_PIN", new String(soPin), "TEST_USER_PIN", new String(userPin));
        skipOrFail(required, run(pins, "pkcs11-tool", "--module", library, "--show-info") == 0, "pkcs11-tool is not available");
        assertEquals("token initialisation failed", 0, run(pins, "pkcs11-tool", "--module", library,
                "--init-token", "--slot-index", "0", "--label", TOKEN_LABEL, "--so-pin", "env:TEST_SO_PIN"));
        assertEquals("user PIN initialisation failed", 0, run(pins, "pkcs11-tool", "--module", library,
                "--token-label", TOKEN_LABEL, "--init-pin", "--login", "--login-type", "so",
                "--so-pin", "env:TEST_SO_PIN", "--pin", "env:TEST_USER_PIN"));

        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        final P11Module module = P11Module.get(library);
        final Long slot = module.findSlot(Pkcs11SlotLabelType.SLOT_LABEL, TOKEN_LABEL);
        assertNotNull("the new token must be found by its label", slot);
        boolean mlDsa = false;
        boolean slhDsa = false;
        for (final long mechanism : module.api().GetMechanismList(slot)) {
            mlDsa |= mechanism == Ck.CKM_ML_DSA;
            slhDsa |= mechanism == Ck.CKM_SLH_DSA;
        }
        skipOrFail(required, mlDsa && slhDsa, "The PKCS#11 library " + library + " does not offer CKM_ML_DSA and CKM_SLH_DSA");

        token = newToken(null);
    }

    @AfterClass
    public static void tearDownToken() {
        if (token != null) {
            token.deactivate();
        }
    }

    @Before
    public void activate() throws Exception {
        if (token.getTokenStatus() != CryptoToken.STATUS_ACTIVE) {
            token.activate(userPin);
        }
    }

    /**
     * A library may export nothing but C_GetFunctionList. SoftHSM2 exports everything, so the
     * function table is tried on it directly: it must give the same answers as the calls by name.
     */
    @Test
    public void functionTableGivesTheSameAnswersAsCallsByName() throws Exception {
        final org.pkcs11.jacknji11.Cryptoki byTable = new org.pkcs11.jacknji11.Cryptoki(
                new org.pkcs11.jacknji11.jna.JNA(FunctionListBinding.load(library)));
        final org.pkcs11.jacknji11.Cryptoki byName = new org.pkcs11.jacknji11.Cryptoki(new org.pkcs11.jacknji11.jna.JNA(library));
        assertTrue(FunctionListBinding.exportsFunctions(com.sun.jna.NativeLibrary.getInstance(library)));

        // The binding alone must keep the library loaded, garbage collections included.
        System.gc();
        System.runFinalization();
        Thread.sleep(200);
        System.gc();
        final long initialized = byTable.Initialize(new org.pkcs11.jacknji11.CK_C_INITIALIZE_ARGS(null, null, null, null,
                org.pkcs11.jacknji11.CK_C_INITIALIZE_ARGS.CKF_OS_LOCKING_OK));
        assertTrue(initialized == org.pkcs11.jacknji11.CKR.OK || initialized == org.pkcs11.jacknji11.CKR.CRYPTOKI_ALREADY_INITIALIZED);

        final org.pkcs11.jacknji11.CK_INFO infoByTable = new org.pkcs11.jacknji11.CK_INFO();
        final org.pkcs11.jacknji11.CK_INFO infoByName = new org.pkcs11.jacknji11.CK_INFO();
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.GetInfo(infoByTable));
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byName.GetInfo(infoByName));
        assertEquals(infoByName.toString(), infoByTable.toString());

        final org.pkcs11.jacknji11.LongRef countByTable = new org.pkcs11.jacknji11.LongRef();
        final org.pkcs11.jacknji11.LongRef countByName = new org.pkcs11.jacknji11.LongRef();
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.GetSlotList(true, null, countByTable));
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byName.GetSlotList(true, null, countByName));
        assertTrue(countByTable.value() > 0);
        assertEquals(countByName.value(), countByTable.value());
        final long[] slots = new long[(int) countByTable.value()];
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.GetSlotList(true, slots, countByTable));

        // A session, random bytes and a digest: handles, buffers and lengths cross the table correctly.
        final org.pkcs11.jacknji11.LongRef session = new org.pkcs11.jacknji11.LongRef();
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.OpenSession(slots[0], org.pkcs11.jacknji11.CK_SESSION_INFO.CKF_SERIAL_SESSION, null, null, session));
        final byte[] random = new byte[32];
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.GenerateRandom(session.value(), random));
        assertFalse(java.util.Arrays.equals(new byte[32], random));
        final byte[] digest = new byte[32];
        final org.pkcs11.jacknji11.LongRef digestLength = new org.pkcs11.jacknji11.LongRef(32);
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.DigestInit(session.value(), new org.pkcs11.jacknji11.CKM(org.pkcs11.jacknji11.CKM.SHA256)));
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.Digest(session.value(), random, digest, digestLength));
        assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest(random), digest);
        assertEquals(org.pkcs11.jacknji11.CKR.OK, byTable.CloseSession(session.value()));
    }

    @Test
    public void wrongPinIsRejectedAndLeavesTheTokenOffline() throws Exception {
        token.deactivate();
        assertEquals(CryptoToken.STATUS_OFFLINE, token.getTokenStatus());
        try {
            token.activate("definitely-wrong".toCharArray());
            fail("activation with a wrong PIN must fail");
        } catch (CryptoTokenAuthenticationFailedException expected) {
            assertEquals(CryptoToken.STATUS_OFFLINE, token.getTokenStatus());
        }
        try {
            token.getAliases();
            fail("an offline token must not list keys");
        } catch (CryptoTokenOfflineException expected) {
            // expected
        }
        token.activate(userPin);
        assertEquals(CryptoToken.STATUS_ACTIVE, token.getTokenStatus());
        assertTrue(token.getSignProviderName().startsWith(P11Provider.NAME_PREFIX));
        assertTrue("the provider name must identify the slot", token.getSignProviderName().endsWith("-slot" + token.connectionForTest().slotId()));
        assertNotNull("the provider must be installed", Security.getProvider(token.getSignProviderName()));
    }

    @Test
    public void generateSignAndVerifyAllParameterSets() throws Exception {
        for (int i = 0; i < PARAMETER_SETS.length; i++) {
            final String algorithm = PARAMETER_SETS[i];
            final String alias = "gen-" + algorithm;
            token.deleteEntry(alias);
            assertFalse(token.isAliasUsed(alias));
            token.generateKeyPair(algorithm, alias);
            assertTrue(token.isAliasUsed(alias));
            assertTrue(token.doesPrivateKeyExist(alias));
            assertTrue(token.getAliases().contains(alias));

            final PublicKey publicKey = token.getPublicKey(alias);
            assertEquals(algorithm, publicKey.getAlgorithm());
            assertEquals("X.509", publicKey.getFormat());
            // SubjectPublicKeyInfo is the raw key plus a short fixed header.
            assertTrue(publicKey.getEncoded().length > PUBLIC_KEY_BYTES[i] && publicKey.getEncoded().length < PUBLIC_KEY_BYTES[i] + 32);

            final PrivateKey privateKey = token.getPrivateKey(alias);
            assertEquals(algorithm, privateKey.getAlgorithm());
            assertNull("the private key must not be exposed", privateKey.getEncoded());
            assertNull(privateKey.getFormat());

            final byte[] message = ("message for " + algorithm).getBytes(StandardCharsets.UTF_8);
            // Both the exact name and the generic one are used by callers.
            for (final String requested : new String[] { algorithm, "ML-DSA" }) {
                final Signature signer = Signature.getInstance(requested, token.getSignProviderName());
                signer.initSign(privateKey);
                signer.update(message, 0, 5);
                signer.update(message, 5, message.length - 5);
                final byte[] signature = signer.sign();
                assertEquals(SIGNATURE_BYTES[i], signature.length);
                assertTrue("Bouncy Castle must verify the HSM signature", verifyWithBc(algorithm, publicKey, message, signature));
                signature[10] ^= 0x01;
                assertFalse("a modified signature must not verify", verifyWithBc(algorithm, publicKey, message, signature));
            }

            // The provider also verifies, by delegating to Bouncy Castle.
            final Signature signer = Signature.getInstance(algorithm, token.getSignProviderName());
            signer.initSign(privateKey);
            signer.update(message);
            final byte[] signature = signer.sign();
            final Signature verifier = Signature.getInstance(algorithm, token.getSignProviderName());
            verifier.initVerify(publicKey);
            verifier.update(message);
            assertTrue(verifier.verify(signature));

            token.testKeyPair(alias);
            token.deleteEntry(alias);
            assertFalse(token.isAliasUsed(alias));
            assertFalse(token.getAliases().contains(alias));
        }
    }

    @Test
    public void slhDsaGenerateSignAndVerifyAllParameterSets() throws Exception {
        // Public key and signature sizes in bytes, from FIPS 205 table 2.
        final Object[][] sets = {
                { "SLH-DSA-SHA2-128S", 32, 7856 }, { "SLH-DSA-SHAKE-128S", 32, 7856 },
                { "SLH-DSA-SHA2-128F", 32, 17088 }, { "SLH-DSA-SHAKE-128F", 32, 17088 },
                { "SLH-DSA-SHA2-192S", 48, 16224 }, { "SLH-DSA-SHAKE-192S", 48, 16224 },
                { "SLH-DSA-SHA2-192F", 48, 35664 }, { "SLH-DSA-SHAKE-192F", 48, 35664 },
                { "SLH-DSA-SHA2-256S", 64, 29792 }, { "SLH-DSA-SHAKE-256S", 64, 29792 },
                { "SLH-DSA-SHA2-256F", 64, 49856 }, { "SLH-DSA-SHAKE-256F", 64, 49856 },
        };
        for (final Object[] set : sets) {
            final String algorithm = (String) set[0];
            final int publicKeyBytes = (Integer) set[1];
            final String alias = "gen-" + algorithm;
            token.deleteEntry(alias);
            token.generateKeyPair(algorithm, alias);
            assertTrue(token.getAliases().contains(alias));

            final PublicKey publicKey = token.getPublicKey(alias);
            assertEquals(algorithm, publicKey.getAlgorithm());
            assertTrue(publicKey.getEncoded().length > publicKeyBytes && publicKey.getEncoded().length < publicKeyBytes + 32);
            final PrivateKey privateKey = token.getPrivateKey(alias);
            assertEquals(algorithm, privateKey.getAlgorithm());
            assertNull("the private key must not be exposed", privateKey.getEncoded());

            final byte[] message = ("message for " + algorithm).getBytes(StandardCharsets.UTF_8);
            for (final String requested : new String[] { algorithm, "SLH-DSA" }) {
                final Signature signer = Signature.getInstance(requested, token.getSignProviderName());
                signer.initSign(privateKey);
                signer.update(message);
                final byte[] signature = signer.sign();
                assertEquals(algorithm, ((Integer) set[2]).intValue(), signature.length);
                assertTrue("Bouncy Castle must verify the HSM signature for " + algorithm, verifyWithBc(algorithm, publicKey, message, signature));
                signature[10] ^= 0x01;
                assertFalse("a modified signature must not verify", verifyWithBc(algorithm, publicKey, message, signature));
            }
            token.testKeyPair(alias);
            token.deleteEntry(alias);
            assertFalse(token.isAliasUsed(alias));
        }
    }

    @Test
    public void keyAndSignatureAlgorithmMustAgree() throws Exception {
        token.deleteEntry("agree-ml");
        token.deleteEntry("agree-slh");
        token.generateKeyPair("ML-DSA-44", "agree-ml");
        token.generateKeyPair("SLH-DSA-SHA2-128F", "agree-slh");
        final String[][] refused = {
                { "agree-ml", "SLH-DSA" }, { "agree-ml", "SLH-DSA-SHA2-128F" }, { "agree-ml", "ML-DSA-65" },
                { "agree-slh", "ML-DSA" }, { "agree-slh", "ML-DSA-44" }, { "agree-slh", "SLH-DSA-SHAKE-128F" },
        };
        for (final String[] pair : refused) {
            try {
                Signature.getInstance(pair[1], token.getSignProviderName()).initSign(token.getPrivateKey(pair[0]));
                fail("key " + pair[0] + " must not sign as " + pair[1]);
            } catch (InvalidKeyException expected) {
                // expected
            }
        }
        token.deleteEntry("agree-ml");
        token.deleteEntry("agree-slh");
    }

    @Test
    public void rsaGenerateSignAndVerify() throws Exception {
        final String alias = "gen-rsa";
        for (final String keySpec : new String[] { "RSA2048", "3072" }) {
            token.deleteEntry(alias);
            token.generateKeyPair(keySpec, alias);
            final PublicKey publicKey = token.getPublicKey(alias);
            assertEquals("RSA", publicKey.getAlgorithm());
            assertEquals(Integer.parseInt(keySpec.replace("RSA", "")), ((RSAPublicKey) publicKey).getModulus().bitLength());
            assertEquals(BigInteger.valueOf(65537), ((RSAPublicKey) publicKey).getPublicExponent());
            final PrivateKey privateKey = token.getPrivateKey(alias);
            assertEquals("RSA", privateKey.getAlgorithm());
            assertNull("the private key must not be exposed", privateKey.getEncoded());
            for (final String algorithm : new String[] { "SHA256WithRSA", "SHA384WithRSA", "SHA512WithRSA", "SHA3-256withRSA", "SHA3-384withRSA",
                    "SHA3-512withRSA", "SHA256withRSAandMGF1", "SHA384withRSAandMGF1", "SHA512withRSAandMGF1" }) {
                signAndVerify(algorithm, alias, ((RSAPublicKey) publicKey).getModulus().bitLength() / 8);
            }
            token.testKeyPair(alias);
        }
        token.deleteEntry(alias);
    }

    @Test
    public void ecdsaGenerateSignAndVerify() throws Exception {
        final String alias = "gen-ec";
        final String[][] curves = { { "secp256r1", "256" }, { "prime256v1", "256" }, { "P-384", "384" }, { "secp521r1", "521" }, { "brainpoolP256r1", "256" } };
        for (final String[] curve : curves) {
            token.deleteEntry(alias);
            token.generateKeyPair(curve[0], alias);
            final PublicKey publicKey = token.getPublicKey(alias);
            assertEquals(curve[0], Integer.parseInt(curve[1]), ((ECPublicKey) publicKey).getParams().getCurve().getField().getFieldSize());
            assertEquals("EC", token.getPrivateKey(alias).getAlgorithm());
            assertNull("the private key must not be exposed", token.getPrivateKey(alias).getEncoded());
            for (final String algorithm : new String[] { "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA", "SHA3-256withECDSA",
                    "SHA3-384withECDSA", "SHA3-512withECDSA" }) {
                signAndVerify(algorithm, alias, -1);
            }
            token.testKeyPair(alias);
        }
        token.deleteEntry(alias);
    }

    @Test
    public void ed25519GenerateSignAndVerify() throws Exception {
        final String alias = "gen-ed25519";
        token.deleteEntry(alias);
        token.generateKeyPair("Ed25519", alias);
        assertEquals("Ed25519", token.getPublicKey(alias).getAlgorithm());
        assertEquals("Ed25519", token.getPrivateKey(alias).getAlgorithm());
        assertNull("the private key must not be exposed", token.getPrivateKey(alias).getEncoded());
        signAndVerify("Ed25519", alias, 64);
        token.testKeyPair(alias);
        token.deleteEntry(alias);
    }

    @Test
    public void rsaPssParametersMustBeTheOnesOffered() throws Exception {
        final String alias = "pss";
        token.deleteEntry(alias);
        token.generateKeyPair("RSA2048", alias);
        // What the CA software does: build a certificate signer by algorithm name on the crypto token's provider.
        final ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withRSAandMGF1").setProvider(token.getSignProviderName())
                .build(token.getPrivateKey(alias));
        contentSigner.getOutputStream().write(new byte[] { 1, 2, 3 });
        assertEquals(256, contentSigner.getSignature().length);
        assertEquals(32, MessageDigest.getInstance("SHA256", token.getSignProviderName()).digest(new byte[0]).length);
        final Signature signer = Signature.getInstance("SHA256withRSAandMGF1", token.getSignProviderName());
        signer.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        for (final PSSParameterSpec other : new PSSParameterSpec[] { new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 20, 1),
                new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, 32, 1), new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1) }) {
            try {
                signer.setParameter(other);
                fail("RSA-PSS parameters other than the offered ones must be refused");
            } catch (InvalidAlgorithmParameterException expected) {
                // expected
            }
        }
        token.deleteEntry(alias);
    }

    @Test
    public void classicKeyAndSignatureAlgorithmMustAgree() throws Exception {
        final String[][] keys = { { "agree-rsa", "RSA2048" }, { "agree-ec", "secp256r1" }, { "agree-ed", "Ed25519" }, { "agree-pqc", "ML-DSA-44" } };
        for (final String[] key : keys) {
            token.deleteEntry(key[0]);
            token.generateKeyPair(key[1], key[0]);
        }
        final String[][] refused = {
                { "agree-rsa", "SHA256withECDSA" }, { "agree-rsa", "Ed25519" }, { "agree-rsa", "ML-DSA-44" },
                { "agree-ec", "SHA256WithRSA" }, { "agree-ec", "SHA256withRSAandMGF1" }, { "agree-ec", "Ed25519" }, { "agree-ec", "ML-DSA" },
                { "agree-ed", "SHA256withECDSA" }, { "agree-ed", "SHA256WithRSA" },
                { "agree-pqc", "SHA256WithRSA" }, { "agree-pqc", "SHA256withECDSA" }, { "agree-pqc", "Ed25519" },
        };
        for (final String[] pair : refused) {
            try {
                Signature.getInstance(pair[1], token.getSignProviderName()).initSign(token.getPrivateKey(pair[0]));
                fail("key " + pair[0] + " must not sign as " + pair[1]);
            } catch (InvalidKeyException expected) {
                // expected
            }
        }
        for (final String[] key : keys) {
            token.deleteEntry(key[0]);
        }
    }

    /**
     * Keys written by the JDK's PKCS#11 key store, as the classic PKCS#11
     * crypto token does: a private key and a certificate, no public key object.
     */
    @Test
    public void keysWrittenByTheJdkKeyStoreAreUsable() throws Exception {
        final long slot = token.connectionForTest().slotId();
        final Provider sun = Security.getProvider("SunPKCS11").configure("--name=legacy\nlibrary=" + library + "\nslot=" + slot + "\n");
        final KeyStore keyStore = KeyStore.getInstance("PKCS11", sun);
        keyStore.load(null, userPin);
        final String[][] keys = { { "legacy rsa", "RSA", "SHA256withRSA" }, { "legacy-ec", "EC", "SHA256withECDSA" } };
        for (final String[] key : keys) {
            final String alias = key[0];
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias);
            }
            final KeyPairGenerator generator = KeyPairGenerator.getInstance(key[1], sun);
            if ("RSA".equals(key[1])) {
                generator.initialize(2048);
            } else {
                generator.initialize(new ECGenParameterSpec("secp384r1"));
            }
            final KeyPair pair = generator.generateKeyPair();
            final X500Name name = new X500Name("CN=" + alias);
            final X509CertificateHolder holder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(), new Date(System.currentTimeMillis() + 86_400_000L),
                    name, pair.getPublic()).build(new JcaContentSignerBuilder(key[2]).setProvider(sun).build(pair.getPrivate()));
            final Certificate certificate = CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(holder.getEncoded()));
            keyStore.setKeyEntry(alias, pair.getPrivate(), null, new Certificate[] { certificate });

            assertTrue("the crypto token must list the key under its key store alias", token.getAliases().contains(alias));
            assertTrue(token.isAliasUsed(alias));
            assertArrayEquals(pair.getPublic().getEncoded(), token.getPublicKey(alias).getEncoded());
            assertNull(token.getPrivateKey(alias).getEncoded());
            signAndVerify(key[2], alias, -1);
            token.testKeyPair(alias);

            final long before = countObjects();
            token.deleteEntry(alias);
            assertFalse(token.isAliasUsed(alias));
            assertEquals("the private key and its certificate must both be removed", before - 2, countObjects());
        }
    }

    @Test
    public void mlDsaContextStringReachesTheHsm() throws Exception {
        final String alias = "context";
        token.deleteEntry(alias);
        token.generateKeyPair("ML-DSA-65", alias);
        final byte[] message = "message signed under a context".getBytes(StandardCharsets.UTF_8);
        final ContextParameterSpec context = new ContextParameterSpec("ce-hsm-bridge test context".getBytes(StandardCharsets.UTF_8));
        final Signature signer = Signature.getInstance("ML-DSA-65", token.getSignProviderName());
        signer.initSign(token.getPrivateKey(alias));
        signer.setParameter(context);
        signer.update(message);
        final byte[] signature = signer.sign();

        final Signature verifier = Signature.getInstance("ML-DSA-65", BouncyCastleProvider.PROVIDER_NAME);
        verifier.initVerify(token.getPublicKey(alias));
        verifier.setParameter(context);
        verifier.update(message);
        assertTrue("Bouncy Castle must verify under the same context", verifier.verify(signature));
        assertFalse("the signature must not verify under the empty context", verifyWithBc("ML-DSA-65", token.getPublicKey(alias), message, signature));
        verifier.initVerify(token.getPublicKey(alias));
        verifier.setParameter(new ContextParameterSpec(new byte[] { 1 }));
        verifier.update(message);
        assertFalse("the signature must not verify under another context", verifier.verify(signature));

        // A new signing operation starts without a context again.
        signer.initSign(token.getPrivateKey(alias));
        signer.update(message);
        assertTrue(verifyWithBc("ML-DSA-65", token.getPublicKey(alias), message, signer.sign()));
        try {
            signer.setParameter(new ContextParameterSpec(new byte[256]));
            fail("a context string longer than 255 bytes must be refused");
        } catch (InvalidAlgorithmParameterException expected) {
            // expected
        }
        token.deleteEntry(alias);
    }

    /**
     * Composite keys as the CA software handles them: its wrapper around the
     * crypto token generates the two component keys, and signs by asking the
     * crypto token's provider for the composite algorithm.
     */
    @Test
    public void compositeSignaturesWithBothComponentsInTheHsm() throws Exception {
        final CryptoToken wrapper = new CryptoTokenCompositeWrapper(token);
        final List<String> notComposite = new ArrayList<>();
        for (final String algorithm : P11Provider.COMPOSITE_ALGORITHMS) {
            if (!AlgorithmTools.isComposite(algorithm)) {
                notComposite.add(algorithm);
                continue;
            }
            final String base = "c-" + algorithm;
            final String alias = base + "-COMPOSITE";
            for (final String existing : token.getAliases()) {
                if (existing.startsWith(base)) {
                    token.deleteEntry(existing);
                }
            }
            wrapper.generateKeyPair(algorithm, alias);
            assertEquals(algorithm + ": two component keys must be in the HSM", 2, token.getAliases().stream().filter(a -> a.startsWith(base)).count());
            final PublicKey publicKey = wrapper.getPublicKey(alias);
            final PrivateKey privateKey = wrapper.getPrivateKey(alias);
            assertTrue(publicKey instanceof CompositePublicKey);
            for (final PrivateKey component : ((CompositePrivateKey) privateKey).getPrivateKeys()) {
                assertTrue(algorithm + ": every component must be a reference to an HSM key", component instanceof P11PrivateKey);
                assertNull(component.getEncoded());
            }

            final byte[] message = ("message for " + algorithm).getBytes(StandardCharsets.UTF_8);
            final Signature signer = Signature.getInstance(algorithm, wrapper.getSignProviderName());
            signer.initSign(privateKey);
            signer.update(message);
            final byte[] signature = signer.sign();
            assertTrue("Bouncy Castle must verify the composite signature " + algorithm, verifyWithBc(algorithm, publicKey, message, signature));
            // Each half is checked on its own: flip a bit at the start (ML-DSA part) and at the end (classic part).
            for (final int position : new int[] { 10, signature.length - 3 }) {
                final byte[] modified = signature.clone();
                modified[position] ^= 0x01;
                assertFalse(algorithm + ": a signature modified at byte " + position + " must not verify", verifyWithBc(algorithm, publicKey, message, modified));
            }
            // What the CA software does to sign a certificate.
            final ContentSigner contentSigner = new JcaContentSignerBuilder(algorithm).setProvider(wrapper.getSignProviderName()).build(privateKey);
            contentSigner.getOutputStream().write(message);
            assertTrue(verifyWithBc(algorithm, publicKey, message, contentSigner.getSignature()));
            wrapper.testKeyPair(alias);

            wrapper.deleteEntry(alias);
            assertEquals(algorithm + ": deleting the composite key must remove both components", 0,
                    token.getAliases().stream().filter(a -> a.startsWith(base)).count());
        }
        assertEquals("composite algorithms of the provider that the CA software does not treat as composite", List.of(), notComposite);
    }

    @Test
    public void genericRsaPssTakesItsDigestFromTheParameters() throws Exception {
        final String alias = "pss-generic";
        token.deleteEntry(alias);
        token.generateKeyPair("RSA2048", alias);
        final byte[] message = "message for RSASSA-PSS".getBytes(StandardCharsets.UTF_8);
        for (final PSSParameterSpec spec : new PSSParameterSpec[] { new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1),
                new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1), new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1) }) {
            final Signature signer = Signature.getInstance("RSASSA-PSS", token.getSignProviderName());
            signer.initSign(token.getPrivateKey(alias));
            signer.setParameter(spec);
            signer.update(message);
            final byte[] signature = signer.sign();
            final Signature verifier = Signature.getInstance("RSASSA-PSS", BouncyCastleProvider.PROVIDER_NAME);
            verifier.initVerify(token.getPublicKey(alias));
            verifier.setParameter(spec);
            verifier.update(message);
            assertTrue(spec.getDigestAlgorithm(), verifier.verify(signature));
        }
        final Signature signer = Signature.getInstance("RSASSA-PSS", token.getSignProviderName());
        signer.initSign(token.getPrivateKey(alias));
        try {
            signer.update(message);
            fail("RSASSA-PSS must not accept data before its parameters");
        } catch (SignatureException expected) {
            // expected
        }
        try {
            signer.setParameter(new PSSParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, 20, 1));
            fail("RSASSA-PSS with SHA-1 must be refused");
        } catch (InvalidAlgorithmParameterException expected) {
            // expected
        }
        token.deleteEntry(alias);
    }

    @Test
    public void privateKeyObjectIsLockedInTheHsm() throws Exception {
        final String alias = "locked";
        token.deleteEntry(alias);
        token.generateKeyPair("ML-DSA-65", alias);
        final TokenConnection connection = token.connectionForTest();
        final CryptokiE api = P11Module.get(library).api();
        // The login belongs to the application, so a new session sees the private objects.
        final long session = api.OpenSession(connection.slotId());
        try {
            final long[] found = api.FindObjects(session, new CKA(CKA.CLASS, CKO.PRIVATE_KEY),
                    new CKA(CKA.ID, alias.getBytes(StandardCharsets.UTF_8)));
            assertEquals(1, found.length);
            assertEquals(Boolean.TRUE, api.GetAttributeValue(session, found[0], CKA.SENSITIVE).getValueBool());
            assertEquals(Boolean.TRUE, api.GetAttributeValue(session, found[0], CKA.ALWAYS_SENSITIVE).getValueBool());
            assertEquals(Boolean.FALSE, api.GetAttributeValue(session, found[0], CKA.EXTRACTABLE).getValueBool());
            assertEquals(Boolean.TRUE, api.GetAttributeValue(session, found[0], CKA.NEVER_EXTRACTABLE).getValueBool());
            assertEquals(Boolean.TRUE, api.GetAttributeValue(session, found[0], CKA.SIGN).getValueBool());
            assertEquals(Boolean.FALSE, api.GetAttributeValue(session, found[0], CKA.DECRYPT).getValueBool());
            assertEquals(Boolean.FALSE, api.GetAttributeValue(session, found[0], CKA.UNWRAP).getValueBool());
            assertEquals(Boolean.FALSE, api.GetAttributeValue(session, found[0], CKA.DERIVE).getValueBool());
            assertEquals(alias, api.GetAttributeValue(session, found[0], CKA.LABEL).getValueStr());
            try {
                final CKA value = api.GetAttributeValue(session, found[0], CKA.VALUE);
                assertNull("the HSM must not reveal the private key", value.getValue());
            } catch (CKRException e) {
                assertEquals(CKR.ATTRIBUTE_SENSITIVE, e.getCKR());
            }
        } finally {
            api.CloseSession(session);
        }
        token.deleteEntry(alias);
    }

    @Test
    public void invalidRequestsAreRefused() throws Exception {
        final String alias = "refusals";
        token.deleteEntry(alias);
        token.generateKeyPair("ML-DSA-44", alias);
        try {
            token.generateKeyPair("ML-DSA-44", alias);
            fail("an alias must not be reused");
        } catch (InvalidAlgorithmParameterException expected) {
            // expected
        }
        for (final String unsupported : new String[] { "RSA1024", "1024", "RSA16384", "DSA2048", "Ed448", "X25519", "no-such-curve", "ML-DSA-99", "" }) {
            try {
                token.generateKeyPair(unsupported, "never-created");
                fail("key specification '" + unsupported + "' must be refused");
            } catch (InvalidAlgorithmParameterException expected) {
                // expected
            }
        }
        assertFalse(token.isAliasUsed("never-created"));
        try {
            token.getPrivateKey("no-such-key");
            fail("an unknown alias must be reported");
        } catch (CryptoTokenOfflineException expected) {
            // expected
        }
        try {
            token.getPublicKey("no-such-key");
            fail("an unknown alias must be reported");
        } catch (CryptoTokenOfflineException expected) {
            // expected
        }
        final Signature mismatch = Signature.getInstance("ML-DSA-87", token.getSignProviderName());
        try {
            mismatch.initSign(token.getPrivateKey(alias));
            fail("an ML-DSA-44 key must not sign as ML-DSA-87");
        } catch (InvalidKeyException expected) {
            // expected
        }
        token.deleteEntry(alias);
        token.deleteEntry(alias); // deleting a missing key is not an error
    }

    @Test
    public void largeMessageIsSignedInOneCall() throws Exception {
        final String alias = "large";
        token.deleteEntry(alias);
        token.generateKeyPair("ML-DSA-65", alias);
        final byte[] message = new byte[4 * 1024 * 1024];
        new SecureRandom().nextBytes(message);
        final Signature signer = Signature.getInstance("ML-DSA-65", token.getSignProviderName());
        signer.initSign(token.getPrivateKey(alias));
        signer.update(message);
        assertTrue(verifyWithBc("ML-DSA-65", token.getPublicKey(alias), message, signer.sign()));
        token.deleteEntry(alias);
    }

    @Test
    public void signaturesFromManyThreads() throws Exception {
        final String alias = "threads";
        token.deleteEntry(alias);
        token.generateKeyPair("ML-DSA-44", alias);
        final PrivateKey privateKey = token.getPrivateKey(alias);
        final PublicKey publicKey = token.getPublicKey(alias);
        final int threads = 12;
        final int perThread = 25;
        final ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            final List<Future<Integer>> results = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final int thread = t;
                results.add(pool.submit((Callable<Integer>) () -> {
                    int verified = 0;
                    for (int n = 0; n < perThread; n++) {
                        final byte[] message = ("thread " + thread + " message " + n).getBytes(StandardCharsets.UTF_8);
                        final Signature signer = Signature.getInstance("ML-DSA-44", token.getSignProviderName());
                        signer.initSign(privateKey);
                        signer.update(message);
                        if (verifyWithBc("ML-DSA-44", publicKey, message, signer.sign())) {
                            verified++;
                        }
                    }
                    return verified;
                }));
            }
            int total = 0;
            for (final Future<Integer> result : results) {
                total += result.get(120, TimeUnit.SECONDS);
            }
            assertEquals(threads * perThread, total);
        } finally {
            pool.shutdownNow();
        }
        token.deleteEntry(alias);
    }

    @Test
    public void lostSessionWithoutAutoActivationTakesTheTokenOffline() throws Exception {
        final String alias = "lost-manual";
        token.deleteEntry(alias);
        token.generateKeyPair("ML-DSA-44", alias);
        final PrivateKey privateKey = token.getPrivateKey(alias);
        token.connectionForTest().closeAllSessionsForTest();
        final Signature signer = Signature.getInstance("ML-DSA-44", token.getSignProviderName());
        signer.initSign(privateKey);
        signer.update(new byte[] { 1, 2, 3 });
        try {
            signer.sign();
            fail("signing must fail once the HSM sessions are gone and no PIN is stored");
        } catch (SignatureException expected) {
            // expected
        }
        assertEquals(CryptoToken.STATUS_OFFLINE, token.getTokenStatus());
        token.activate(userPin);
        // The key reference obtained before the loss is still usable after a new login.
        signer.initSign(privateKey);
        signer.update(new byte[] { 1, 2, 3 });
        assertTrue(verifyWithBc("ML-DSA-44", token.getPublicKey(alias), new byte[] { 1, 2, 3 }, signer.sign()));
        token.deleteEntry(alias);
    }

    @Test
    public void lostSessionWithAutoActivationIsRepaired() throws Exception {
        final Pkcs11V32CryptoToken auto = newToken(userPin);
        assertEquals("a token with an auto-activation PIN activates itself", CryptoToken.STATUS_ACTIVE, auto.getTokenStatus());
        final String alias = "lost-auto";
        auto.deleteEntry(alias);
        auto.generateKeyPair("ML-DSA-44", alias);
        final PrivateKey privateKey = auto.getPrivateKey(alias);
        auto.connectionForTest().closeAllSessionsForTest();
        final byte[] message = { 4, 5, 6 };
        final Signature signer = Signature.getInstance("ML-DSA-44", token.getSignProviderName());
        signer.initSign(privateKey);
        signer.update(message);
        assertTrue("signing must log in again and succeed", verifyWithBc("ML-DSA-44", auto.getPublicKey(alias), message, signer.sign()));
        auto.deleteEntry(alias);
    }

    /** After a restart of a network HSM its library may ask to be initialised again (CKR_CRYPTOKI_NOT_INITIALIZED). */
    @Test
    public void libraryThatLostItsStateIsInitialisedAgain() throws Exception {
        final Pkcs11V32CryptoToken auto = newToken(userPin);
        final String alias = "lost-library";
        auto.deleteEntry(alias);
        auto.generateKeyPair("ML-DSA-44", alias);
        final PrivateKey privateKey = auto.getPrivateKey(alias);
        final PublicKey publicKey = auto.getPublicKey(alias);
        final ExecutorService threads = Executors.newFixedThreadPool(8);
        try {
            for (int round = 0; round < 3; round++) {
                auto.connectionForTest().finalizeLibraryForTest();
                // Several threads notice it at the same time: one of them initialises, all of them sign.
                final List<Future<Boolean>> signed = new ArrayList<>();
                for (int n = 0; n < 24; n++) {
                    final byte[] message = { (byte) round, (byte) n };
                    signed.add(threads.submit(() -> {
                        final Signature signer = Signature.getInstance("ML-DSA-44", auto.getSignProviderName());
                        signer.initSign(privateKey);
                        signer.update(message);
                        return verifyWithBc("ML-DSA-44", publicKey, message, signer.sign());
                    }));
                }
                for (final Future<Boolean> one : signed) {
                    assertTrue("the signature must verify", one.get());
                }
            }
        } finally {
            threads.shutdownNow();
        }
        auto.deleteEntry(alias);
        token.activate(userPin);
    }

    /**
     * PKCS#11 guarantees an object handle for the session that got it only. The module of NetHSM, for one, numbers
     * its objects anew when the JDK's provider initialises it a second time: a handle kept from before then
     * designates another key. The signature must come from the key that was asked for, never from that other one.
     */
    @Test
    public void handleThatDesignatesAnotherKeyIsNeverUsed() throws Exception {
        final byte[] message = { 7, 8, 9 };
        final String[][] cases = { { "ML-DSA-44", "ML-DSA-44" }, { "secp256r1", "SHA256withECDSA" }, { "RSA2048", "SHA256withRSA" } };
        for (final String[] entry : cases) {
            final String wanted = "handle-wanted-" + entry[0];
            final String other = "handle-other-" + entry[0];
            token.deleteEntry(wanted);
            token.deleteEntry(other);
            token.generateKeyPair(entry[0], wanted);
            token.generateKeyPair(entry[0], other);
            for (final String target : new String[] { other, null }) {
                token.connectionForTest().misdirectHandleForTest(wanted, target);
                // Twice: the first signature must also leave a good handle behind.
                for (int i = 0; i < 2; i++) {
                    final Signature signer = Signature.getInstance(entry[1], token.getSignProviderName());
                    signer.initSign(token.getPrivateKey(wanted));
                    signer.update(message);
                    final byte[] signature = signer.sign();
                    assertTrue(entry[0] + ": signed with the wrong key", verifyWithBc(entry[1], token.getPublicKey(wanted), message, signature));
                    assertFalse(entry[0] + ": signed with the other key", verifyWithBc(entry[1], token.getPublicKey(other), message, signature));
                }
            }
            token.deleteEntry(wanted);
            token.deleteEntry(other);
        }
    }

    @Test
    public void handleOfAKeyThatIsGoneIsNeverUsed() throws Exception {
        final String gone = "handle-gone";
        final String other = "handle-gone-other";
        token.deleteEntry(gone);
        token.deleteEntry(other);
        token.generateKeyPair("secp256r1", gone);
        token.generateKeyPair("secp256r1", other);
        final PrivateKey privateKey = token.getPrivateKey(gone);
        token.deleteEntry(gone);
        token.generateKeyPair("secp256r1", gone);
        token.connectionForTest().misdirectHandleForTest(gone, other);
        token.connectionForTest().destroyBehindTheCacheForTest(gone);
        final Signature signer = Signature.getInstance("SHA256withECDSA", token.getSignProviderName());
        signer.initSign(privateKey);
        signer.update(new byte[] { 1 });
        try {
            signer.sign();
            fail("there is no such key any more: nothing else may sign in its place");
        } catch (SignatureException expected) {
            // expected
        }
        token.deleteEntry(gone);
        token.deleteEntry(other);
    }

    @Test
    public void anotherInstanceOnTheSameSlotStillNeedsThePin() throws Exception {
        assertEquals(CryptoToken.STATUS_ACTIVE, token.getTokenStatus());
        final Pkcs11V32CryptoToken other = newToken(null);
        assertEquals("the login of one crypto token must not activate another one", CryptoToken.STATUS_OFFLINE, other.getTokenStatus());
        try {
            other.getAliases();
            fail("an instance that never presented a PIN must stay offline");
        } catch (CryptoTokenOfflineException expected) {
            // expected
        }
        try {
            other.activate("definitely-wrong".toCharArray());
            fail("activation with a wrong PIN must fail");
        } catch (CryptoTokenAuthenticationFailedException expected) {
            assertEquals(CryptoToken.STATUS_OFFLINE, other.getTokenStatus());
        }
        other.activate(userPin);
        assertEquals(CryptoToken.STATUS_ACTIVE, other.getTokenStatus());
    }

    @Test
    public void inspectionInstanceNeverLogsIn() throws Exception {
        final Properties properties = new Properties();
        properties.setProperty(Pkcs11V32CryptoToken.SHLIB_LABEL_KEY, library);
        properties.setProperty(Pkcs11V32CryptoToken.SLOT_LABEL_TYPE, Pkcs11SlotLabelType.SLOT_LABEL.getKey());
        properties.setProperty(Pkcs11V32CryptoToken.SLOT_LABEL_VALUE, TOKEN_LABEL);
        properties.setProperty(Pkcs11V32CryptoToken.DO_NOT_ADD_P11_PROVIDER, "true");
        BaseCryptoToken.setAutoActivatePin(properties, new String(userPin), true);
        final Pkcs11V32CryptoToken probe = new Pkcs11V32CryptoToken();
        probe.init(properties, null, -1);
        assertEquals("two crypto tokens on the same slot must report the same provider", token.getSignProviderName(), probe.getSignProviderName());
        assertEquals("an inspection instance must not log in, even with a stored PIN", CryptoToken.STATUS_OFFLINE, probe.getTokenStatus());
        try {
            probe.activate(userPin);
            fail("an inspection instance must not be activated");
        } catch (CryptoTokenOfflineException expected) {
            // expected
        }
        probe.deactivate();
        assertEquals("inspecting must not disturb the active crypto token", CryptoToken.STATUS_ACTIVE, token.getTokenStatus());
    }

    @Test
    public void unknownSlotIsReported() throws Exception {
        final Properties properties = new Properties();
        properties.setProperty(Pkcs11V32CryptoToken.SHLIB_LABEL_KEY, library);
        properties.setProperty(Pkcs11V32CryptoToken.SLOT_LABEL_TYPE, Pkcs11SlotLabelType.SLOT_LABEL.getKey());
        properties.setProperty(Pkcs11V32CryptoToken.SLOT_LABEL_VALUE, "no-such-token");
        try {
            new Pkcs11V32CryptoToken().init(properties, null, 4713);
            fail("a slot that does not exist must be reported");
        } catch (NoSuchSlotException expected) {
            // expected
        }
        properties.setProperty(CryptoToken.ALLOW_NONEXISTING_SLOT_PROPERTY, "true");
        final Pkcs11V32CryptoToken tolerant = new Pkcs11V32CryptoToken();
        tolerant.init(properties, null, 4714);
        assertEquals(CryptoToken.STATUS_OFFLINE, tolerant.getTokenStatus());
    }

    @Test
    public void slotCanBeReferencedByNumberAndIndex() throws Exception {
        final P11Module module = P11Module.get(library);
        final Long slot = module.findSlot(Pkcs11SlotLabelType.SLOT_LABEL, TOKEN_LABEL);
        assertEquals(slot, module.findSlot(Pkcs11SlotLabelType.SLOT_NUMBER, slot.toString()));
        final long[] slots = module.api().GetSlotList(false);
        final int index = Arrays.binarySearch(Arrays.stream(slots).sorted().toArray(), slot) >= 0 ? indexOf(slots, slot) : -1;
        assertTrue(index >= 0);
        assertEquals(slot, module.findSlot(Pkcs11SlotLabelType.SLOT_INDEX, Integer.toString(index)));
        assertEquals(slot, module.findSlot(Pkcs11SlotLabelType.SLOT_INDEX, "i" + index));
        assertNull(module.findSlot(Pkcs11SlotLabelType.SLOT_INDEX, "9999"));
    }

    /** With hashing = hsm the whole message goes to the HSM, under the mechanism that hashes and signs. */
    @Test
    public void hsmHashesRsaAndEcdsaWhenAskedTo() throws Exception {
        final Path options = Files.createTempFile("p11v32-options", ".properties");
        Files.writeString(options, "# options of the crypto token\nhashing = hsm\n", StandardCharsets.UTF_8);
        final Pkcs11V32CryptoToken hashing = newToken(null, options.toString(), null);
        hashing.activate(userPin);
        final TokenConnection connection = hashing.connectionForTest();
        final Set<Long> offered = new HashSet<>();
        for (final long mechanism : P11Module.get(library).api().GetMechanismList(connection.slotId())) {
            offered.add(mechanism);
        }
        final String rsa = "hash-hsm-rsa";
        final String ec = "hash-hsm-ec";
        hashing.deleteEntry(rsa);
        hashing.deleteEntry(ec);
        hashing.generateKeyPair("RSA2048", rsa);
        hashing.generateKeyPair("secp384r1", ec);
        final Object[][] cases = {
                { "SHA256WithRSA", rsa, CKM.SHA256_RSA_PKCS, CKM.RSA_PKCS }, { "SHA384WithRSA", rsa, CKM.SHA384_RSA_PKCS, CKM.RSA_PKCS },
                { "SHA512WithRSA", rsa, CKM.SHA512_RSA_PKCS, CKM.RSA_PKCS }, { "SHA3-256withRSA", rsa, 0x60L, CKM.RSA_PKCS },
                { "SHA3-384withRSA", rsa, 0x61L, CKM.RSA_PKCS }, { "SHA3-512withRSA", rsa, 0x62L, CKM.RSA_PKCS },
                { "SHA256withRSAandMGF1", rsa, CKM.SHA256_RSA_PKCS_PSS, CKM.RSA_PKCS_PSS },
                { "SHA384withRSAandMGF1", rsa, CKM.SHA384_RSA_PKCS_PSS, CKM.RSA_PKCS_PSS },
                { "SHA512withRSAandMGF1", rsa, CKM.SHA512_RSA_PKCS_PSS, CKM.RSA_PKCS_PSS },
                { "SHA256withECDSA", ec, CKM.ECDSA_SHA256, CKM.ECDSA }, { "SHA384withECDSA", ec, CKM.ECDSA_SHA384, CKM.ECDSA },
                { "SHA512withECDSA", ec, CKM.ECDSA_SHA512, CKM.ECDSA }, { "SHA3-256withECDSA", ec, 0x1048L, CKM.ECDSA },
                { "SHA3-384withECDSA", ec, 0x1049L, CKM.ECDSA }, { "SHA3-512withECDSA", ec, 0x104aL, CKM.ECDSA },
        };
        int signedByHsmHash = 0;
        for (final Object[] entry : cases) {
            final String algorithm = (String) entry[0];
            final String alias = (String) entry[1];
            final long withHash = (Long) entry[2];
            final byte[] message = ("message hashed by the HSM for " + algorithm).getBytes(StandardCharsets.UTF_8);
            // The same key through the crypto token that hashes itself: the plain mechanism.
            final Signature plain = Signature.getInstance(algorithm, token.getSignProviderName());
            plain.initSign(token.getPrivateKey(alias));
            plain.update(message);
            assertTrue(algorithm, verifyWithBc(algorithm, token.getPublicKey(alias), message, plain.sign()));
            assertEquals(algorithm + " hashed by the CA", ((Long) entry[3]).longValue(), token.connectionForTest().lastSignMechanismForTest());

            final Signature signer = Signature.getInstance(algorithm, hashing.getSignProviderName());
            signer.initSign(hashing.getPrivateKey(alias));
            signer.update(message, 0, 7);
            signer.update(message, 7, message.length - 7);
            if (!offered.contains(withHash)) {
                try {
                    signer.sign();
                    fail(algorithm + ": the HSM does not offer mechanism 0x" + Long.toHexString(withHash) + " and must refuse");
                } catch (SignatureException expected) {
                    assertTrue(expected.getMessage(), expected.getMessage().contains("hashing = ca"));
                }
                continue;
            }
            final byte[] signature = signer.sign();
            assertEquals(algorithm + " hashed by the HSM", withHash, connection.lastSignMechanismForTest());
            assertTrue("Bouncy Castle must verify " + algorithm + " hashed by the HSM",
                    verifyWithBc(algorithm, hashing.getPublicKey(alias), message, signature));
            signature[signature.length - 3] ^= 0x01;
            assertFalse(verifyWithBc(algorithm, hashing.getPublicKey(alias), message, signature));
            signedByHsmHash++;
        }
        assertTrue("the SHA-2 mechanisms at least must be offered by the test HSM", signedByHsmHash >= 9);

        // RSASSA-PSS with the digest in its parameters.
        final PSSParameterSpec spec = new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1);
        final byte[] message = "generic PSS hashed by the HSM".getBytes(StandardCharsets.UTF_8);
        final Signature pss = Signature.getInstance("RSASSA-PSS", hashing.getSignProviderName());
        pss.initSign(hashing.getPrivateKey(rsa));
        pss.setParameter(spec);
        pss.update(message);
        final byte[] pssSignature = pss.sign();
        assertEquals(CKM.SHA384_RSA_PKCS_PSS, connection.lastSignMechanismForTest());
        final Signature verifier = Signature.getInstance("RSASSA-PSS", BouncyCastleProvider.PROVIDER_NAME);
        verifier.initVerify(hashing.getPublicKey(rsa));
        verifier.setParameter(spec);
        verifier.update(message);
        assertTrue(verifier.verify(pssSignature));

        // The option does not touch the other algorithms, nor the self-test of a key.
        hashing.testKeyPair(rsa);
        hashing.testKeyPair(ec);
        final String mlDsa = "hash-hsm-mldsa";
        hashing.deleteEntry(mlDsa);
        hashing.generateKeyPair("ML-DSA-44", mlDsa);
        final Signature pqc = Signature.getInstance("ML-DSA-44", hashing.getSignProviderName());
        pqc.initSign(hashing.getPrivateKey(mlDsa));
        pqc.update(message);
        assertTrue(verifyWithBc("ML-DSA-44", hashing.getPublicKey(mlDsa), message, pqc.sign()));
        assertEquals(Ck.CKM_ML_DSA, connection.lastSignMechanismForTest());
        for (final String alias : new String[] { rsa, ec, mlDsa }) {
            hashing.deleteEntry(alias);
        }
        Files.delete(options);
    }

    @Test
    public void hashingOptionIsCheckedWhenTheTokenIsCreated() throws Exception {
        final Path options = Files.createTempFile("p11v32-options", ".properties");
        final String[][] refused = { { "hashing = token\n", "must be ca or hsm" }, { "hashing = hsm\nhashnig = ca\n", "Unknown option" } };
        for (final String[] entry : refused) {
            Files.writeString(options, entry[0], StandardCharsets.UTF_8);
            try {
                newToken(null, options.toString(), null);
                fail("options '" + entry[0].trim() + "' must be refused");
            } catch (NoSuchSlotException expected) {
                assertTrue(expected.getMessage(), expected.getMessage().contains(entry[1]));
            }
        }
        Files.delete(options);
        try {
            newToken(null, options.toString(), null);
            fail("a missing options file must be refused");
        } catch (NoSuchSlotException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("cannot be read"));
        }
        try {
            newToken(null, null, "sometimes");
            fail("an unknown value of the property must be refused");
        } catch (NoSuchSlotException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("must be ca or hsm"));
        }
        // The property wins over the file, and "ca" is the default written out.
        Files.writeString(options, "hashing = hsm\n", StandardCharsets.UTF_8);
        final Pkcs11V32CryptoToken byCa = newToken(null, options.toString(), "ca");
        byCa.activate(userPin);
        final String alias = "hash-option-ec";
        byCa.deleteEntry(alias);
        byCa.generateKeyPair("secp256r1", alias);
        final Signature signer = Signature.getInstance("SHA256withECDSA", byCa.getSignProviderName());
        signer.initSign(byCa.getPrivateKey(alias));
        signer.update(new byte[] { 1, 2, 3 });
        signer.sign();
        assertEquals(CKM.ECDSA, byCa.connectionForTest().lastSignMechanismForTest());
        byCa.deleteEntry(alias);
        Files.delete(options);
    }

    /** Signs with the crypto token and verifies with Bouncy Castle and with the crypto token's own provider. */
    private static void signAndVerify(final String algorithm, final String alias, final int signatureBytes) throws Exception {
        final byte[] message = ("message for " + algorithm).getBytes(StandardCharsets.UTF_8);
        final Signature signer = Signature.getInstance(algorithm, token.getSignProviderName());
        signer.initSign(token.getPrivateKey(alias));
        signer.update(message, 0, 5);
        signer.update(message[5]);
        signer.update(message, 6, message.length - 6);
        final byte[] signature = signer.sign();
        if (signatureBytes != -1) {
            assertEquals(algorithm, signatureBytes, signature.length);
        }
        final PublicKey publicKey = token.getPublicKey(alias);
        assertTrue("Bouncy Castle must verify the HSM signature for " + algorithm, verifyWithBc(algorithm, publicKey, message, signature));
        final Signature own = Signature.getInstance(algorithm, token.getSignProviderName());
        own.initVerify(publicKey);
        own.update(message);
        assertTrue(own.verify(signature));
        signature[signature.length - 3] ^= 0x01;
        assertFalse("a modified signature must not verify for " + algorithm, verifyWithBc(algorithm, publicKey, message, signature));
    }

    /** @return the number of token objects in the slot of the test token. */
    private static long countObjects() throws Exception {
        final TokenConnection connection = token.connectionForTest();
        return connection.countObjectsForTest();
    }

    private static int indexOf(final long[] values, final long wanted) {
        for (int i = 0; i < values.length; i++) {
            if (values[i] == wanted) {
                return i;
            }
        }
        return -1;
    }

    private static Pkcs11V32CryptoToken newToken(final char[] autoActivationPin) throws Exception {
        return newToken(autoActivationPin, null, null);
    }

    /** @param optionsFile the options file of the crypto token, or null; @param hashing the hashing property, or null */
    private static Pkcs11V32CryptoToken newToken(final char[] autoActivationPin, final String optionsFile, final String hashing) throws Exception {
        final Properties properties = new Properties();
        if (optionsFile != null) {
            properties.setProperty(Pkcs11V32CryptoToken.OPTIONS_FILE_KEY, optionsFile);
        }
        if (hashing != null) {
            properties.setProperty(Pkcs11V32CryptoToken.HASHING_KEY, hashing);
        }
        properties.setProperty(Pkcs11V32CryptoToken.SHLIB_LABEL_KEY, library);
        properties.setProperty(Pkcs11V32CryptoToken.SLOT_LABEL_TYPE, Pkcs11SlotLabelType.SLOT_LABEL.getKey());
        properties.setProperty(Pkcs11V32CryptoToken.SLOT_LABEL_VALUE, TOKEN_LABEL);
        if (autoActivationPin != null) {
            BaseCryptoToken.setAutoActivatePin(properties, new String(autoActivationPin), true);
        }
        final Pkcs11V32CryptoToken created = new Pkcs11V32CryptoToken();
        created.init(properties, null, 4712);
        return created;
    }

    private static boolean verifyWithBc(final String algorithm, final PublicKey publicKey, final byte[] message, final byte[] signature)
            throws Exception {
        final Signature verifier = Signature.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME);
        verifier.initVerify(publicKey);
        verifier.update(message);
        return verifier.verify(signature);
    }

    private static void skipOrFail(final boolean required, final boolean condition, final String message) {
        if (required) {
            assertTrue(message, condition);
        } else {
            assumeTrue(message, condition);
        }
    }

    private static String findLibrary() {
        final String configured = System.getProperty("pkcs11.library");
        if (configured != null) {
            return new File(configured).isFile() ? configured : null;
        }
        for (final String candidate : LIBRARY_CANDIDATES) {
            if (new File(candidate).isFile()) {
                return candidate;
            }
        }
        return null;
    }

    private static char[] randomPin() {
        return new BigInteger(80, new SecureRandom()).toString(36).toCharArray();
    }

    private static int run(final Map<String, String> environment, final String... command) throws IOException, InterruptedException {
        final ProcessBuilder builder = new ProcessBuilder(command);
        builder.environment().putAll(environment);
        builder.redirectErrorStream(true);
        builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        final Process process;
        try {
            process = builder.start();
        } catch (IOException e) {
            return -1;
        }
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            return -1;
        }
        return process.exitValue();
    }

    private static void deleteRecursively(final File file) {
        final File[] children = file.listFiles();
        if (children != null) {
            for (final File child : children) {
                deleteRecursively(child);
            }
        }
        file.delete();
    }
}
