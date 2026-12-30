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
package org.cesecore.keys.token;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNotNull;
import static org.junit.Assume.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;

import com.keyfactor.util.keys.token.BaseCryptoToken;
import com.keyfactor.util.keys.token.CryptoToken;
import com.keyfactor.util.keys.token.CryptoTokenAuthenticationFailedException;
import com.keyfactor.util.keys.token.CryptoTokenOfflineException;
import com.keyfactor.util.keys.token.pkcs11.Pkcs11SlotLabelType;

/**
 * Exercises {@link PKCS11CryptoToken} against a throwaway SoftHSM2 token.
 *
 * The test creates its own token store under the build directory and uses
 * random PINs that never leave the test process environment. It is skipped
 * when no SoftHSM2 library or no pkcs11-tool binary is available.
 */
public class PKCS11CryptoTokenSoftHsmTest {

    private static final String TOKEN_LABEL = "ce-hsm-bridge-test";
    private static final String[] LIBRARY_CANDIDATES = {
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/lib64/pkcs11/libsofthsm2.so",
            "/usr/local/lib/softhsm/libsofthsm2.so",
            "/opt/homebrew/lib/softhsm/libsofthsm2.so",
    };

    private static String library;
    private static char[] userPin;
    private static PKCS11CryptoToken token;

    @BeforeClass
    public static void setUpToken() throws Exception {
        library = findLibrary();
        assumeNotNull("No SoftHSM2 library found; set -Ppkcs11Library", library);
        final String softhsmDir = System.getProperty("softhsm.dir");
        final String softhsmConf = System.getenv("SOFTHSM2_CONF");
        assumeNotNull("softhsm.dir / SOFTHSM2_CONF not set; run through Gradle", softhsmDir, softhsmConf);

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
        assumeTrue("pkcs11-tool is not available", run(pins, "pkcs11-tool", "--module", library, "--show-info") == 0);
        assertEquals("token initialisation failed", 0, run(pins, "pkcs11-tool", "--module", library,
                "--init-token", "--slot-index", "0", "--label", TOKEN_LABEL, "--so-pin", "env:TEST_SO_PIN"));
        assertEquals("user PIN initialisation failed", 0, run(pins, "pkcs11-tool", "--module", library,
                "--token-label", TOKEN_LABEL, "--init-pin", "--login", "--login-type", "so",
                "--so-pin", "env:TEST_SO_PIN", "--pin", "env:TEST_USER_PIN"));

        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }

        token = new PKCS11CryptoToken();
        token.init(slotProperties(), null, 4711);
    }

    private static Properties slotProperties() {
        final Properties properties = new Properties();
        properties.setProperty(PKCS11CryptoToken.SHLIB_LABEL_KEY, library);
        properties.setProperty(PKCS11CryptoToken.SLOT_LABEL_TYPE, Pkcs11SlotLabelType.SLOT_LABEL.getKey());
        properties.setProperty(PKCS11CryptoToken.SLOT_LABEL_VALUE, TOKEN_LABEL);
        return properties;
    }

    @AfterClass
    public static void tearDownToken() {
        if (token != null) {
            token.deactivate();
        }
    }

    @Test
    public void lifecycleRsaAndEcdsa() throws Exception {
        token.deactivate();
        assertEquals("token must start offline", CryptoToken.STATUS_OFFLINE, token.getTokenStatus());

        try {
            token.activate("definitely-wrong".toCharArray());
            fail("activation with a wrong PIN must fail");
        } catch (CryptoTokenAuthenticationFailedException expected) {
            assertEquals(CryptoToken.STATUS_OFFLINE, token.getTokenStatus());
        }

        token.activate(userPin);
        assertEquals(CryptoToken.STATUS_ACTIVE, token.getTokenStatus());
        assertTrue(token.getSignProviderName().startsWith("SunPKCS11-"));

        token.generateKeyPair("2048", "rsa2048");
        token.generateKeyPair("secp256r1", "ecP256");
        token.generateKeyPair("secp384r1", "ecP384");

        final List<String> aliases = token.getAliases();
        assertTrue(aliases.contains("rsa2048"));
        assertTrue(aliases.contains("ecP256"));
        assertTrue(aliases.contains("ecP384"));

        final PublicKey rsaPublic = token.getPublicKey("rsa2048");
        assertEquals(2048, ((RSAPublicKey) rsaPublic).getModulus().bitLength());
        assertEquals(256, ((ECPublicKey) token.getPublicKey("ecP256")).getParams().getCurve().getField().getFieldSize());
        assertEquals(384, ((ECPublicKey) token.getPublicKey("ecP384")).getParams().getCurve().getField().getFieldSize());

        signInTokenAndVerifyInSoftware("rsa2048", "SHA256withRSA");
        signInTokenAndVerifyInSoftware("ecP256", "SHA256withECDSA");
        signInTokenAndVerifyInSoftware("ecP384", "SHA384withECDSA");

        // The private key must stay inside the token.
        final PrivateKey rsaPrivate = token.getPrivateKey("rsa2048");
        assertTrue("private key material must not be exposed", rsaPrivate.getEncoded() == null);

        token.testKeyPair("rsa2048");
        token.testKeyPair("ecP256");

        token.deleteEntry("ecP384");
        assertFalse(token.getAliases().contains("ecP384"));

        // Keys survive a deactivate / activate cycle because they live in the token.
        token.deactivate();
        assertEquals(CryptoToken.STATUS_OFFLINE, token.getTokenStatus());
        try {
            token.getPrivateKey("rsa2048");
            fail("an offline token must not hand out keys");
        } catch (CryptoTokenOfflineException expected) {
            // expected
        }
        token.activate(userPin);
        assertEquals(rsaPublic, token.getPublicKey("rsa2048"));
        signInTokenAndVerifyInSoftware("rsa2048", "SHA256withRSA");
    }

    /** As on the other node of a cluster: a crypto token that is already active finds a key made by another one. */
    @Test
    public void findsKeyMadeByAnotherCryptoToken() throws Exception {
        if (token.getTokenStatus() != CryptoToken.STATUS_ACTIVE) {
            token.activate(userPin);
        }
        final PKCS11CryptoToken other = new PKCS11CryptoToken();
        other.init(slotProperties(), null, 4712);
        other.activate(userPin);
        token.generateKeyPair("secp256r1", "madeElsewhere");
        assertTrue("an alias used elsewhere must not be free", other.isAliasUsed("madeElsewhere"));
        assertNotNull(other.getPrivateKey("madeElsewhere"));
        assertEquals(token.getPublicKey("madeElsewhere"), other.getPublicKey("madeElsewhere"));
        assertFalse(other.isAliasUsed("madeNowhere"));
        token.deleteEntry("madeElsewhere");
        other.deactivate();
    }

    /** CE asks for the name of the provider before the key: an auto-activated crypto token must know it at once. */
    @Test
    public void autoActivatedTokenKnowsItsProviderAtFirstUse() throws Exception {
        final Properties properties = slotProperties();
        BaseCryptoToken.setAutoActivatePin(properties, new String(userPin), true);
        final PKCS11CryptoToken fresh = new PKCS11CryptoToken();
        fresh.init(properties, null, 4713);
        assertNotNull("no provider before the first use of a key", fresh.getSignProviderName());
        assertEquals(CryptoToken.STATUS_ACTIVE, fresh.getTokenStatus());
        fresh.deactivate();
    }

    private static void signInTokenAndVerifyInSoftware(final String alias, final String algorithm) throws Exception {
        final byte[] message = ("ce-hsm-bridge " + alias).getBytes(StandardCharsets.UTF_8);
        final PrivateKey privateKey = token.getPrivateKey(alias);
        assertNotNull(privateKey);
        final Signature signer = Signature.getInstance(algorithm, token.getSignProviderName());
        signer.initSign(privateKey);
        signer.update(message);
        final byte[] signature = signer.sign();

        final Signature verifier = Signature.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME);
        verifier.initVerify(token.getPublicKey(alias));
        verifier.update(message);
        assertTrue(algorithm + " signature from the token must verify in software", verifier.verify(signature));
    }

    private static String findLibrary() {
        final String configured = System.getProperty("pkcs11.library", System.getenv("PKCS11_LIBRARY"));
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

    private static int run(final Map<String, String> extraEnvironment, final String... command) throws InterruptedException {
        final ProcessBuilder builder = new ProcessBuilder(command);
        builder.environment().putAll(extraEnvironment);
        builder.redirectErrorStream(true);
        builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        try {
            final Process process = builder.start();
            if (!process.waitFor(60, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return -1;
            }
            return process.exitValue();
        } catch (IOException e) {
            return -1;
        }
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
