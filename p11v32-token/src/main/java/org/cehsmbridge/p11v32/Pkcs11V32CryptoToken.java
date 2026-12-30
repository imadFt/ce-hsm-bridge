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
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.InvalidAlgorithmParameterException;
import java.security.Key;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

import org.apache.log4j.Logger;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;

import com.keyfactor.util.keys.token.BaseCryptoToken;
import com.keyfactor.util.keys.token.CryptoToken;
import com.keyfactor.util.keys.token.CryptoTokenAuthenticationFailedException;
import com.keyfactor.util.keys.token.CryptoTokenOfflineException;
import com.keyfactor.util.keys.token.KeyGenParams;
import com.keyfactor.util.keys.token.pkcs11.NoSuchSlotException;
import com.keyfactor.util.keys.token.pkcs11.Pkcs11SlotLabelType;

/**
 * Crypto token that talks PKCS#11 3.2 to an HSM directly and keeps ML-DSA
 * and SLH-DSA keys there, as well as RSA, EC and Ed25519 keys.
 *
 * Written from the public PKCS#11 3.2 specification, FIPS 204 and FIPS 205. It uses
 * the same configuration properties as the classic PKCS#11 crypto token
 * (library path, slot reference type, slot reference).
 *
 * This version handles signing keys: the three ML-DSA and the twelve
 * SLH-DSA parameter sets, RSA, ECDSA on named curves and Ed25519. It also
 * uses keys that the JDK's PKCS#11 key store wrote to the same slot.
 */
public class Pkcs11V32CryptoToken extends BaseCryptoToken {

    /** Property: path of the PKCS#11 shared library. */
    public static final String SHLIB_LABEL_KEY = "sharedLibrary";
    /** Property: how the slot is referenced, a key of {@link Pkcs11SlotLabelType}. */
    public static final String SLOT_LABEL_TYPE = "slotLabelType";
    /** Property: the slot number, slot index or token label. */
    public static final String SLOT_LABEL_VALUE = "slotLabelValue";
    /** Property: when true, the crypto token only reports its provider name and never logs in. */
    public static final String DO_NOT_ADD_P11_PROVIDER = "doNotAddP11Provider";

    /**
     * Property: path of an options file for this crypto token, in the Java
     * properties format. It is the property that the classic PKCS#11 crypto
     * token uses for its attributes file, so the command line (--attr) and
     * the admin pages can already set it. The one option so far is
     * {@link #HASHING_KEY}.
     */
    public static final String OPTIONS_FILE_KEY = "attributesFile";
    /**
     * Option: who hashes the message of an RSA or ECDSA signature. "ca" (the
     * default): this crypto token hashes and the HSM signs the digest. "hsm":
     * the HSM hashes and signs with one mechanism. Other signatures are not
     * affected. Also read from the crypto token properties, which win.
     */
    public static final String HASHING_KEY = "hashing";
    public static final String HASHING_BY_CA = "ca";
    public static final String HASHING_BY_HSM = "hsm";

    private static final long serialVersionUID = 1L;
    private static final Logger log = Logger.getLogger(Pkcs11V32CryptoToken.class);

    private String library;
    private Pkcs11SlotLabelType slotLabelType;
    private String slotLabelValue;
    private transient TokenConnection connection;
    /** True once this crypto token has itself presented a PIN that the HSM accepted. */
    private transient volatile boolean active;
    /** True for an instance created only to find out its provider name. */
    private boolean probeOnly;
    /** True when the HSM hashes the message of RSA and ECDSA signatures. */
    private boolean hashInHsm;

    /**
     * Stored PINs (as they are in the properties) that a slot refused, by slot. HSMs lock a slot after a few wrong
     * PINs, and CE asks for the status of a crypto token all the time: a refused PIN is not sent again until another
     * one is stored, a login succeeds, or the CA restarts. Static, because CE may create the crypto token anew.
     */
    private static final Map<String, String> REFUSED_PINS = new ConcurrentHashMap<>();

    public Pkcs11V32CryptoToken() {
        super();
    }

    @Override
    public void init(final Properties properties, final byte[] data, final int id) throws NoSuchSlotException {
        final Properties trimmed = new Properties();
        if (properties != null) {
            for (final String name : properties.stringPropertyNames()) {
                trimmed.setProperty(name, properties.getProperty(name).trim());
            }
        }
        init(trimmed, false, id);
        library = trimmed.getProperty(SHLIB_LABEL_KEY);
        slotLabelType = Pkcs11SlotLabelType.getFromKey(trimmed.getProperty(SLOT_LABEL_TYPE));
        slotLabelValue = trimmed.getProperty(SLOT_LABEL_VALUE);
        if (library == null || library.isEmpty()) {
            throw new IllegalArgumentException("Property " + SHLIB_LABEL_KEY + " is required");
        }
        if (slotLabelType == null || slotLabelValue == null || slotLabelValue.isEmpty()) {
            throw new IllegalArgumentException("Properties " + SLOT_LABEL_TYPE + " and " + SLOT_LABEL_VALUE + " are required");
        }
        hashInHsm = readHashingOption(trimmed);
        if (hashInHsm) {
            log.info("Crypto token " + id + ": the HSM hashes the message of RSA and ECDSA signatures (" + HASHING_KEY + " = " + HASHING_BY_HSM + ").");
        }
        Long slot = null;
        try {
            slot = connection().slotId();
        } catch (CryptoTokenOfflineException e) {
            if (!Boolean.parseBoolean(trimmed.getProperty(CryptoToken.ALLOW_NONEXISTING_SLOT_PROPERTY))) {
                throw new NoSuchSlotException(e.getMessage());
            }
            log.warn("Crypto token " + id + " stays offline: " + e.getMessage());
        }
        final P11Provider provider = P11Provider.forSlot(library, slot);
        if (Boolean.parseBoolean(trimmed.getProperty(DO_NOT_ADD_P11_PROVIDER))) {
            // The caller only wants to know which provider, that is which slot, this configuration leads to.
            setJCAProviderName(provider.getName());
            probeOnly = true;
            return;
        }
        setJCAProvider(provider);
        autoActivate();
    }

    @Override
    public void activate(final char[] authCode) throws CryptoTokenOfflineException, CryptoTokenAuthenticationFailedException {
        if (authCode == null || authCode.length == 0) {
            throw new CryptoTokenAuthenticationFailedException("No PIN was given for crypto token " + getId());
        }
        if (probeOnly) {
            throw new CryptoTokenOfflineException("Crypto token " + getId() + " was created for inspection only and cannot be activated");
        }
        final TokenConnection target = connection();
        active = false;
        try {
            try {
                target.login(authCode);
            } catch (P11Exception e) {
                if (!e.isLibraryNotInitialized()) {
                    throw e;
                }
                P11Module.get(library).reinitialize();
                // The slots may have been numbered anew.
                forgetConnection();
                connection().login(authCode);
            }
        } catch (P11Exception e) {
            if (e.isAuthenticationFailure()) {
                throw new CryptoTokenAuthenticationFailedException(e.getMessage());
            }
            throw new CryptoTokenOfflineException(e.getMessage());
        }
        active = true;
        REFUSED_PINS.remove(slotKey());
    }

    private String slotKey() {
        return library + '|' + slotLabelType + '|' + slotLabelValue;
    }

    @Override
    public void deactivate() {
        active = false;
        final TokenConnection current = connection;
        if (current != null && !probeOnly) {
            current.logout();
        }
    }

    @Override
    public void reset() {
        deactivate();
        autoActivate();
    }

    @Override
    protected synchronized void autoActivate() {
        if (probeOnly || isActive()) {
            return;
        }
        final String stored = getProperties().getProperty(CryptoToken.AUTOACTIVATE_PIN_PROPERTY);
        if (stored != null && stored.equals(REFUSED_PINS.get(slotKey()))) {
            return;
        }
        final String pin = BaseCryptoToken.getAutoActivatePin(getProperties());
        if (pin != null) {
            try {
                activate(pin.toCharArray());
            } catch (CryptoTokenAuthenticationFailedException e) {
                REFUSED_PINS.put(slotKey(), stored);
                log.warn("Auto-activation of crypto token " + getId() + " failed: " + e.getMessage()
                        + ". The stored PIN is not tried again until the crypto token is activated with the right PIN or the CA restarts.");
            } catch (CryptoTokenOfflineException e) {
                log.warn("Auto-activation of crypto token " + getId() + " failed: " + e.getMessage());
            }
        }
    }

    @Override
    public int getTokenStatus() {
        autoActivate();
        return isActive() ? CryptoToken.STATUS_ACTIVE : CryptoToken.STATUS_OFFLINE;
    }

    @Override
    public PrivateKey getPrivateKey(final String alias) throws CryptoTokenOfflineException {
        final TokenConnection.KeyEntry key = requireKey(alias);
        return new P11PrivateKey(alias, key.pqcType, key.classicType, this::sign, hashInHsm);
    }

    @Override
    public PublicKey getPublicKey(final String alias) throws CryptoTokenOfflineException {
        return requireKey(alias).publicKey;
    }

    @Override
    public Key getKey(final String alias) throws CryptoTokenOfflineException {
        throw new CryptoTokenOfflineException("No secret key with alias '" + alias + "': this crypto token type holds signing key pairs only");
    }

    @Override
    public boolean doesPrivateKeyExist(final String alias) {
        return isAliasUsed(alias);
    }

    @Override
    public boolean isAliasUsed(final String alias) {
        try {
            return activeConnection().find(alias) != null;
        } catch (CryptoTokenOfflineException | P11Exception e) {
            return false;
        }
    }

    @Override
    public List<String> getAliases() throws CryptoTokenOfflineException {
        try {
            return activeConnection().aliases();
        } catch (P11Exception e) {
            throw offline(e);
        }
    }

    @Override
    public void deleteEntry(final String alias) throws KeyStoreException, CryptoTokenOfflineException {
        if (alias == null || alias.isEmpty()) {
            return;
        }
        try {
            activeConnection().delete(alias);
        } catch (P11Exception e) {
            if (e.isConnectionLost()) {
                throw offline(e);
            }
            throw new KeyStoreException(e.getMessage());
        }
    }

    @Override
    public void generateKeyPair(final String keySpec, final String alias) throws InvalidAlgorithmParameterException, CryptoTokenOfflineException {
        final KeyGenSpec spec;
        try {
            spec = KeyGenSpec.parse(keySpec);
        } catch (IllegalArgumentException e) {
            throw new InvalidAlgorithmParameterException(e.getMessage());
        }
        if (spec == null) {
            throw new InvalidAlgorithmParameterException("Key specification '" + keySpec + "' is not supported by this crypto token type; use an ML-DSA"
                    + " or SLH-DSA parameter set, an RSA size, Ed25519 or a named elliptic curve, for example ML-DSA-65, RSA3072 or secp256r1");
        }
        generate(spec, alias);
    }

    private void generate(final KeyGenSpec spec, final String alias) throws InvalidAlgorithmParameterException, CryptoTokenOfflineException {
        if (alias == null || alias.isEmpty()) {
            throw new InvalidAlgorithmParameterException("A key alias is required");
        }
        try {
            activeConnection().generate(alias, spec);
        } catch (P11Exception e) {
            if (e.isConnectionLost()) {
                throw offline(e);
            }
            throw new InvalidAlgorithmParameterException(e.getMessage());
        }
    }

    @Override
    public void generateKeyPair(final KeyGenParams keyGenParams, final String alias) throws InvalidAlgorithmParameterException, CryptoTokenOfflineException {
        // The key is always created as a non-extractable signing key; usage attributes in the request are not applied.
        generateKeyPair(keyGenParams.getKeySpecification(), alias);
    }

    @Override
    public void generateKeyPair(final AlgorithmParameterSpec spec, final String alias) throws InvalidAlgorithmParameterException, CryptoTokenOfflineException {
        if (spec instanceof MLDSAParameterSpec) {
            generateKeyPair(((MLDSAParameterSpec) spec).getName(), alias);
        } else if (spec instanceof SLHDSAParameterSpec) {
            generateKeyPair(((SLHDSAParameterSpec) spec).getName(), alias);
        } else if (spec instanceof ECGenParameterSpec) {
            generateKeyPair(((ECGenParameterSpec) spec).getName(), alias);
        } else if (spec instanceof RSAKeyGenParameterSpec) {
            final RSAKeyGenParameterSpec rsa = (RSAKeyGenParameterSpec) spec;
            try {
                generate(KeyGenSpec.rsa(rsa.getKeysize(), rsa.getPublicExponent()), alias);
            } catch (IllegalArgumentException e) {
                throw new InvalidAlgorithmParameterException(e.getMessage());
            }
        } else {
            throw new InvalidAlgorithmParameterException("This kind of key parameter specification is not supported by this crypto token type");
        }
    }

    @Override
    public void generateKey(final String algorithm, final int keysize, final String alias) throws NoSuchAlgorithmException {
        throw new NoSuchAlgorithmException("Secret keys are not supported by this crypto token type");
    }

    @Override
    public void storeKey(final String alias, final Key key, final Certificate[] chain, final char[] password) throws KeyStoreException {
        throw new KeyStoreException("Keys cannot be imported into this crypto token type");
    }

    @Override
    public byte[] getTokenData() {
        return null;
    }

    @Override
    public boolean permitExtractablePrivateKeyForTest() {
        return false;
    }

    @Override
    public boolean doPermitExtractablePrivateKey() {
        return false;
    }

    /**
     * Reads the hashing option from the crypto token properties or, failing
     * that, from the options file. Anything that is not understood is
     * refused: a mistyped option must not silently leave the default in place.
     * The refusal is a NoSuchSlotException because that is the one exception
     * the crypto token factory hands back to the administrator; any other one
     * is only logged, and the crypto token is then created unusable.
     *
     * @return true when the HSM is to hash
     */
    private static boolean readHashingOption(final Properties properties) throws NoSuchSlotException {
        String value = properties.getProperty(HASHING_KEY);
        String origin = "crypto token property " + HASHING_KEY;
        final String file = properties.getProperty(OPTIONS_FILE_KEY);
        if (file != null && !file.isEmpty() && !"null".equalsIgnoreCase(file)) {
            final Properties options = new Properties();
            try (InputStream in = Files.newInputStream(Paths.get(file))) {
                options.load(in);
            } catch (IOException | RuntimeException e) {
                throw new NoSuchSlotException("The options file " + file + " of the crypto token cannot be read: " + e.getMessage());
            }
            for (final String name : options.stringPropertyNames()) {
                if (!HASHING_KEY.equals(name)) {
                    throw new NoSuchSlotException("Unknown option '" + name + "' in " + file + "; the only option is " + HASHING_KEY);
                }
            }
            if (value == null && options.getProperty(HASHING_KEY) != null) {
                value = options.getProperty(HASHING_KEY).trim();
                origin = "option " + HASHING_KEY + " in " + file;
            }
        }
        if (value == null || value.isEmpty() || HASHING_BY_CA.equalsIgnoreCase(value)) {
            return false;
        }
        if (HASHING_BY_HSM.equalsIgnoreCase(value)) {
            return true;
        }
        throw new NoSuchSlotException("The " + origin + " must be " + HASHING_BY_CA + " or " + HASHING_BY_HSM + ", not '" + value + "'");
    }

    /** @return the connection of this crypto token, for tests. */
    TokenConnection connectionForTest() throws CryptoTokenOfflineException {
        return connection();
    }

    /**
     * Signs in the HSM. If the session was lost and the crypto token has an
     * auto-activation PIN, logs in again and retries once.
     */
    private byte[] sign(final String alias, final long mechanism, final byte[] parameter, final byte[] data) throws SignatureException {
        try {
            try {
                return activeConnection().sign(alias, mechanism, parameter, data);
            } catch (P11Exception e) {
                if (!e.isConnectionLost()) {
                    throw e;
                }
                log.warn("Crypto token " + getId() + " lost its HSM session, trying to log in again: " + e.getMessage());
                // The connection knows that it is lost. Another thread may have repaired it since: do not undo that.
                return activeConnection().sign(alias, mechanism, parameter, data);
            }
        } catch (P11Exception | CryptoTokenOfflineException e) {
            throw new SignatureException(e.getMessage(), e);
        }
    }

    private TokenConnection.KeyEntry requireKey(final String alias) throws CryptoTokenOfflineException {
        final TokenConnection.KeyEntry key;
        try {
            key = activeConnection().find(alias);
        } catch (P11Exception e) {
            throw offline(e);
        }
        if (key == null) {
            throw new CryptoTokenOfflineException("No key with alias '" + alias + "'.");
        }
        return key;
    }

    private boolean isActive() {
        final TokenConnection current = connection;
        if (active && current != null && !current.isLoggedIn()) {
            active = false;
        }
        return active;
    }

    private TokenConnection activeConnection() throws CryptoTokenOfflineException {
        autoActivate();
        if (!isActive()) {
            throw new CryptoTokenOfflineException(
                    "The keys in the crypto token with id " + getId() + " could not be accessed. Is the crypto token active?");
        }
        return connection;
    }

    private synchronized void forgetConnection() {
        connection = null;
    }

    private synchronized TokenConnection connection() throws CryptoTokenOfflineException {
        if (connection == null) {
            try {
                final P11Module module = P11Module.get(library);
                final Long slot = module.findSlot(slotLabelType, slotLabelValue);
                if (slot == null) {
                    throw new CryptoTokenOfflineException(
                            "No slot matches " + slotLabelType.getKey() + " '" + slotLabelValue + "' in " + module.path());
                }
                connection = module.connection(slot);
            } catch (P11Exception e) {
                throw offline(e);
            }
        }
        return connection;
    }

    private static CryptoTokenOfflineException offline(final P11Exception e) {
        return new CryptoTokenOfflineException(e.getMessage(), e);
    }
}
