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
import java.lang.ref.Reference;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import org.apache.log4j.Logger;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.pkcs11.jacknji11.CKA;
import org.pkcs11.jacknji11.CKM;
import org.pkcs11.jacknji11.CKO;
import org.pkcs11.jacknji11.CKR;
import org.pkcs11.jacknji11.CKRException;
import org.pkcs11.jacknji11.CKU;
import org.pkcs11.jacknji11.CK_SESSION_INFO;
import org.pkcs11.jacknji11.CryptokiE;
import org.pkcs11.jacknji11.LongRef;

import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.NativeLong;

/**
 * The login, the sessions and the key objects of one token (one slot of one library).
 *
 * In PKCS#11 the login state belongs to the application, not to a session:
 * every session on the token is logged in or out together. One connection
 * object therefore exists per slot and is shared by all crypto tokens that
 * point at it.
 *
 * Operations run under the read lock and may run concurrently, each on its
 * own session. Login and logout take the write lock.
 */
final class TokenConnection {

    private static final Logger log = Logger.getLogger(TokenConnection.class);

    private static final long SESSION_FLAGS = CK_SESSION_INFO.CKF_RW_SESSION | CK_SESSION_INFO.CKF_SERIAL_SESSION;
    private static final int MAX_IDLE_SESSIONS = 16;
    private static final int FIND_BATCH = 64;
    private volatile long lastSignMechanism = -1;

    /** Size of a native unsigned long and of a pointer where CK_SIGN_ADDITIONAL_CONTEXT is laid out without padding. */
    private static final int NATIVE_WORD = 8;

    /** A key pair found on the token. */
    static final class KeyEntry {
        /** Where the private key was found last. Never use it without {@link #privateHandle(long, String, KeyEntry)}. */
        final long privateHandle;
        /** The CKA_ID of the private key, or null when it has none. */
        final byte[] privateId;
        /** The ML-DSA or SLH-DSA parameter set, or null for another kind of key. */
        final PqcKeyType pqcType;
        /** RSA, EC or Ed25519, or null for a post-quantum key. */
        final ClassicKeyType classicType;
        final PublicKey publicKey;

        KeyEntry(final long privateHandle, final byte[] privateId, final PqcKeyType pqcType, final ClassicKeyType classicType, final PublicKey publicKey) {
            this.privateHandle = privateHandle;
            this.privateId = privateId;
            this.pqcType = pqcType;
            this.classicType = classicType;
            this.publicKey = publicKey;
        }

        KeyEntry withHandle(final long handle) {
            return new KeyEntry(handle, privateId, pqcType, classicType, publicKey);
        }
    }

    @FunctionalInterface
    private interface SessionOperation<T> {
        T run(long session);
    }

    private final P11Module module;
    private final CryptokiE api;
    private final long slotId;

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final ConcurrentLinkedDeque<Long> idleSessions = new ConcurrentLinkedDeque<>();
    private final Map<String, KeyEntry> keyCache = new ConcurrentHashMap<>();
    /** Session that is kept open for as long as the login lasts. */
    private long loginSession = -1;
    private volatile boolean loggedIn;

    TokenConnection(final P11Module module, final long slotId) {
        this.module = module;
        this.api = module.api();
        this.slotId = slotId;
    }

    long slotId() {
        return slotId;
    }

    /**
     * Logs in as the normal user. If the application is already logged in to
     * the token, it is logged out first, so that the PIN is always checked by
     * the token.
     *
     * @throws P11Exception if the token rejects the PIN or cannot be reached
     */
    void login(final char[] pin) {
        final ByteBuffer encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(pin));
        final byte[] pinBytes = new byte[encoded.remaining()];
        encoded.get(pinBytes);
        if (encoded.hasArray()) {
            Arrays.fill(encoded.array(), (byte) 0);
        }
        lock.writeLock().lock();
        try {
            dropSessions();
            long session = -1;
            try {
                session = api.OpenSession(slotId, SESSION_FLAGS, null, null);
                try {
                    api.Login(session, CKU.USER, pinBytes);
                } catch (CKRException e) {
                    if (e.getCKR() != CKR.USER_ALREADY_LOGGED_IN) {
                        throw e;
                    }
                    api.Logout(session);
                    api.Login(session, CKU.USER, pinBytes);
                }
            } catch (CKRException e) {
                closeQuietly(session);
                throw new P11Exception("Login to slot " + slotId + " of " + module.path(), e);
            }
            loginSession = session;
            loggedIn = true;
        } finally {
            Arrays.fill(pinBytes, (byte) 0);
            lock.writeLock().unlock();
        }
    }

    /** Logs out and closes the sessions of this connection. Never throws. */
    void logout() {
        lock.writeLock().lock();
        try {
            if (loginSession != -1) {
                try {
                    api.Logout(loginSession);
                } catch (CKRException e) {
                    log.debug("Logout from slot " + slotId + ": " + CKR.L2S(e.getCKR()));
                }
            }
            dropSessions();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** @return true when the login session is still a logged-in session according to the token. */
    boolean isLoggedIn() {
        if (!loggedIn) {
            return false;
        }
        lock.readLock().lock();
        try {
            if (!loggedIn) {
                return false;
            }
            return api.GetSessionInfo(loginSession).state == Ck.CKS_RW_USER_FUNCTIONS;
        } catch (CKRException e) {
            loggedIn = false;
            return false;
        } finally {
            lock.readLock().unlock();
        }
    }

    /** @return the key pair stored under that alias, or null when there is none. */
    KeyEntry find(final String alias) {
        final KeyEntry cached = keyCache.get(alias);
        if (cached != null) {
            return cached;
        }
        final KeyEntry found = withSession("Looking up key '" + alias + "'", session -> {
            final Long privateKey = findPrivateKey(session, alias);
            if (privateKey == null) {
                return null;
            }
            final Long keyType = api.GetAttributeValue(session, privateKey, CKA.KEY_TYPE).getValueLong();
            final byte[] id = api.GetAttributeValue(session, privateKey, CKA.ID).getValue();
            final Long publicKey = findRelated(session, CKO.PUBLIC_KEY, alias, id);
            if (keyType != null && (keyType == Ck.CKK_ML_DSA || keyType == Ck.CKK_SLH_DSA)) {
                if (publicKey == null) {
                    throw new P11Exception("Key '" + alias + "' has no public key object on the token");
                }
                final PqcKeyType set = PqcKeyType.fromCk(keyType, api.GetAttributeValue(session, publicKey, Ck.CKA_PARAMETER_SET).getValueLong());
                if (set == null) {
                    throw new P11Exception("Key '" + alias + "' has an unknown parameter set");
                }
                final byte[] value = api.GetAttributeValue(session, publicKey, CKA.VALUE).getValue();
                return new KeyEntry(privateKey, id, set, null, toPublicKey(set, value));
            }
            final ClassicKeyType classic = ClassicKeyType.fromCkk(keyType);
            if (classic == null) {
                throw new P11Exception("Key '" + alias + "' is of a type this crypto token type does not handle (CKA_KEY_TYPE "
                        + (keyType == null ? "unreadable" : "0x" + Long.toHexString(keyType)) + ")");
            }
            PublicKey value = null;
            if (publicKey != null) {
                value = PublicKeys.fromAttributes(classic, attribute -> api.GetAttributeValue(session, publicKey, attribute).getValue());
            } else {
                // The JDK's PKCS#11 key store keeps no public key object, only a certificate.
                final Long certificate = findRelated(session, CKO.CERTIFICATE, alias, id);
                if (certificate != null) {
                    value = PublicKeys.fromCertificate(api.GetAttributeValue(session, certificate, CKA.VALUE).getValue());
                } else if (classic == ClassicKeyType.RSA) {
                    // An RSA private key object carries its public values.
                    value = PublicKeys.fromAttributes(classic, attribute -> api.GetAttributeValue(session, privateKey, attribute).getValue());
                }
            }
            if (value == null) {
                throw new P11Exception("Key '" + alias + "' has neither a public key object nor a certificate on the token");
            }
            if (!PublicKeys.matches(classic, value)) {
                throw new P11Exception("Key '" + alias + "' is a " + value.getAlgorithm() + " key, which this crypto token type does not handle");
            }
            return new KeyEntry(privateKey, id, null, classic, value);
        });
        if (found != null) {
            keyCache.put(alias, found);
        }
        return found;
    }

    /**
     * @return the aliases of all private keys on the token that are of a type this crypto token handles.
     * A key that has a certificate with a label is listed under that label, as the JDK's PKCS#11 key store does.
     */
    List<String> aliases() {
        return withSession("Listing keys", session -> {
            final List<String> aliases = new ArrayList<>();
            final List<Long> handles = new ArrayList<>();
            final List<Long> keyTypes = new ArrayList<>();
            for (final PqcKeyType.Family family : PqcKeyType.Family.values()) {
                keyTypes.add(family.ckk());
            }
            for (final ClassicKeyType type : ClassicKeyType.values()) {
                keyTypes.add(type.ckk());
            }
            for (final long keyType : keyTypes) {
                api.FindObjectsInit(session, new CKA(CKA.CLASS, CKO.PRIVATE_KEY), new CKA(CKA.TOKEN, true), new CKA(CKA.KEY_TYPE, keyType));
                try {
                    long[] batch;
                    do {
                        batch = api.FindObjects(session, FIND_BATCH);
                        for (final long handle : batch) {
                            handles.add(handle);
                        }
                    } while (batch.length == FIND_BATCH);
                } finally {
                    api.FindObjectsFinal(session);
                }
            }
            for (final long handle : handles) {
                final byte[] id = api.GetAttributeValue(session, handle, CKA.ID).getValue();
                String alias = null;
                if (id != null && id.length > 0) {
                    final long[] certificates = api.FindObjects(session, new CKA(CKA.CLASS, CKO.CERTIFICATE), new CKA(CKA.TOKEN, true), new CKA(CKA.ID, id));
                    if (certificates.length > 0) {
                        alias = api.GetAttributeValue(session, certificates[0], CKA.LABEL).getValueStr();
                    }
                    if (alias == null || alias.isEmpty()) {
                        alias = new String(id, StandardCharsets.UTF_8);
                    }
                } else {
                    alias = api.GetAttributeValue(session, handle, CKA.LABEL).getValueStr();
                }
                if (alias != null && !alias.isEmpty() && !aliases.contains(alias)) {
                    aliases.add(alias);
                }
            }
            return aliases;
        });
    }

    /**
     * Generates a key pair on the token. The private key is created sensitive
     * and not extractable; it can sign and do nothing else.
     *
     * @throws P11Exception if the alias is taken or the token refuses
     */
    void generate(final String alias, final KeyGenSpec spec) {
        final byte[] id = alias.getBytes(StandardCharsets.UTF_8);
        withSession("Generating " + spec.description() + " key '" + alias + "'", session -> {
            if (findPrivateKey(session, alias) != null || findOne(session, CKO.PUBLIC_KEY, alias) != null) {
                throw new P11Exception("A key with alias '" + alias + "' already exists on the token");
            }
            final List<CKA> publicTemplate = new ArrayList<>(List.of(
                    new CKA(CKA.TOKEN, true),
                    new CKA(CKA.VERIFY, true),
                    new CKA(CKA.ENCRYPT, false),
                    new CKA(CKA.WRAP, false),
                    new CKA(CKA.ID, id),
                    new CKA(CKA.LABEL, id)));
            publicTemplate.addAll(spec.publicAttributes());
            final CKA[] privateTemplate = {
                    new CKA(CKA.TOKEN, true),
                    new CKA(CKA.PRIVATE, true),
                    new CKA(CKA.SENSITIVE, true),
                    new CKA(CKA.EXTRACTABLE, false),
                    new CKA(CKA.SIGN, true),
                    // Some tokens default these to true; a signing key must not decrypt, unwrap or derive.
                    new CKA(CKA.DECRYPT, false),
                    new CKA(CKA.UNWRAP, false),
                    new CKA(CKA.DERIVE, false),
                    new CKA(CKA.ID, id),
                    new CKA(CKA.LABEL, id),
            };
            api.GenerateKeyPair(session, new CKM(spec.mechanism()), publicTemplate.toArray(new CKA[0]), privateTemplate, new LongRef(), new LongRef());
            return null;
        });
    }

    /** Destroys the private key stored under that alias, with its public key and certificate objects. */
    void delete(final String alias) {
        keyCache.remove(alias);
        withSession("Deleting key '" + alias + "'", session -> {
            final Long privateKey = findPrivateKey(session, alias);
            final byte[] id = privateKey == null ? null : api.GetAttributeValue(session, privateKey, CKA.ID).getValue();
            for (final long objectClass : new long[] { CKO.CERTIFICATE, CKO.PUBLIC_KEY }) {
                final Long handle = findRelated(session, objectClass, alias, id);
                if (handle != null) {
                    api.DestroyObject(session, handle);
                }
            }
            if (privateKey != null) {
                api.DestroyObject(session, privateKey);
            }
            return null;
        });
    }

    /**
     * Signs in one call with the given mechanism. No mechanism parameter for
     * ML-DSA and SLH-DSA means the pure variant with an empty context string,
     * which is what X.509 requires; PKCS#11 3.2 then leaves the choice between
     * hedged and deterministic signing to the token.
     *
     * @param parameter the mechanism parameter, or null; for ML-DSA and SLH-DSA, a non-empty context string
     *            (the hedging choice is still left to the token)
     * @param data the message, or the digest for mechanisms that sign a digest
     * @return the signature as the token returns it
     * @throws P11Exception if there is no such key or the token refuses
     */
    byte[] sign(final String alias, final long mechanism, final byte[] parameter, final byte[] data) {
        if (parameter != null && (mechanism == Ck.CKM_ML_DSA || mechanism == Ck.CKM_SLH_DSA)
                && (NativeLong.SIZE != NATIVE_WORD || Native.POINTER_SIZE != NATIVE_WORD)) {
            throw new P11Exception("Signing with a context string is only supported on 64-bit Linux and macOS");
        }
        lastSignMechanism = mechanism;
        for (int attempt = 0;; attempt++) {
            final KeyEntry key = find(alias);
            if (key == null) {
                throw new P11Exception("No key with alias '" + alias + "' on the token");
            }
            try {
                return withSession("Signing with key '" + alias + "'", session -> {
                    final long privateKey = privateHandle(session, alias, key);
                    if (parameter == null) {
                        return api.Sign(session, new CKM(mechanism), privateKey, data);
                    }
                    if (mechanism != Ck.CKM_ML_DSA && mechanism != Ck.CKM_SLH_DSA) {
                        return api.Sign(session, new CKM(mechanism, parameter), privateKey, data);
                    }
                    // CK_SIGN_ADDITIONAL_CONTEXT: hedgeVariant, pContext, ulContextLen. Both blocks of
                    // native memory stay referenced from here until the call returns.
                    final Memory contextBytes = new Memory(parameter.length);
                    contextBytes.write(0, parameter, 0, parameter.length);
                    final Memory additionalContext = new Memory(3L * NATIVE_WORD);
                    additionalContext.setLong(0, Ck.CKH_HEDGE_PREFERRED);
                    additionalContext.setPointer(NATIVE_WORD, contextBytes);
                    additionalContext.setLong(2L * NATIVE_WORD, parameter.length);
                    final byte[] signature = api.Sign(session, new CKM(mechanism, additionalContext), privateKey, data);
                    Reference.reachabilityFence(contextBytes);
                    return signature;
                });
            } catch (P11Exception e) {
                if (!e.isStaleHandle() || attempt > 0) {
                    throw e;
                }
                // The object handle may have changed, for example after the HSM restarted. Look it up again once.
                keyCache.remove(alias);
            }
        }
    }

    /**
     * The handle of a private key, good for that session. PKCS#11 guarantees a handle only in the session that got
     * it (3.2, CK_OBJECT_HANDLE), and with some libraries a handle of another session can designate another key.
     * So the object behind the cached handle is asked who it is, and the key is looked up again when it is not the
     * one wanted: a signature must never come from another key.
     *
     * @throws P11Exception if the token no longer has the key
     */
    private long privateHandle(final long session, final String alias, final KeyEntry key) {
        if (key.privateId != null && key.privateId.length > 0) {
            try {
                final CKA[] found = api.GetAttributeValue(session, key.privateHandle, CKA.CLASS, CKA.ID);
                final Long objectClass = found[0].getValueLong();
                if (objectClass != null && objectClass == CKO.PRIVATE_KEY && Arrays.equals(key.privateId, found[1].getValue())) {
                    return key.privateHandle;
                }
            } catch (CKRException e) {
                if (e.getCKR() != CKR.OBJECT_HANDLE_INVALID && e.getCKR() != CKR.KEY_HANDLE_INVALID) {
                    throw e;
                }
            }
        }
        final Long current = findPrivateKey(session, alias);
        if (current == null) {
            keyCache.remove(alias, key);
            throw new P11Exception("No key with alias '" + alias + "' on the token");
        }
        keyCache.replace(alias, key, key.withHandle(current));
        return current;
    }

    /** @return the mechanism of the latest signature request, for tests. */
    long lastSignMechanismForTest() {
        return lastSignMechanism;
    }

    /**
     * Makes the cached handle of a key point to something else, as a library that numbers its objects anew would.
     *
     * @param otherAlias the key whose private key the handle will designate, or null for a handle that designates nothing.
     */
    void misdirectHandleForTest(final String alias, final String otherAlias) {
        final KeyEntry key = find(alias);
        final long wrong = otherAlias == null ? Integer.MAX_VALUE : find(otherAlias).privateHandle;
        keyCache.put(alias, key.withHandle(wrong));
    }

    /** Destroys the private key as another application would: this connection is not told. For tests. */
    void destroyBehindTheCacheForTest(final String alias) {
        withSession("Destroying key '" + alias + "'", session -> {
            api.DestroyObject(session, findPrivateKey(session, alias));
            return null;
        });
    }

    /** Closes every session of this application on the token, as an HSM that drops its connection would. For tests. */
    void closeAllSessionsForTest() {
        api.CloseAllSessions(slotId);
    }

    /** Finalises the library behind everyone's back: it answers then as the library of a network HSM that restarted. For tests. */
    void finalizeLibraryForTest() {
        api.Finalize();
    }

    /** @return the number of token objects visible in the slot. For tests. */
    long countObjectsForTest() {
        return withSession("Counting objects", session -> (long) api.FindObjects(session, new CKA(CKA.TOKEN, true)).length);
    }

    private <T> T withSession(final String what, final SessionOperation<T> operation) {
        lock.readLock().lock();
        try {
            if (!loggedIn) {
                throw new P11Exception(what + " failed: not logged in to the token", true);
            }
            Long session = idleSessions.pollFirst();
            boolean reusable = false;
            try {
                if (session == null) {
                    session = api.OpenSession(slotId, SESSION_FLAGS, null, null);
                }
                final T result = operation.run(session);
                reusable = true;
                return result;
            } catch (CKRException e) {
                final P11Exception failure = new P11Exception(what, e);
                if (failure.isConnectionLost()) {
                    loggedIn = false;
                }
                throw failure;
            } finally {
                if (session != null) {
                    // A session that failed may still hold a half-finished operation: do not reuse it.
                    if (reusable && idleSessions.size() < MAX_IDLE_SESSIONS) {
                        idleSessions.addFirst(session);
                    } else {
                        closeQuietly(session);
                    }
                }
            }
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Finds the object of that class stored under an alias: first by CKA_ID,
     * which is where the JDK's PKCS#11 key store puts the alias, then by CKA_LABEL.
     */
    private Long findOne(final long session, final long objectClass, final String alias) {
        final byte[] id = alias.getBytes(StandardCharsets.UTF_8);
        for (final long attribute : new long[] { CKA.ID, CKA.LABEL }) {
            final long[] found = api.FindObjects(session, new CKA(CKA.CLASS, objectClass), new CKA(CKA.TOKEN, true), new CKA(attribute, id));
            if (found.length > 1) {
                throw new P11Exception("More than one key object with alias '" + alias + "' on the token");
            }
            if (found.length == 1) {
                return found[0];
            }
        }
        return null;
    }

    /**
     * Finds the private key stored under an alias. A key written by the JDK's
     * PKCS#11 key store may carry the alias only as the label of its
     * certificate; the two are then linked by CKA_ID.
     */
    private Long findPrivateKey(final long session, final String alias) {
        final Long direct = findOne(session, CKO.PRIVATE_KEY, alias);
        if (direct != null) {
            return direct;
        }
        final long[] certificates = api.FindObjects(session, new CKA(CKA.CLASS, CKO.CERTIFICATE), new CKA(CKA.TOKEN, true),
                new CKA(CKA.LABEL, alias.getBytes(StandardCharsets.UTF_8)));
        for (final long certificate : certificates) {
            final byte[] id = api.GetAttributeValue(session, certificate, CKA.ID).getValue();
            if (id != null && id.length > 0) {
                final long[] keys = api.FindObjects(session, new CKA(CKA.CLASS, CKO.PRIVATE_KEY), new CKA(CKA.TOKEN, true), new CKA(CKA.ID, id));
                if (keys.length == 1) {
                    return keys[0];
                }
            }
        }
        return null;
    }

    /** Finds the object of that class that goes with a private key: under the same alias, or else with the same CKA_ID. */
    private Long findRelated(final long session, final long objectClass, final String alias, final byte[] id) {
        final Long byAlias = findOne(session, objectClass, alias);
        if (byAlias != null || id == null || id.length == 0) {
            return byAlias;
        }
        final long[] found = api.FindObjects(session, new CKA(CKA.CLASS, objectClass), new CKA(CKA.TOKEN, true), new CKA(CKA.ID, id));
        return found.length == 1 ? found[0] : null;
    }

    private static PublicKey toPublicKey(final PqcKeyType set, final byte[] value) {
        if (value == null || value.length == 0) {
            throw new P11Exception("The token returned no value for the public key");
        }
        try {
            final byte[] encoded = new SubjectPublicKeyInfo(new AlgorithmIdentifier(set.oid()), value).getEncoded();
            return KeyFactory.getInstance(set.family().algorithmName(), BouncyCastleProvider.PROVIDER_NAME).generatePublic(new X509EncodedKeySpec(encoded));
        } catch (IOException | GeneralSecurityException e) {
            throw new P11Exception("The public key returned by the token cannot be decoded: " + e.getMessage());
        }
    }

    /** Keeps every operation out until {@link #unblock()}, while the library is initialised again. */
    void block() {
        lock.writeLock().lock();
    }

    void unblock() {
        lock.writeLock().unlock();
    }

    /** Forgets the sessions without closing them: they are gone, and their numbers may belong to others. Caller has called {@link #block()}. */
    void forgetSessions() {
        loggedIn = false;
        keyCache.clear();
        idleSessions.clear();
        loginSession = -1;
    }

    /** Caller holds the write lock. */
    private void dropSessions() {
        loggedIn = false;
        keyCache.clear();
        Long session;
        while ((session = idleSessions.pollFirst()) != null) {
            closeQuietly(session);
        }
        closeQuietly(loginSession);
        loginSession = -1;
    }

    private void closeQuietly(final long session) {
        if (session != -1) {
            try {
                api.CloseSession(session);
            } catch (CKRException e) {
                log.debug("Closing a session on slot " + slotId + ": " + CKR.L2S(e.getCKR()));
            }
        }
    }
}
