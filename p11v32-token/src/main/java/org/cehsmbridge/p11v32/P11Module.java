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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Logger;
import org.pkcs11.jacknji11.CKR;
import org.pkcs11.jacknji11.CKRException;
import org.pkcs11.jacknji11.CK_C_INITIALIZE_ARGS;
import org.pkcs11.jacknji11.Cryptoki;
import org.pkcs11.jacknji11.CryptokiE;
import org.pkcs11.jacknji11.jna.JNA;

import com.keyfactor.util.keys.token.pkcs11.Pkcs11SlotLabelType;
import com.sun.jna.NativeLibrary;

/**
 * One loaded PKCS#11 library.
 *
 * A library is loaded and initialised once per JVM and then shared by every
 * crypto token that uses it. It is never finalised: another PKCS#11 client in
 * the same JVM (for example the JDK's SunPKCS11 provider) may have loaded the
 * same library, and C_Finalize would cut it off as well.
 *
 * It is initialised again only when the library itself says that it no longer
 * is, as the library of a network HSM may do after a restart of the HSM.
 */
final class P11Module {

    private static final Logger log = Logger.getLogger(P11Module.class);
    private static final Map<String, P11Module> MODULES = new HashMap<>();

    private final String path;
    private final Cryptoki cryptoki;
    private final CryptokiE api;
    private final Map<Long, TokenConnection> connections = new HashMap<>();

    private P11Module(final String path) {
        this.path = path;
        // By name when the library exports its functions, as most do; otherwise through
        // the function table, which is all the standard requires a library to export.
        final boolean byName = FunctionListBinding.exportsFunctions(NativeLibrary.getInstance(path));
        final Cryptoki cryptoki = new Cryptoki(byName ? new JNA(path) : new JNA(FunctionListBinding.load(path)));
        this.cryptoki = cryptoki;
        initialize();
        this.api = new CryptokiE(cryptoki);
    }

    /** @return false when the library was initialised already. */
    private boolean initialize() {
        // The application server signs from many threads: ask the library to do its own locking.
        final long rv = cryptoki.Initialize(new CK_C_INITIALIZE_ARGS(null, null, null, null, CK_C_INITIALIZE_ARGS.CKF_OS_LOCKING_OK));
        if (rv != CKR.OK && rv != CKR.CRYPTOKI_ALREADY_INITIALIZED) {
            throw new P11Exception("C_Initialize of " + path, new CKRException(rv));
        }
        return rv == CKR.OK;
    }

    /**
     * Initialises the library again after it answered CKR_CRYPTOKI_NOT_INITIALIZED. All its sessions are gone then, and
     * their numbers may be given out again: every connection forgets its own before any of them opens a new one.
     * The caller holds the lock of no connection.
     *
     * @throws P11Exception if the library refuses, for instance because its HSM is still away
     */
    synchronized void reinitialize() {
        final List<TokenConnection> all = new ArrayList<>(connections.values());
        all.forEach(TokenConnection::block);
        try {
            if (initialize()) {
                all.forEach(TokenConnection::forgetSessions);
                log.info("Initialised " + path + " again: the library had lost its state, as after a restart of the HSM.");
            }
        } finally {
            all.forEach(TokenConnection::unblock);
        }
    }

    /**
     * @param library path of the PKCS#11 shared library
     * @return the module for that library, loading it on first use
     * @throws P11Exception if the file does not exist or cannot be initialised
     */
    static P11Module get(final String library) {
        final String path;
        try {
            final File file = new File(library);
            if (!file.isFile()) {
                throw new P11Exception("PKCS#11 library not found: " + library);
            }
            path = file.getCanonicalPath();
        } catch (IOException e) {
            throw new P11Exception("PKCS#11 library path cannot be resolved: " + library);
        }
        synchronized (MODULES) {
            P11Module module = MODULES.get(path);
            if (module == null) {
                try {
                    module = new P11Module(path);
                } catch (UnsatisfiedLinkError | RuntimeException e) {
                    if (e instanceof P11Exception) {
                        throw (P11Exception) e;
                    }
                    throw new P11Exception("PKCS#11 library " + path + " cannot be loaded: " + e);
                }
                MODULES.put(path, module);
            }
            return module;
        }
    }

    String path() {
        return path;
    }

    CryptokiE api() {
        return api;
    }

    /** @return the connection to the token in that slot; one instance per slot. */
    synchronized TokenConnection connection(final long slotId) {
        return connections.computeIfAbsent(slotId, id -> new TokenConnection(this, id));
    }

    /**
     * Resolves a slot reference as configured on a crypto token.
     *
     * @return the slot identifier, or null when no slot matches
     * @throws P11Exception on a library error or an unsupported reference type
     */
    Long findSlot(final Pkcs11SlotLabelType type, final String value) {
        if (type == null || value == null) {
            throw new P11Exception("Slot reference type and value are required");
        }
        final String reference = value.trim();
        try {
            if (type == Pkcs11SlotLabelType.SLOT_NUMBER) {
                final long wanted = Long.parseLong(reference);
                for (final long slot : api.GetSlotList(false)) {
                    if (slot == wanted) {
                        return slot;
                    }
                }
                return null;
            }
            if (type == Pkcs11SlotLabelType.SLOT_INDEX) {
                // Older configurations write the index with a leading "i".
                final int index = Integer.parseInt(reference.startsWith("i") ? reference.substring(1) : reference);
                final long[] slots = api.GetSlotList(false);
                return index >= 0 && index < slots.length ? slots[index] : null;
            }
            if (type == Pkcs11SlotLabelType.SLOT_LABEL) {
                for (final long slot : api.GetSlotList(true)) {
                    final String label = new String(api.GetTokenInfo(slot).label, StandardCharsets.UTF_8).trim();
                    if (label.equals(reference)) {
                        return slot;
                    }
                }
                return null;
            }
        } catch (NumberFormatException e) {
            throw new P11Exception("Slot reference '" + reference + "' is not valid for type " + type.getKey());
        } catch (CKRException e) {
            throw new P11Exception("Listing slots", e);
        }
        throw new P11Exception("Slot reference type " + type.getKey() + " is not supported by this crypto token");
    }
}
