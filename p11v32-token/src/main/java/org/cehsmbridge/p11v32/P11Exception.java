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

import java.security.ProviderException;

import org.pkcs11.jacknji11.CKR;
import org.pkcs11.jacknji11.CKRException;

/**
 * A failed PKCS#11 operation, with the return value of the library when there is one.
 * <p>
 * When it is serialized, for instance as the cause of an exception that an EJB call returns to the CLI or to another
 * client, it is written as a {@link ProviderException} with the same message and stack trace, and without its
 * jacknji11 cause: the client does not have the classes of this token on its class path.
 */
final class P11Exception extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final long ckr;
    private final boolean connectionLost;

    P11Exception(final String message) {
        this(message, false);
    }

    P11Exception(final String message, final boolean connectionLost) {
        super(message);
        this.ckr = -1;
        this.connectionLost = connectionLost;
    }

    P11Exception(final String operation, final CKRException cause) {
        super(operation + " failed: " + CKR.L2S(cause.getCKR()), cause);
        this.ckr = cause.getCKR();
        this.connectionLost = isConnectionLoss(ckr);
    }

    /** @return the CKR_ value returned by the library, or -1 when the failure is not a library error. */
    long ckr() {
        return ckr;
    }

    /** @return true when the session or the login was lost and a new login may repair it. */
    boolean isConnectionLost() {
        return connectionLost;
    }

    /** @return true when the library must be initialised again before anything else works. */
    boolean isLibraryNotInitialized() {
        return ckr == CKR.CRYPTOKI_NOT_INITIALIZED;
    }

    /** @return true when the library rejected the PIN itself. */
    boolean isAuthenticationFailure() {
        return ckr == CKR.PIN_INCORRECT || ckr == CKR.PIN_INVALID || ckr == CKR.PIN_LEN_RANGE || ckr == CKR.PIN_LOCKED
                || ckr == CKR.PIN_EXPIRED;
    }

    /** @return true when a cached object handle is no longer valid. */
    boolean isStaleHandle() {
        return ckr == CKR.OBJECT_HANDLE_INVALID || ckr == CKR.KEY_HANDLE_INVALID;
    }

    /** Serialization: replaces this exception by a Java one that every client can read. */
    private Object writeReplace() {
        final ProviderException replacement = new ProviderException(getMessage());
        replacement.setStackTrace(getStackTrace());
        return replacement;
    }

    private static boolean isConnectionLoss(final long ckr) {
        return ckr == CKR.SESSION_HANDLE_INVALID || ckr == CKR.SESSION_CLOSED || ckr == CKR.DEVICE_REMOVED
                || ckr == CKR.DEVICE_ERROR || ckr == CKR.TOKEN_NOT_PRESENT || ckr == CKR.USER_NOT_LOGGED_IN
                || ckr == CKR.CRYPTOKI_NOT_INITIALIZED;
    }
}
