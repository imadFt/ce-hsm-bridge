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

import org.cehsmbridge.p11v32.Pkcs11V32CryptoToken;

/**
 * Makes the PKCS#11 3.2 crypto token known to the crypto token factory.
 *
 * The factory only knows a fixed list of crypto token classes, and the method
 * that adds one is visible inside its package only. This class therefore
 * lives in that package.
 */
public final class Pkcs11V32Registration {

    /** Name shown where a crypto token type is chosen. */
    public static final String DISPLAY_NAME = "PKCS#11 v3.2";

    private Pkcs11V32Registration() {
    }

    /** @return true if the crypto token type is available after the call. */
    public static synchronized boolean register() {
        final CryptoTokenFactory factory = CryptoTokenFactory.instance();
        final String className = Pkcs11V32CryptoToken.class.getName();
        return factory.getAvailableCryptoToken(className) != null || factory.addAvailableCryptoToken(className, DISPLAY_NAME, true, true);
    }
}
