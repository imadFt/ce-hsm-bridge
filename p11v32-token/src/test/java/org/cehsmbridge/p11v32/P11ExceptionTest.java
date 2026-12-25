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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamClass;
import java.security.ProviderException;
import java.security.SignatureException;

import org.junit.Test;
import org.pkcs11.jacknji11.CKR;
import org.pkcs11.jacknji11.CKRException;

/**
 * A client of the CA (the CLI, a remote EJB client) does not have the classes of this token: an exception that reaches
 * it must be made of Java classes only.
 */
public class P11ExceptionTest {

    @Test
    public void isSerializedAsAJavaExceptionWithTheSameMessage() throws Exception {
        final P11Exception original = new P11Exception("C_SignInit", new CKRException(CKR.MECHANISM_INVALID));
        final Object read = roundTrip(original);
        assertSame(ProviderException.class, read.getClass());
        assertEquals(original.getMessage(), ((ProviderException) read).getMessage());
        assertTrue(original.getMessage().contains("MECHANISM_INVALID"));
        assertNull("the jacknji11 cause is not sent", ((ProviderException) read).getCause());
        assertEquals(original.getStackTrace().length, ((ProviderException) read).getStackTrace().length);
    }

    @Test
    public void asTheCauseOfASignatureFailureOnlyJavaClassesAreSent() throws Exception {
        final SignatureException failure = new SignatureException("signature failed",
                new P11Exception("C_SignInit", new CKRException(CKR.MECHANISM_INVALID)));
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(failure);
        }
        // Reads as a client would, refusing every class that is not part of Java.
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray())) {
            @Override
            protected Class<?> resolveClass(final ObjectStreamClass desc) throws IOException, ClassNotFoundException {
                assertFalse("class sent to the client: " + desc.getName(),
                        desc.getName().startsWith("org.cehsmbridge.") || desc.getName().startsWith("org.pkcs11."));
                return super.resolveClass(desc);
            }
        }) {
            final SignatureException read = (SignatureException) in.readObject();
            assertSame(ProviderException.class, read.getCause().getClass());
        }
    }

    private static Object roundTrip(final Object object) throws IOException, ClassNotFoundException {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(object);
        }
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            return in.readObject();
        }
    }
}
