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

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import org.pkcs11.jacknji11.CKR;
import org.pkcs11.jacknji11.CKRException;
import org.pkcs11.jacknji11.jna.JNANativeI;

import com.sun.jna.Function;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Platform;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

/**
 * Calls a PKCS#11 library through the function table that C_GetFunctionList returns.
 *
 * The native binding looks every function up by its name in the shared
 * library. The standard only asks a library to export C_GetFunctionList (and,
 * from 3.0, C_GetInterface): some libraries export nothing else, and the lookup
 * by name fails on them. This class gives the binding the same Java interface,
 * backed by the pointers of the CK_FUNCTION_LIST structure.
 *
 * Only the functions of that structure are reachable this way, which are all
 * the functions the binding declares.
 */
final class FunctionListBinding implements InvocationHandler {

    /** The members of CK_FUNCTION_LIST after its version field, in the order of the standard (pkcs11f.h). */
    private static final String[] FUNCTIONS = {
        "C_Initialize", "C_Finalize", "C_GetInfo", "C_GetFunctionList",
        "C_GetSlotList", "C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList", "C_GetMechanismInfo",
        "C_InitToken", "C_InitPIN", "C_SetPIN",
        "C_OpenSession", "C_CloseSession", "C_CloseAllSessions", "C_GetSessionInfo",
        "C_GetOperationState", "C_SetOperationState", "C_Login", "C_Logout",
        "C_CreateObject", "C_CopyObject", "C_DestroyObject", "C_GetObjectSize",
        "C_GetAttributeValue", "C_SetAttributeValue", "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal",
        "C_EncryptInit", "C_Encrypt", "C_EncryptUpdate", "C_EncryptFinal",
        "C_DecryptInit", "C_Decrypt", "C_DecryptUpdate", "C_DecryptFinal",
        "C_DigestInit", "C_Digest", "C_DigestUpdate", "C_DigestKey", "C_DigestFinal",
        "C_SignInit", "C_Sign", "C_SignUpdate", "C_SignFinal", "C_SignRecoverInit", "C_SignRecover",
        "C_VerifyInit", "C_Verify", "C_VerifyUpdate", "C_VerifyFinal", "C_VerifyRecoverInit", "C_VerifyRecover",
        "C_DigestEncryptUpdate", "C_DecryptDigestUpdate", "C_SignEncryptUpdate", "C_DecryptVerifyUpdate",
        "C_GenerateKey", "C_GenerateKeyPair", "C_WrapKey", "C_UnwrapKey", "C_DeriveKey",
        "C_SeedRandom", "C_GenerateRandom",
        "C_GetFunctionStatus", "C_CancelFunction", "C_WaitForSlotEvent",
    };

    private final String path;
    /** Held so that the library stays loaded: the function pointers below point into it. */
    private final NativeLibrary library;
    private final Map<String, Function> functions = new HashMap<>();

    private FunctionListBinding(final String path, final NativeLibrary library, final Pointer functionList) {
        this.path = path;
        this.library = library;
        // CK_FUNCTION_LIST starts with a CK_VERSION of two bytes. Cryptoki structures are packed
        // on Windows only; elsewhere the first pointer is aligned.
        long offset = Platform.isWindows() ? 2 : Native.POINTER_SIZE;
        for (final String name : FUNCTIONS) {
            final Pointer function = functionList.getPointer(offset);
            if (function != null) {
                functions.put(name, Function.getFunction(function));
            }
            offset += Native.POINTER_SIZE;
        }
    }

    /**
     * @param library the library, already loaded
     * @return true if the functions of the library can be looked up by name
     */
    static boolean exportsFunctions(final NativeLibrary library) {
        try {
            library.getFunction("C_Initialize");
            return true;
        } catch (UnsatisfiedLinkError e) {
            return false;
        }
    }

    /**
     * @param path path of the PKCS#11 shared library
     * @return the library seen through its function table
     * @throws P11Exception if the library has no usable C_GetFunctionList
     */
    static JNANativeI load(final String path) {
        final NativeLibrary library = NativeLibrary.getInstance(path);
        final PointerByReference list = new PointerByReference();
        final int rv;
        try {
            rv = library.getFunction("C_GetFunctionList").invokeInt(new Object[] { list });
        } catch (UnsatisfiedLinkError e) {
            throw new P11Exception("PKCS#11 library " + path + " does not export C_GetFunctionList");
        }
        if (rv != CKR.OK || list.getValue() == null) {
            throw new P11Exception("C_GetFunctionList of " + path, new CKRException(rv));
        }
        return (JNANativeI) Proxy.newProxyInstance(JNANativeI.class.getClassLoader(), new Class<?>[] { JNANativeI.class },
                new FunctionListBinding(path, library, list.getValue()));
    }

    @Override
    public Object invoke(final Object proxy, final Method method, final Object[] arguments) {
        if (method.getDeclaringClass() == Object.class) {
            switch (method.getName()) {
            case "hashCode":
                return System.identityHashCode(proxy);
            case "equals":
                return proxy == arguments[0];
            default:
                return "PKCS#11 function list of " + path + " (" + library.getName() + ")";
            }
        }
        final Function function = functions.get(method.getName());
        if (function == null) {
            // What a library answers for a function it does not have.
            return (int) CKR.FUNCTION_NOT_SUPPORTED;
        }
        return function.invoke(method.getReturnType(), arguments);
    }
}
