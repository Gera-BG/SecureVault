package com.securevault.securevault.core;

import com.securevault.protocol.Canonical;
import com.securevault.protocol.Crypto;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.Arrays;

final class StorageCipher {
    private static final byte VERSION = 1;
    private static final byte KEY_ID = 1;
    private final byte[] key;

    StorageCipher(byte[] key) {
        this.key = key.clone();
    }

    byte[] encrypt(String field, String resource, byte[] data) throws GeneralSecurityException {
        byte[] iv = Crypto.random(12);
        byte[] cipher = Crypto.aes(true, key, iv, aad(field, resource), data);
        return ByteBuffer.allocate(14 + cipher.length).put(VERSION).put(KEY_ID).put(iv).put(cipher).array();
    }

    byte[] decrypt(String field, String resource, byte[] value) throws GeneralSecurityException {
        if (value.length < 30 || value[0] != VERSION || value[1] != KEY_ID) {
            throw new GeneralSecurityException("Formato de almacenamiento inválido");
        }
        return Crypto.aes(false, key, Arrays.copyOfRange(value, 2, 14), aad(field, resource),
                Arrays.copyOfRange(value, 14, value.length));
    }

    private static byte[] aad(String field, String resource) {
        return new Canonical("SecureVault:storage").number(KEY_ID).text(field).text(resource).encode();
    }
}
