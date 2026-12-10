package com.securevault.protocol;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class ReadOnceSecret implements AutoCloseable {
    private byte[] bytes;

    public ReadOnceSecret(byte[] ownedBytes) {
        this.bytes = ownedBytes;
    }

    public static ReadOnceSecret fromChars(char[] ownedChars) throws CharacterCodingException {
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(ownedChars));
            byte[] result = new byte[buffer.remaining()];
            buffer.get(result);
            if (buffer.hasArray()) {
                Arrays.fill(buffer.array(), (byte) 0);
            }
            return new ReadOnceSecret(result);
        } finally {
            Arrays.fill(ownedChars, '\0');
        }
    }

    public synchronized byte[] take() {
        if (bytes == null) {
            throw new IllegalStateException("Secreto consumido");
        }
        byte[] result = bytes;
        bytes = null;
        return result;
    }

    public static char[] decode(byte[] bytes) throws CharacterCodingException {
        CharBuffer buffer = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
        char[] result = new char[buffer.remaining()];
        buffer.get(result);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), '\0');
        }
        return result;
    }

    @Override
    public synchronized void close() {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
            bytes = null;
        }
    }
}
