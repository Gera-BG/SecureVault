package com.securevault.protocol;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class Canonical {
    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    private final DataOutputStream out = new DataOutputStream(buffer);

    public Canonical(String domain) {
        text(domain);
        number(1);
    }

    public Canonical text(String value) {
        return bytes(value == null ? null : value.getBytes(StandardCharsets.UTF_8));
    }

    public Canonical bytes(byte[] value) {
        try {
            out.writeInt(value == null ? -1 : value.length);
            if (value != null) {
                out.write(value);
            }
            return this;
        } catch (IOException impossible) {
            throw new AssertionError(impossible);
        }
    }

    public Canonical number(long value) {
        try {
            out.writeLong(value);
            return this;
        } catch (IOException impossible) {
            throw new AssertionError(impossible);
        }
    }

    public byte[] encode() {
        return buffer.toByteArray();
    }
}
