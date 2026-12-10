package com.securevault.protocol;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.UUID;

public final class HybridChannel {
    private static final byte REQUEST = 1;
    private static final byte RESPONSE = 2;
    private static final int HEADER = 26;
    private static final int WRAPPED = 256;
    private static final int IV = 12;
    private static final int TAG = 16;

    private HybridChannel() {}

    static byte[] request(Protocol.Request request, PublicKey proxy, byte[] key)
            throws IOException, GeneralSecurityException {
        byte[] plaintext = request.encode();
        try {
            return seal(header(REQUEST, request.id, request.timestamp), Crypto.wrap(proxy, key), key, plaintext);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    public static Exchange receive(byte[] frame, PrivateKey proxy) throws GeneralSecurityException {
        if (frame.length < HEADER + WRAPPED + IV + TAG) {
            throw new GeneralSecurityException("Trama híbrida incompleta");
        }
        ByteBuffer header = ByteBuffer.wrap(frame);
        if (header.get() != Protocol.VERSION || header.get() != REQUEST) {
            throw new GeneralSecurityException("Cabecera inválida");
        }
        UUID id = new UUID(header.getLong(), header.getLong());
        long sent = header.getLong();
        if (!ReplayWindow.fresh(sent, System.currentTimeMillis())) {
            throw new GeneralSecurityException("Trama fuera de vigencia");
        }
        byte[] key = Crypto.unwrap(proxy, Arrays.copyOfRange(frame, HEADER, HEADER + WRAPPED));
        try {
            return new Exchange(id, sent, key, open(frame, HEADER + WRAPPED, key));
        } catch (GeneralSecurityException | RuntimeException error) {
            Arrays.fill(key, (byte) 0);
            throw error;
        }
    }

    public static final class Exchange implements AutoCloseable {
        public final UUID id;
        public final long timestamp;
        public final byte[] request;
        private final byte[] key;

        private Exchange(UUID id, long timestamp, byte[] key, byte[] request) {
            this.id = id;
            this.timestamp = timestamp;
            this.request = request;
            this.key = key;
        }

        public byte[] respond(byte[] plaintext) throws GeneralSecurityException {
            return seal(header(RESPONSE, id, timestamp), new byte[0], key, plaintext);
        }

        @Override
        public void close() {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(request, (byte) 0);
        }
    }

    static byte[] response(byte[] frame, UUID id, long sent, byte[] key) throws GeneralSecurityException {
        if (frame.length < HEADER + IV + TAG || !Arrays.equals(header(RESPONSE, id, sent),
                Arrays.copyOf(frame, HEADER))) {
            throw new GeneralSecurityException("Correlación de respuesta inválida");
        }
        return open(frame, HEADER, key);
    }

    private static byte[] header(byte kind, UUID id, long sent) {
        return ByteBuffer.allocate(HEADER).put((byte) Protocol.VERSION).put(kind)
                .putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).putLong(sent).array();
    }

    private static byte[] seal(byte[] header, byte[] wrapped, byte[] key, byte[] plaintext)
            throws GeneralSecurityException {
        byte[] iv = Crypto.random(IV);
        byte[] encrypted = Crypto.aes(true, key, iv, header, plaintext);
        return ByteBuffer.allocate(header.length + wrapped.length + IV + encrypted.length)
                .put(header).put(wrapped).put(iv).put(encrypted).array();
    }

    private static byte[] open(byte[] frame, int offset, byte[] key) throws GeneralSecurityException {
        return Crypto.aes(false, key, Arrays.copyOfRange(frame, offset, offset + IV),
                Arrays.copyOf(frame, HEADER), Arrays.copyOfRange(frame, offset + IV, frame.length));
    }
}
