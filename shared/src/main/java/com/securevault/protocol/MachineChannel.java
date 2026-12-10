package com.securevault.protocol;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class MachineChannel {
    public static final byte REQUEST = 1;
    public static final byte RESPONSE = 2;
    public static final byte PROXY_EVENT = 3;
    private static final int MAC_BYTES = 32;
    private final byte[] identifier;
    private final SecretKeySpec key;
    private final ReplayWindow requests = new ReplayWindow(8192);

    public MachineChannel(String accessKeyId, byte[] key) {
        if (!accessKeyId.matches("[A-Za-z0-9_-]{1,64}") || key.length != 32) {
            throw new IllegalArgumentException("Configuración M2M inválida");
        }
        this.identifier = accessKeyId.getBytes(StandardCharsets.US_ASCII);
        this.key = new SecretKeySpec(key, "HmacSHA256");
    }

    public static MachineChannel fromEnvironment() {
        byte[] key = Crypto.environmentKey("SECUREVAULT_PSK");
        try {
            return new MachineChannel(Environment.required("SECUREVAULT_ACCESS_KEY_ID"), key);
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
        }
    }

    public byte[] seal(byte kind, UUID nonce, byte[] payload) throws GeneralSecurityException {
        ByteBuffer buffer = ByteBuffer.allocate(27 + identifier.length + payload.length + MAC_BYTES);
        buffer.put((byte) Protocol.VERSION).put(kind).put((byte) identifier.length).put(identifier)
                .putLong(System.currentTimeMillis()).putLong(nonce.getMostSignificantBits())
                .putLong(nonce.getLeastSignificantBits()).put(payload);
        buffer.put(mac(buffer.array(), buffer.position()));
        return buffer.array();
    }

    public Message open(byte[] envelope, UUID expectedResponse) throws GeneralSecurityException {
        int header = 27 + identifier.length;
        if (envelope.length <= header + MAC_BYTES) {
            throw new GeneralSecurityException("Envoltorio M2M inválido");
        }
        ByteBuffer buffer = ByteBuffer.wrap(envelope);
        byte version = buffer.get();
        byte kind = buffer.get();
        int idSize = buffer.get();
        byte[] id = new byte[identifier.length];
        buffer.get(id);
        long sent = buffer.getLong();
        UUID nonce = new UUID(buffer.getLong(), buffer.getLong());
        int signedSize = envelope.length - MAC_BYTES;
        byte[] tag = java.util.Arrays.copyOfRange(envelope, signedSize, envelope.length);
        if (version != Protocol.VERSION || idSize != id.length || !MessageDigest.isEqual(identifier, id)
                || !MessageDigest.isEqual(tag, mac(envelope, signedSize))) {
            throw new GeneralSecurityException("Autenticación M2M fallida");
        }
        long now = System.currentTimeMillis();
        if (expectedResponse == null) {
            if ((kind != REQUEST && kind != PROXY_EVENT) || !requests.accept(nonce, sent, now)) {
                throw new GeneralSecurityException("Mensaje M2M inválido, vencido o repetido");
            }
        } else if (kind != RESPONSE || !expectedResponse.equals(nonce) || !ReplayWindow.fresh(sent, now)) {
            throw new GeneralSecurityException("Respuesta M2M inválida");
        }
        return new Message(kind, nonce, java.util.Arrays.copyOfRange(envelope, header, signedSize));
    }

    private byte[] mac(byte[] data, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        mac.update(data, 0, length);
        return mac.doFinal();
    }

    public static final class Message implements AutoCloseable {
        public final byte kind;
        public final UUID nonce;
        public final byte[] payload;

        private Message(byte kind, UUID nonce, byte[] payload) {
            this.kind = kind;
            this.nonce = nonce;
            this.payload = payload;
        }

        @Override
        public void close() {
            java.util.Arrays.fill(payload, (byte) 0);
        }
    }
}
