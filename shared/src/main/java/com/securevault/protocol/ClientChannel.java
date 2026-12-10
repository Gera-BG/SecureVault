package com.securevault.protocol;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Arrays;

public final class ClientChannel {
    private final InetSocketAddress address;
    private final PublicKey proxyKey;

    public ClientChannel(InetSocketAddress address, PublicKey proxyKey) {
        this.address = address;
        this.proxyKey = proxyKey;
    }

    public Protocol.Response request(Protocol.Request request) throws IOException, GeneralSecurityException {
        byte[] key = Crypto.random(32);
        try (Socket socket = new Socket(); Protocol.Request owned = request) {
            byte[] frame = HybridChannel.request(owned, proxyKey, key);
            socket.connect(address, Frames.CONNECT_MS);
            Frames.write(socket, frame);
            int timeout = request.operation == Protocol.Operation.RUN_CRYPTO_AUDIT ? Frames.AUDIT_MS : Frames.READ_MS;
            byte[] response = HybridChannel.response(Frames.read(socket, timeout), request.id, request.timestamp, key);
            try {
                return Protocol.Response.decode(response, request.id);
            } finally {
                Arrays.fill(response, (byte) 0);
            }
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
}
