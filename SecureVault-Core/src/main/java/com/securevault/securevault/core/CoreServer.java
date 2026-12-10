package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Frames;
import com.securevault.protocol.Json;
import com.securevault.protocol.MachineChannel;
import com.securevault.protocol.Protocol;
import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

final class CoreServer {
    private final MachineChannel machine;
    private final VaultService vault;
    private final AtomicLong lastTransportEvent = new AtomicLong(0);

    CoreServer(MachineChannel machine, VaultService vault) {
        this.machine = machine;
        this.vault = vault;
    }

    void handle(Socket socket) throws IOException, GeneralSecurityException {
        byte[] incoming = Frames.read(socket, Frames.READ_MS);
        try (MachineChannel.Message message = machine.open(incoming, null)) {
            Protocol.Response response;
            if (message.kind == MachineChannel.PROXY_EVENT) {
                response = proxyEvent(message.payload);
            } else {
                try (Protocol.Request request = Protocol.Request.decode(message.payload)) {
                    response = vault.handle(request);
                }
            }
            byte[] content = response.encode();
            try {
                byte[] sealed = machine.seal(MachineChannel.RESPONSE, message.nonce, content);
                try {
                    Frames.write(socket, sealed);
                } finally {
                    Arrays.fill(sealed, (byte) 0);
                }
            } finally {
                Arrays.fill(content, (byte) 0);
            }
        } catch (GeneralSecurityException invalid) {
            long now = System.currentTimeMillis();
            long last = lastTransportEvent.get();
            if (now - last >= 1000 && lastTransportEvent.compareAndSet(last, now)) {
                vault.diagnostic(null, "M2M_DENEGADO", "CORE", null, 462);
            }
        } finally {
            Arrays.fill(incoming, (byte) 0);
        }
    }

    private Protocol.Response proxyEvent(byte[] payload) throws IOException {
        ObjectNode data = Json.parse(payload);
        UUID id = Json.uuid(data, "id");
        String event = Json.string(data, "event", 40);
        int code;
        switch (event) {
            case "REPLAY_CLIENTE":
                code = 463;
                break;
            case "TRAMA_INVALIDA":
                code = 413;
                break;
            case "CANAL_CLIENTE_INVALIDO":
            case "SOLICITUD_INVALIDA":
                code = 400;
                break;
            default:
                return Protocol.Response.status(id, 400, "Evento no reconocido");
        }
        return vault.diagnostic(null, event, "PROXY", null, code)
                ? Protocol.Response.status(id, 200, "Evento registrado")
                : Protocol.Response.status(id, 503, "Registro no disponible");
    }
}
