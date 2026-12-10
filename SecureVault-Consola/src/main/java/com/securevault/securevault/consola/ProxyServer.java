package com.securevault.securevault.consola;

import com.securevault.protocol.Frames;
import com.securevault.protocol.HybridChannel;
import com.securevault.protocol.Json;
import com.securevault.protocol.MachineChannel;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.ReplayWindow;
import com.securevault.protocol.Tls;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.UUID;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

final class ProxyServer {
    private final ReplayWindow replay = new ReplayWindow(8192);
    private final PrivateKey key;
    private final MachineChannel machine;
    private final SSLContext tls;
    private final InetSocketAddress core;

    ProxyServer(PrivateKey key, MachineChannel machine, SSLContext tls, InetSocketAddress core) {
        this.key = key;
        this.machine = machine;
        this.tls = tls;
        this.core = core;
    }

    void handle(Socket socket) throws IOException, GeneralSecurityException {
        try (HybridChannel.Exchange exchange = HybridChannel.receive(Frames.read(socket, Frames.READ_MS), key)) {
            long now = System.currentTimeMillis();
            Protocol.Response response;
            if (!replay.accept(exchange.id, exchange.timestamp, now)) {
                response = Protocol.Response.status(exchange.id, 463, "Petición repetida o vencida");
                report("REPLAY_CLIENTE");
            } else {
                response = forward(exchange);
            }
            byte[] contents = response.encode();
            try {
                Frames.write(socket, exchange.respond(contents));
            } finally {
                Arrays.fill(contents, (byte) 0);
            }
        } catch (Frames.SizeException invalid) {
            report("TRAMA_INVALIDA");
        } catch (GeneralSecurityException invalid) {
            report("CANAL_CLIENTE_INVALIDO");
        }
    }

    private Protocol.Response forward(HybridChannel.Exchange exchange) {
        Protocol.Operation operation;
        try (Protocol.Request request = Protocol.Request.decode(exchange.request)) {
            if (request.operation == Protocol.Operation.REPORT_SECURITY_EVENT
                    || !request.id.equals(exchange.id) || request.timestamp != exchange.timestamp) {
                report("SOLICITUD_INVALIDA");
                return Protocol.Response.status(exchange.id, 403, "Petición denegada");
            }
            operation = request.operation;
        } catch (IOException | IllegalArgumentException invalid) {
            report("SOLICITUD_INVALIDA");
            return Protocol.Response.status(exchange.id, 400, "Petición inválida");
        }
        try {
            int timeout = operation == Protocol.Operation.RUN_CRYPTO_AUDIT ? Frames.AUDIT_MS : Frames.READ_MS;
            return relay(MachineChannel.REQUEST, exchange.request, exchange.id, timeout);
        } catch (SocketTimeoutException timeout) {
            return Protocol.Response.status(exchange.id, 408, "Tiempo de espera agotado");
        } catch (IOException | GeneralSecurityException | IllegalArgumentException failure) {
            return Protocol.Response.status(exchange.id, 503, "Servicio no disponible");
        }
    }

    private void report(String event) {
        try {
            UUID id = UUID.randomUUID();
            byte[] data = Json.encode(Json.object().put("event", event).put("id", id.toString()));
            relay(MachineChannel.PROXY_EVENT, data, id, Frames.CONNECT_MS);
        } catch (IOException | GeneralSecurityException | IllegalArgumentException errors) {
            System.err.println("Evento Proxy: " + event);
        }
    }

    private Protocol.Response relay(byte kind, byte[] payload, UUID id, int timeout)
            throws IOException, GeneralSecurityException {
        UUID nonce = UUID.randomUUID();
        try (SSLSocket socket = Tls.connect(tls, core)) {
            byte[] sealed = machine.seal(kind, nonce, payload);
            try {
                Frames.write(socket, sealed);
            } finally {
                Arrays.fill(sealed, (byte) 0);
            }
            byte[] incoming = Frames.read(socket, timeout);
            try (MachineChannel.Message response = machine.open(incoming, nonce)) {
                return Protocol.Response.decode(response.payload, id);
            } finally {
                Arrays.fill(incoming, (byte) 0);
            }
        }
    }
}
