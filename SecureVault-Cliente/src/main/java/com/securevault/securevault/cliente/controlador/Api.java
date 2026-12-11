package com.securevault.securevault.cliente.controlador;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.ClientChannel;
import com.securevault.protocol.Json;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.protocol.ReadOnceSecret;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import javafx.application.Platform;

/** Acceso al Proxy y estado de la sesión. Las llamadas de red nunca corren en el hilo de JavaFX. */
public final class Api {
    private final ClientChannel channel;
    private final ExecutorService io = Executors.newSingleThreadExecutor(task -> {
        Thread thread = new Thread(task, "securevault-io");
        thread.setDaemon(true);
        return thread;
    });
    private long lastCall;
    private volatile String token;
    private long userId;
    private String username;
    private String role;
    private UUID session;

    public Api(ClientChannel channel) {
        this.channel = channel;
    }

    public Protocol.Response call(Operation operation, ObjectNode payload) throws Exception {
        return call(operation, payload, null, true);
    }

    /** Cada llamada consume su secreto. El Proxy limita a 10 peticiones por segundo, por eso se espacian. */
    public synchronized Protocol.Response call(Operation operation, ObjectNode payload, ReadOnceSecret secret,
            boolean withToken) throws Exception {
        long wait = lastCall + 120 - System.currentTimeMillis();
        if (wait > 0) {
            Thread.sleep(wait);
        }
        lastCall = System.currentTimeMillis();
        Protocol.Request request = new Protocol.Request(UUID.randomUUID(), lastCall, operation,
                withToken ? token : null, payload, secret == null ? new ReadOnceSecret(new byte[0]) : secret);
        return channel.request(request);
    }

    public <T> void async(Callable<T> work, Consumer<T> ok, Consumer<Throwable> fail) {
        io.execute(() -> {
            try {
                final T value = work.call();
                Platform.runLater(() -> ok.accept(value));
            } catch (Throwable error) {
                Platform.runLater(() -> fail.accept(error));
            }
        });
    }

    public void open(JsonNode data) {
        String jwt = Json.string(data, "token", 4096);
        JsonNode claims;
        try {
            claims = Json.parse(Base64.getUrlDecoder().decode(jwt.split("[.]")[1]));
        } catch (java.io.IOException ex) {
            throw new IllegalStateException("Token de sesión inválido", ex);
        }
        this.userId = Json.number(data, "userId");
        this.username = Json.string(data, "username", 100);
        this.role = Json.string(data, "role", 20);
        this.session = Json.uuid(claims, "jti");
        this.token = jwt;
    }

    public void clear() {
        token = null;
        userId = 0;
        username = null;
        role = null;
        session = null;
    }

    public boolean active() {
        return token != null;
    }

    public long userId() {
        return userId;
    }

    public String username() {
        return username;
    }

    public String role() {
        return role;
    }

    public UUID session() {
        return session;
    }
}
