package com.securevault.protocol;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.UUID;

public final class Protocol {
    public static final int VERSION = 1;

    private Protocol() {}

    public enum Operation {
        LOGIN, VERIFY_LOGIN_MFA, LOGOUT, GET_PUBLIC_KEY, REGISTER_PUBLIC_KEY,
        CREATE_ORDER, GET_PENDING_ORDERS, GET_ORDER_DETAILS, VERIFY_ORDER_SIGNATURE, GET_ORDER_STATUS,
        INIT_AUTHORIZE_ORDER, INIT_REJECT_ORDER, VERIFY_RESOLUTION_MFA, AUTHORIZE_ORDER, REJECT_ORDER,
        GET_SECURITY_LOGS, RUN_CRYPTO_AUDIT, CANCEL_CHALLENGE, REPORT_SECURITY_EVENT
    }

    public static final class Request implements AutoCloseable {
        public final UUID id;
        public final long timestamp;
        public final Operation operation;
        public final String token;
        public final ObjectNode payload;
        public final ReadOnceSecret secret;

        public Request(UUID id, long timestamp, Operation operation, String token,
                ObjectNode payload, ReadOnceSecret secret) {
            this.id = id;
            this.timestamp = timestamp;
            this.operation = operation;
            this.token = token;
            this.payload = payload;
            this.secret = secret;
        }

        byte[] encode() throws IOException {
            byte[] bytes = secret.take();
            try (WipeableBuffer encoded = new WipeableBuffer()) {
                if (bytes.length > SecretBuffer.LIMIT) {
                    throw new IOException("Secreto fuera de límite");
                }
                try (JsonGenerator output = Json.writer(encoded)) {
                    output.writeStartObject();
                    output.writeNumberField("version", VERSION);
                    output.writeStringField("requestId", id.toString());
                    output.writeNumberField("timestamp", timestamp);
                    output.writeStringField("operation", operation.name());
                    output.writeStringField("token", token);
                    output.writeFieldName("payload");
                    Json.tree(output, payload);
                    if (bytes.length > 0) {
                        output.writeBinaryField("secret", bytes);
                    }
                    output.writeEndObject();
                }
                return encoded.toByteArray();
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        }

        public static Request decode(byte[] data) throws IOException {
            ObjectNode node = Json.object();
            try (JsonParser parser = Json.parser(data); SecretBuffer credential = new SecretBuffer()) {
                if (parser.nextToken() != JsonToken.START_OBJECT) {
                    throw new IOException("Se esperaba una petición JSON");
                }
                JsonToken next;
                while ((next = parser.nextToken()) == JsonToken.FIELD_NAME) {
                    String name = parser.currentName();
                    JsonToken type = parser.nextToken();
                    if ("secret".equals(name)) {
                        if (type != JsonToken.VALUE_STRING) {
                            throw new IOException("Formato de secreto inválido");
                        }
                        parser.readBinaryValue(credential);
                    } else {
                        node.set(name, Json.field(parser));
                    }
                }
                if (next != JsonToken.END_OBJECT || parser.nextToken() != null || Json.number(node, "version") != VERSION) {
                    throw new IOException("Petición o versión inválida");
                }
                UUID id = Json.uuid(node, "requestId");
                long timestamp = Json.number(node, "timestamp");
                Operation operation = Operation.valueOf(Json.string(node, "operation", 40));
                String token = node.path("token").isNull() ? null : Json.string(node, "token", 4096);
                return new Request(id, timestamp, operation, token, Json.child(node, "payload"),
                        new ReadOnceSecret(credential.bytes()));
            }
        }

        @Override
        public void close() {
            secret.close();
        }
    }

    private static final class WipeableBuffer extends ByteArrayOutputStream {
        @Override
        public void close() {
            Arrays.fill(buf, (byte) 0);
        }
    }

    private static final class SecretBuffer extends OutputStream {
        static final int LIMIT = 1024;
        private final byte[] data = new byte[LIMIT];
        private int length;

        @Override
        public void write(int value) throws IOException {
            if (length == LIMIT) {
                throw new IOException("Secreto fuera de límite");
            }
            data[length++] = (byte) value;
        }

        @Override
        public void write(byte[] value, int start, int size) throws IOException {
            if (size > LIMIT - length) {
                throw new IOException("Secreto fuera de límite");
            }
            System.arraycopy(value, start, data, length, size);
            length += size;
        }

        byte[] bytes() {
            return Arrays.copyOf(data, length);
        }

        @Override
        public void close() {
            Arrays.fill(data, (byte) 0);
        }
    }

    public static final class Response {
        public final UUID id;
        public final int code;
        public final boolean success;
        public final String message;
        public final ObjectNode payload;

        public Response(UUID id, int code, String message, ObjectNode payload) {
            this.id = id;
            this.code = code;
            this.success = code >= 200 && code < 300;
            this.message = message;
            this.payload = payload;
        }

        public static Response status(UUID id, int code, String message) {
            return new Response(id, code, message, Json.object());
        }

        public byte[] encode() throws IOException {
            ObjectNode node = Json.object().put("version", VERSION).put("requestId", id.toString())
                    .put("code", code).put("success", success).put("message", message);
            node.set("payload", payload);
            return Json.encode(node);
        }

        public static Response decode(byte[] data, UUID expected) throws IOException {
            ObjectNode node = Json.parse(data);
            UUID id = Json.uuid(node, "requestId");
            long code = Json.number(node, "code");
            JsonNode success = node.path("success");
            if (Json.number(node, "version") != VERSION || !id.equals(expected)
                    || code < 200 || code > 599 || !success.isBoolean()
                    || success.booleanValue() != (code < 300)) {
                throw new IOException("Respuesta inválida");
            }
            return new Response(id, (int) code, Json.string(node, "message", 240), Json.child(node, "payload"));
        }
    }
}
