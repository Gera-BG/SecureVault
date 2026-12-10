package com.securevault.protocol;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.*;

public class ProtocolTest {
    @Test
    public void jsonRoundTripKeepsCredentialOutOfTheParsedPayload() throws Exception {
        byte[] fixture = new byte[]{'1', '2', '3', '4', '5', '6'};
        UUID id = UUID.randomUUID();
        try (Protocol.Request request = new Protocol.Request(id, System.currentTimeMillis(), Protocol.Operation.LOGIN,
                null, Json.object().put("username", "operador1"), new ReadOnceSecret(fixture.clone()))) {
            byte[] wire = request.encode();
            try (Protocol.Request decoded = Protocol.Request.decode(wire)) {
                assertEquals(id, decoded.id);
                assertEquals("operador1", decoded.payload.path("username").asText());
                assertFalse(decoded.payload.has("secret"));
                byte[] received = decoded.secret.take();
                try {
                    assertArrayEquals(fixture, received);
                } finally {
                    Arrays.fill(received, (byte) 0);
                }
            } finally {
                Arrays.fill(wire, (byte) 0);
            }
        }
    }

    @Test
    public void rejectsDuplicateJsonProperties() {
        String value = "{\"version\":1,\"version\":1}";
        assertThrows(java.io.IOException.class, () -> Protocol.Request.decode(value.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    public void rejectsNonPositiveAndOversizeFramesBeforeReadingBody() throws Exception {
        for (int invalid : new int[]{0, -1, Frames.MAX + 1}) {
            try (Socket socket = input(ByteBuffer.allocate(4).putInt(invalid).array())) {
                assertThrows(Frames.SizeException.class, () -> Frames.read(socket, 1000));
            }
        }
    }

    @Test
    public void readsCompleteFramesAndRejectsTruncation() throws Exception {
        try (Socket socket = input(new byte[]{0, 0, 0, 2, 1, 2})) {
            assertArrayEquals(new byte[]{1, 2}, Frames.read(socket, 1000));
        }
        try (Socket socket = input(new byte[]{0, 0, 0, 2, 1})) {
            assertThrows(EOFException.class, () -> Frames.read(socket, 1000));
        }
    }

    private static Socket input(byte[] bytes) {
        return new Socket() {
            private final ByteArrayInputStream body = new ByteArrayInputStream(bytes);

            @Override
            public InputStream getInputStream() {
                return body;
            }

            @Override
            public void setSoTimeout(int milliseconds) {}
        };
    }
}
