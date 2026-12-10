package com.securevault.protocol;

import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

public final class Frames {
    public static final int MAX = Environment.number("SECUREVAULT_FRAME_MAX", 12 * 1024 * 1024, 1024, 12 * 1024 * 1024);
    public static final int CONNECT_MS = Environment.number("SECUREVAULT_CONNECT_MS", 5000, 1000, 15000);
    public static final int READ_MS = Environment.number("SECUREVAULT_READ_MS", 10000, 1000, 60000);
    public static final int AUDIT_MS = Environment.number("SECUREVAULT_AUDIT_MS", 60000, READ_MS, 90000);

    private Frames() {}

    public static byte[] read(Socket socket, int timeout) throws IOException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);
        InputStream input = socket.getInputStream();
        byte[] prefix = new byte[4];
        readFully(socket, input, prefix, deadline);
        int length = ByteBuffer.wrap(prefix).getInt();
        if (length <= 0 || length > MAX) {
            throw new SizeException();
        }
        byte[] data = new byte[length];
        readFully(socket, input, data, deadline);
        return data;
    }

    private static void readFully(Socket socket, InputStream input, byte[] buffer, long deadline) throws IOException {
        int offset = 0;
        while (offset < buffer.length) {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) {
                throw new SocketTimeoutException();
            }
            socket.setSoTimeout((int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
            int read = input.read(buffer, offset, buffer.length - offset);
            if (read == -1) {
                throw new EOFException("Trama incompleta");
            }
            offset += read;
        }
    }

    public static void write(Socket socket, byte[] data) throws IOException {
        if (data.length <= 0 || data.length > MAX) {
            throw new SizeException();
        }
        DataOutputStream stream = new DataOutputStream(socket.getOutputStream());
        stream.writeInt(data.length);
        stream.write(data);
        stream.flush();
    }

    public static final class SizeException extends IOException {
        private SizeException() {
            super("Trama fuera de límite");
        }
    }
}
