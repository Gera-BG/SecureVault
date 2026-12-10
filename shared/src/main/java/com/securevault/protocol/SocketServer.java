package com.securevault.protocol;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Map;
import java.util.HashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class SocketServer {
    private final Map<String, Integer> counts = new HashMap<>();
    private long window;
    private long lastRejected = Long.MIN_VALUE;
    private final boolean limitByIp;
    private final int requestsPerSecond;

    public SocketServer(boolean limitByIp) {
        this.limitByIp = limitByIp;
        requestsPerSecond = Environment.number("SECUREVAULT_REQUESTS_PER_SECOND", 10, 1, 100);
    }

    @FunctionalInterface
    public interface Handler {
        void handle(Socket socket) throws Exception;
    }

    public void run(ServerSocket server, Handler handler) throws IOException {
        ThreadPoolExecutor workers = new ThreadPoolExecutor(8, 8, 0L,
                TimeUnit.MILLISECONDS, new SynchronousQueue<Runnable>());
        ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1);
        timer.setRemoveOnCancelPolicy(true);
        try {
            while (!server.isClosed()) {
                Socket socket = server.accept();
                if (limitByIp && !allow(socket.getInetAddress().getHostAddress())) {
                    if (lastRejected != window) {
                        lastRejected = window;
                        System.err.println("Conexión rechazada por límite de solicitudes");
                    }
                    close(socket);
                    continue;
                }
                try {
                    workers.execute(() -> {
                        ScheduledFuture<?> expiry = timer.schedule(() -> close(socket),
                                Frames.AUDIT_MS + 3L * Frames.CONNECT_MS, TimeUnit.MILLISECONDS);
                        try (Socket request = socket) {
                            request.setSoTimeout(Frames.READ_MS);
                            handler.handle(request);
                        } catch (Exception error) {
                            // Never print request bodies or exception messages to operational logs.
                            if (!(error instanceof IOException || error instanceof java.security.GeneralSecurityException
                                    || error instanceof IllegalArgumentException)) {
                                System.err.println("Error procesando la conexión: " + error.getClass().getSimpleName());
                            }
                        } finally {
                            expiry.cancel(false);
                        }
                    });
                } catch (RejectedExecutionException saturated) {
                    close(socket);
                }
            }
        } finally {
            workers.shutdownNow();
            timer.shutdownNow();
        }
    }

    boolean allow(String ip) {
        long current = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime());
        if (window != current) {
            counts.clear();
            window = current;
        }
        Integer count = counts.get(ip);
        if ((count == null && counts.size() >= 4096) || (count != null && count >= requestsPerSecond)) {
            return false;
        }
        counts.put(ip, count == null ? 1 : count + 1);
        return true;
    }

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // No additional recovery is needed for a rejected connection.
        }
    }
}
