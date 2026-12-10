package com.securevault.protocol;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

public final class ReplayWindow {
    public static final long WINDOW_MS = 30000L;
    private final Map<UUID, Long> seen = new HashMap<>();
    private final int limit;

    public ReplayWindow(int limit) {
        this.limit = limit;
    }

    public static boolean fresh(long sent, long now) {
        return sent >= now - WINDOW_MS && sent <= now + WINDOW_MS;
    }

    public synchronized boolean accept(UUID nonce, long sent, long now) {
        if (!fresh(sent, now)) {
            return false;
        }
        if (seen.size() >= limit || seen.size() % 64 == 0) {
            seen.values().removeIf(expiry -> expiry < now);
        }
        if (seen.size() >= limit || seen.containsKey(nonce)) {
            return false;
        }
        seen.put(nonce, sent + WINDOW_MS);
        return true;
    }
}
