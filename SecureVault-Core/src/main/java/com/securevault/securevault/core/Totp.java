package com.securevault.securevault.core;

import com.securevault.protocol.Crypto;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

final class Totp {
    static long verify(byte[] seed, byte[] code, long period, long last) throws GeneralSecurityException {
        if (code.length != 6) {
            return -1;
        }
        long matching = -1;
        for (long candidate = period - 1; candidate <= period + 1; candidate++) {
            byte[] expected = at(seed, candidate);
            if (MessageDigest.isEqual(expected, code) && candidate > last) {
                matching = candidate;
            }
            Arrays.fill(expected, (byte) 0);
        }
        return matching;
    }

    static byte[] at(byte[] seed, long period) throws GeneralSecurityException {
        byte[] mac = Crypto.hmac("HmacSHA1", seed, ByteBuffer.allocate(8).putLong(period).array());
        int offset = mac[mac.length - 1] & 0x0f;
        int number = (ByteBuffer.wrap(mac).getInt(offset) & Integer.MAX_VALUE) % 1000000;
        Arrays.fill(mac, (byte) 0);
        byte[] value = new byte[6];
        for (int i = value.length - 1; i >= 0; i--) {
            value[i] = (byte) ('0' + number % 10);
            number /= 10;
        }
        return value;
    }
}
