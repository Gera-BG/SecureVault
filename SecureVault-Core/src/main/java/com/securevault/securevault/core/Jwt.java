package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

final class Jwt {
    private static final String HEADER = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9";
    private static final Base64.Encoder ENCODE = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODE = Base64.getUrlDecoder();
    private static final long VALID_SECONDS = 900L;
    private final KeyPair keys;

    Jwt(KeyPair keys) {
        this.keys = keys;
    }

    String issue(long user, String role) throws IOException, GeneralSecurityException {
        long now = Instant.now().getEpochSecond();
        byte[] claims = Json.encode(Json.object().put("iss", "SecureVault-Core").put("aud", "SecureVault")
                .put("sub", Long.toString(user)).put("role", role).put("iat", now)
                .put("exp", now + VALID_SECONDS).put("jti", UUID.randomUUID().toString()));
        String signed = HEADER + "." + ENCODE.encodeToString(claims);
        return signed + "." + ENCODE.encodeToString(Crypto.sign(keys.getPrivate(), ascii(signed)));
    }

    Claims verify(String token) throws Fault, GeneralSecurityException {
        if (token == null || token.length() > 4096) {
            throw Fault.credentials();
        }
        String[] parts = token.split("[.]", -1);
        if (parts.length != 3 || !HEADER.equals(parts[0])) {
            throw Fault.credentials();
        }
        try {
            byte[] signature = canonicalDecode(parts[2]);
            if (!Crypto.verify(keys.getPublic(), ascii(parts[0] + "." + parts[1]), signature)) {
                throw Fault.credentials();
            }
            ObjectNode node = Json.parse(canonicalDecode(parts[1]));
            long created = Json.number(node, "iat");
            long expires = Json.number(node, "exp");
            long now = Instant.now().getEpochSecond();
            long user = Long.parseLong(Json.string(node, "sub", 20));
            String role = Json.string(node, "role", 15);
            if (!"SecureVault-Core".equals(Json.string(node, "iss", 20))
                    || !"SecureVault".equals(Json.string(node, "aud", 20)) || user <= 0
                    || created <= 0 || created > now || expires <= now || expires - created != VALID_SECONDS) {
                throw Fault.credentials();
            }
            return new Claims(user, role, Json.uuid(node, "jti").toString(), expires);
        } catch (IOException | IllegalArgumentException invalid) {
            throw Fault.credentials();
        }
    }

    private static byte[] canonicalDecode(String segment) {
        byte[] value = DECODE.decode(segment);
        if (!ENCODE.encodeToString(value).equals(segment)) {
            throw new IllegalArgumentException();
        }
        return value;
    }

    private static byte[] ascii(String value) {
        return value.getBytes(StandardCharsets.US_ASCII);
    }

    static final class Claims {
        final long user;
        final String role;
        final String jti;
        final long expires;

        Claims(long user, String role, String jti, long expires) {
            this.user = user;
            this.role = role;
            this.jti = jti;
            this.expires = expires;
        }
    }
}
