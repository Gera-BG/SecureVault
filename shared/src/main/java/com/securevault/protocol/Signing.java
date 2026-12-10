package com.securevault.protocol;

import java.util.UUID;

public final class Signing {
    private Signing() {}

    public static byte[] registerKey(long account, UUID session, byte[] encodedKey) {
        return new Canonical("SecureVault:register-key").number(account).text(session.toString())
                .bytes(encodedKey).encode();
    }

    public static byte[] resolution(long account, UUID order, UUID challenge, String decision,
            byte[] evaluated, String reason) {
        return new Canonical("SecureVault:resolution").number(account).text(order.toString())
                .text(challenge.toString()).text(decision).bytes(evaluated).text(reason).encode();
    }
}
