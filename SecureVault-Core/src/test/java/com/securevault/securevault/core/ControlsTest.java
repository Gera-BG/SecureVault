package com.securevault.securevault.core;

import com.securevault.protocol.Canonical;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.MachineChannel;
import com.securevault.protocol.OrderData;
import com.securevault.protocol.ReadOnceSecret;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.UUID;
import org.junit.Test;
import static org.junit.Assert.*;

public class ControlsTest {
    @Test
    public void bindsM2mPayloadAndRejectsReplay() throws Exception {
        MachineChannel sender = new MachineChannel("test", Crypto.random(32));
        MachineChannel receiverWrongKey = new MachineChannel("test", Crypto.random(32));
        byte[] frame = sender.seal(MachineChannel.REQUEST, UUID.randomUUID(), new byte[]{1, 2, 3});
        assertThrows(GeneralSecurityException.class, () -> receiverWrongKey.open(frame, null));
        try (MachineChannel.Message message = sender.open(frame, null)) {
            assertArrayEquals(new byte[]{1, 2, 3}, message.payload);
        }
        assertThrows(GeneralSecurityException.class, () -> sender.open(frame, null));
    }

    @Test
    public void bindsCiphertextToResourceAndField() throws Exception {
        StorageCipher cipher = new StorageCipher(Crypto.random(32));
        byte[] clear = "Ficticio".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = cipher.encrypt("amount", "test-order", clear);
        assertFalse(Arrays.equals(clear, encrypted));
        assertArrayEquals(clear, cipher.decrypt("amount", "test-order", encrypted));
        assertThrows(GeneralSecurityException.class, () -> cipher.decrypt("amount", "other-order", encrypted));
        assertThrows(GeneralSecurityException.class, () -> cipher.decrypt("description", "test-order", encrypted));
    }

    @Test
    public void tokensAndOrderSignaturesBindTheContent() throws Exception {
        KeyPair key = Crypto.rsa();
        Jwt issuer = new Jwt(key);
        String token = issuer.issue(1L, "OPERADOR");
        assertEquals("OPERADOR", issuer.verify(token).role);
        String[] chunks = token.split("[.]");
        byte[] claims = java.util.Base64.getUrlDecoder().decode(chunks[1]);
        String alteredClaims = new String(claims, StandardCharsets.UTF_8).replace("OPERADOR", "AUDITOR");
        String inconsistent = chunks[0] + "." + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(alteredClaims.getBytes(StandardCharsets.UTF_8)) + "." + chunks[2];
        assertThrows(Fault.class, () -> issuer.verify(inconsistent));
        byte[] before = new Canonical("SecureVault:test").text("original").encode();
        byte[] after = new Canonical("SecureVault:test").text("modificado").encode();
        byte[] signature = Crypto.sign(key.getPrivate(), before);
        assertTrue(Crypto.verify(key.getPublic(), before, signature));
        assertFalse(Crypto.verify(key.getPublic(), after, signature));
    }

    @Test
    public void observesRfcTotpVectorAndPreventsReuse() throws Exception {
        byte[] seed = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        byte[] code = Totp.at(seed, 1);
        assertArrayEquals("287082".getBytes(StandardCharsets.US_ASCII), code);
        assertEquals(1, Totp.verify(seed, code, 1, -1));
        assertEquals(-1, Totp.verify(seed, code, 1, 1));
    }

    @Test
    public void orderDocumentsAreBoundedAndImmutable() throws Exception {
        byte[] file = new byte[]{1, 2, 3};
        OrderData.Document document = new OrderData.Document("prueba.txt", "text/plain", file);
        file[0] = 4;
        assertArrayEquals(new byte[]{1, 2, 3}, document.data());
        long now = Instant.now().toEpochMilli();
        UUID id = UUID.randomUUID();
        for (int size = 1; size <= 5; size++) {
            OrderData data = new OrderData(id, BigDecimal.ONE, "Beneficiario", "Descripción", now,
                    Collections.nCopies(size, document));
            assertArrayEquals(data.canonical(42), OrderData.fromJson(data.json()).canonical(42));
        }
        for (int size : new int[]{0, 6}) {
            assertThrows(IllegalArgumentException.class, () -> new OrderData(id, BigDecimal.ONE, "Beneficiario",
                    "Descripción", now, Collections.nCopies(size, document)));
        }
        assertThrows(IllegalArgumentException.class, () -> new OrderData.Document("../archivo", "text/plain", file));
    }

    @Test
    public void secretsCanOnlyBeTakenOnce() throws Exception {
        char[] chars = {'3', '1'};
        try (ReadOnceSecret secret = ReadOnceSecret.fromChars(chars)) {
            assertArrayEquals(new char[2], chars);
            byte[] value = secret.take();
            try {
                assertArrayEquals(new byte[]{'3','1'}, value);
                assertThrows(IllegalStateException.class, secret::take);
            } finally {
                Arrays.fill(value, (byte) 0);
            }
        }
    }

    @Test
    public void auditReportsLocalAndLinkFailuresSeparately() throws Exception {
        byte[] zero = new byte[32];
        Audit.Event original = new Audit.Event("first", 1, null, "LOGIN", "CORE", null, null, "200",
                "Texto de prueba", 100L, 1, zero, null);
        byte[] stored = original.calculate();
        Audit.Event changed = new Audit.Event("first", 1, null, "LOGIN", "CORE", null, null, "503",
                "Texto de prueba", 100L, 1, zero, stored);
        assertFalse(changed.localValid());
        assertTrue(changed.linksTo(null));
        Audit.Event next = new Audit.Event("third", 3, null, "LOGIN", "CORE", null, null, "200",
                "Texto de prueba", 101L, 1, stored, zero);
        assertFalse(next.linksTo(changed));
    }
}
