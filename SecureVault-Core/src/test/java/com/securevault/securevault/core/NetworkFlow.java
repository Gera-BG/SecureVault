package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.ClientChannel;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Environment;
import com.securevault.protocol.Json;
import com.securevault.protocol.KeyFiles;
import com.securevault.protocol.OrderData;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.protocol.ReadOnceSecret;
import com.securevault.protocol.Signing;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

public final class NetworkFlow {
    private final ClientChannel channel;
    private final Map<String, Account> accounts;
    private long lastCall;

    private NetworkFlow() throws Exception {
        channel = new ClientChannel(new InetSocketAddress("127.0.0.1",
                Environment.port("SECUREVAULT_PROXY_PORT", 5000)),
                KeyFiles.pinnedProxy(Paths.get(Environment.required("SECUREVAULT_PROXY_PUBLIC")),
                        Environment.required("SECUREVAULT_PROXY_FINGERPRINT")));
        accounts = readAccounts(Paths.get(Environment.required("SECUREVAULT_FLOW_CREDENTIALS")));
    }

    public static void main(String[] args) throws Exception {
        new NetworkFlow().run();
    }

    private void run() throws Exception {
        for (Account account : accounts.values()) {
            login(account);
        }
        System.out.println("PASS 8/8 sesiones con contraseña, desafío y TOTP válido.");
        Account operator = accounts.get("operador1");
        Account supervisor = accounts.get("supervisor1");
        Account secondSupervisor = accounts.get("supervisor2");
        Account auditor = accounts.get("auditor1");
        register(operator);
        register(supervisor);
        register(secondSupervisor);
        expect(operator, Operation.GET_SECURITY_LOGS, Json.object(), null, 403);
        expect(auditor, Operation.GET_PENDING_ORDERS, Json.object(), null, 403);
        System.out.println("PASS RBAC aplicado en Core y llaves registradas con prueba de posesión.");
        ObjectNode first = create(operator, 5);
        ObjectNode second = create(operator, 1);
        rejectInconsistentToken(operator, first);
        expect(supervisor, Operation.GET_PENDING_ORDERS, Json.object(), null, 200);
        resolve(supervisor, first, true);
        resolve(secondSupervisor, second, false);
        require("AUTORIZADA".equals(expect(operator, Operation.GET_ORDER_STATUS, first, null, 200)
                .path("status").asText()), "estado autorización");
        require("RECHAZADA".equals(expect(operator, Operation.GET_ORDER_STATUS, second, null, 200)
                .path("status").asText()), "estado rechazo");
        System.out.println("PASS órdenes de 5 y 1 adjuntos, idempotencia, verificación, autorización y rechazo.");
        ObjectNode events = expect(auditor, Operation.GET_SECURITY_LOGS, Json.object(), null, 200);
        require(events.path("entries").size() > 0, "bitácora vacía");
        ObjectNode audit = expect(auditor, Operation.RUN_CRYPTO_AUDIT, Json.object(), null, 200);
        require(audit.path("intact").asBoolean() && audit.path("complete").asBoolean()
                && audit.path("total").asInt() > 0, "auditoría sana");
        int total = audit.path("total").asInt();
        System.out.println("PASS consulta y auditoría individual íntegra de " + total + " eventos.");
        auditFixture(auditor);
        for (Account account : accounts.values()) {
            expect(account, Operation.LOGOUT, Json.object(), null, 200);
        }
        expect(operator, Operation.GET_ORDER_STATUS, first, null, 401);
        System.out.println("PASS cierre de sesión y rechazo de token revocado.");
    }

    private void login(Account account) throws Exception {
        ObjectNode challenge = expect(null, Operation.LOGIN, Json.object().put("username", account.name),
                ReadOnceSecret.fromChars(account.password), 202);
        require(!challenge.has("token"), "token antes de MFA");
        ObjectNode data = proof(challenge);
        if ("operador1".equals(account.name)) {
            expect(null, Operation.VERIFY_LOGIN_MFA, data, new ReadOnceSecret(new byte[]{'X'}), 401);
        }
        ObjectNode session = expect(null, Operation.VERIFY_LOGIN_MFA, data, account.code(false), 200);
        account.token = Json.string(session, "token", 4096);
        account.id = Json.number(session, "userId");
        String expectedRole = account.name.replaceAll("[0-9]+$", "").toUpperCase(Locale.ROOT);
        require(expectedRole.equals(Json.string(session, "role", 12)), "rol inesperado");
        ObjectNode claims = Json.parse(Base64.getUrlDecoder().decode(account.token.split("[.]")[1]));
        account.session = Json.uuid(claims, "jti");
        expect(null, Operation.VERIFY_LOGIN_MFA, data, account.code(false), 401);
    }

    private void register(Account account) throws Exception {
        account.key = Crypto.rsa();
        byte[] pub = account.key.getPublic().getEncoded();
        ObjectNode data = Json.object().put("publicKey", pub).put("signature",
                Crypto.sign(account.key.getPrivate(), Signing.registerKey(account.id, account.session, pub)));
        expect(account, Operation.REGISTER_PUBLIC_KEY, data, null, 200);
        ObjectNode key = expect(account, Operation.GET_PUBLIC_KEY, Json.object(), null, 200);
        require(java.security.MessageDigest.isEqual(pub, Json.binary(key, "publicKey", 1024)), "registro de llave");
    }

    private ObjectNode create(Account operator, int files) throws Exception {
        List<OrderData.Document> documents = new ArrayList<>();
        for (int i = 0; i < files; i++) {
            documents.add(new OrderData.Document("respaldo" + (i + 1) + ".txt", "text/plain",
                    ("SECUREVAULT_LAB_DOCUMENT_" + i).getBytes(StandardCharsets.UTF_8)));
        }
        UUID id = UUID.randomUUID();
        OrderData order = new OrderData(id, new BigDecimal("29.99"), "SECUREVAULT_LAB_BENEFICIARIO", "Orden ficticia",
                System.currentTimeMillis(), documents);
        ObjectNode data = order.json().put("signature", Crypto.sign(operator.key.getPrivate(), order.canonical(operator.id)));
        if (files == 5) {
            expect(operator, Operation.CREATE_ORDER, data.deepCopy().put("description", "Texto distinto al firmado"),
                    null, 460);
        }
        expect(operator, Operation.CREATE_ORDER, data, null, 201);
        expect(operator, Operation.CREATE_ORDER, data, null, 200);
        return Json.object().put("orderId", id.toString());
    }

    private void rejectInconsistentToken(Account operator, ObjectNode order) throws Exception {
        String valid = operator.token;
        String[] parts = valid.split("[.]");
        ObjectNode claims = Json.parse(Base64.getUrlDecoder().decode(parts[1])).put("role", "AUDITOR");
        try {
            operator.token = parts[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(Json.encode(claims))
                    + "." + parts[2];
            expect(operator, Operation.GET_ORDER_STATUS, order, null, 401);
        } finally {
            operator.token = valid;
        }
        expect(operator, Operation.GET_ORDER_STATUS, order, null, 200);
        System.out.println("PASS Core rechazó contenido de orden y claims con firmas inconsistentes.");
    }

    private void auditFixture(Account auditor) throws Exception {
        String synchronization = System.getenv("SECUREVAULT_FLOW_SYNC");
        if (synchronization == null || synchronization.isEmpty()) {
            return;
        }
        Path directory = Paths.get(synchronization);
        Files.createFile(directory.resolve("audit-ready"));
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(20);
        while (!Files.exists(directory.resolve("fixture-applied"))) {
            require(System.nanoTime() < deadline, "No se recibió la confirmación del fixture");
            Thread.sleep(100);
        }
        ObjectNode audit = expect(auditor, Operation.RUN_CRYPTO_AUDIT, Json.object(), null, 200);
        require(audit.path("complete").asBoolean() && !audit.path("intact").asBoolean(), "Alerta de cadena");
        boolean inconsistent = false;
        boolean laterUntrusted = false;
        for (com.fasterxml.jackson.databind.JsonNode event : audit.path("entries")) {
            long sequence = event.path("sequence").asLong();
            if (sequence == 2L) {
                inconsistent = !event.path("local").asBoolean() && event.path("link").asBoolean()
                        && !event.path("stored").equals(event.path("computed"));
            }
            if (sequence == 3L) {
                laterUntrusted = event.path("local").asBoolean() && !event.path("trusted").asBoolean();
            }
        }
        require(inconsistent && laterUntrusted, "La auditoría debía identificar la fila y la confianza posterior");
        System.out.println("PASS alerta: secuencia 2 inconsistente y secuencia 3 válida localmente, sin confianza acumulada.");
    }

    private void resolve(Account supervisor, ObjectNode order, boolean authorize) throws Exception {
        ObjectNode details = expect(supervisor, Operation.GET_ORDER_DETAILS, order, null, 200);
        require(details.path("integrityValid").asBoolean() && details.path("verification").size() > 0,
                "verificación adjuntos");
        ObjectNode verified = expect(supervisor, Operation.VERIFY_ORDER_SIGNATURE, order, null, 200);
        require(verified.path("signatureValid").asBoolean(), "verificación firma");
        String reason = authorize ? null : "Rechazo ficticio solicitado por la prueba";
        ObjectNode initiation = order.deepCopy();
        if (reason != null) {
            initiation.put("reason", reason);
        }
        ObjectNode challenge = expect(supervisor, authorize ? Operation.INIT_AUTHORIZE_ORDER : Operation.INIT_REJECT_ORDER,
                initiation, null, 202);
        ObjectNode presence = proof(challenge).put("orderId", order.path("orderId").asText());
        expect(supervisor, Operation.VERIFY_RESOLUTION_MFA, presence, supervisor.code(true), 200);
        String decision = authorize ? "AUTORIZADA" : "RECHAZADA";
        byte[] canonical = Signing.resolution(supervisor.id, Json.uuid(order, "orderId"),
                Json.uuid(challenge, "challengeId"), decision, Json.binary(challenge, "evaluatedHash", 32), reason);
        ObjectNode resolution = presence.put("signature", Crypto.sign(supervisor.key.getPrivate(), canonical));
        if (reason != null) {
            resolution.put("reason", reason);
        }
        Operation operation = authorize ? Operation.AUTHORIZE_ORDER : Operation.REJECT_ORDER;
        expect(supervisor, operation, resolution, null, 200);
        expect(supervisor, operation, resolution, null, 409);
    }

    private ObjectNode expect(Account actor, Operation operation, ObjectNode data, ReadOnceSecret secret, int expected)
            throws Exception {
        long delay = lastCall + 120 - System.currentTimeMillis();
        if (delay > 0) {
            Thread.sleep(delay);
        }
        lastCall = System.currentTimeMillis();
        Protocol.Request request = new Protocol.Request(UUID.randomUUID(), lastCall, operation,
                actor == null ? null : actor.token, data, secret == null ? new ReadOnceSecret(new byte[0]) : secret);
        Protocol.Response result = channel.request(request);
        require(result.code == expected, operation + " debía devolver " + expected + " y devolvió " + result.code);
        return result.payload;
    }

    private static void require(boolean condition, String text) {
        if (!condition) {
            throw new AssertionError(text);
        }
    }

    private static ObjectNode proof(ObjectNode challenge) {
        return Json.object().put("challengeId", challenge.path("challengeId").asText())
                .put("proof", challenge.path("proof").asText());
    }

    private static Map<String, Account> readAccounts(Path path) throws Exception {
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        Map<String, Account> accounts = new LinkedHashMap<>();
        for (int i = 0; i + 2 < lines.size(); i++) {
            String line = lines.get(i);
            if (line.matches("(operador|supervisor|auditor)[1-3]")) {
                accounts.put(line, new Account(line, lines.get(i + 1).substring("  password: ".length()).toCharArray(),
                        seed(lines.get(i + 2).substring("  TOTP Base32: ".length()))));
            }
        }
        require(accounts.size() == 8, "El fixture debe tener ocho cuentas de laboratorio");
        return accounts;
    }

    private static byte[] seed(String base32) {
        byte[] output = new byte[20];
        int held = 0;
        int bits = 0;
        int index = 0;
        for (char symbol : base32.toCharArray()) {
            int digit = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(symbol);
            require(digit >= 0, "Base32 inválido");
            held = (held << 5) | digit;
            bits += 5;
            if (bits >= 8) {
                output[index++] = (byte) (held >> (bits - 8));
                bits -= 8;
            }
        }
        require(index == output.length, "Longitud Base32 inválida");
        return output;
    }

    private static final class Account {
        final String name;
        final char[] password;
        final byte[] seed;
        long period;
        String token;
        long id;
        UUID session;
        KeyPair key;

        Account(String name, char[] password, byte[] seed) {
            this.name = name;
            this.password = password;
            this.seed = seed;
        }

        ReadOnceSecret code(boolean fresh) throws Exception {
            long current = System.currentTimeMillis() / 30000L;
            if (fresh && current <= period) {
                Thread.sleep((period + 1) * 30000L - System.currentTimeMillis() + 350);
                current = System.currentTimeMillis() / 30000L;
            }
            if (!fresh && period > 0) {
                return new ReadOnceSecret(Totp.at(seed, period));
            }
            period = current;
            return new ReadOnceSecret(Totp.at(seed, period));
        }
    }
}
