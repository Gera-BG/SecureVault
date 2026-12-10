package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Canonical;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import com.securevault.protocol.OrderData;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.Signing;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

final class Orders {
    private static final String ORDER = "SELECT * FROM `orden` WHERE id_orden=?";
    private final StorageCipher cipher;
    private final SigningKeys keys;
    private final Auth auth;

    Orders(StorageCipher cipher, SigningKeys keys, Auth auth) {
        this.cipher = cipher;
        this.keys = keys;
        this.auth = auth;
    }

    Result create(Connection connection, ObjectNode payload, Auth.Session session) throws Exception {
        OrderData data = OrderData.fromJson(payload);
        long user = session.user.id;
        byte[] canonical = data.canonical(user);
        byte[] digest = Crypto.sha256(canonical);
        byte[] signature = Json.binary(payload, "signature", 256);
        String id = data.id.toString();
        Stored stored = find(connection, id, false);
        if (stored != null) {
            return checkRetry(stored, user, signature, digest);
        }
        long now = System.currentTimeMillis();
        if (data.created < now - 86400000L || data.created > now + 30000L) {
            throw new Fault(422, "Fecha de la orden fuera de vigencia");
        }
        SigningKeys.Key key = keys.active(connection, user);
        if (key == null || !Crypto.verify(key.publicKey(), canonical, signature)) {
            throw new Fault(460, "Firma de la orden inválida");
        }
        try {
            Sql.update(connection, "INSERT INTO `orden` (id_orden,id_operador,id_llave_operador,monto_cifrado,"
                    + "beneficiario_cifrado,descripcion_cifrada,hash_solicitud,firma_operador,fecha_creacion) "
                    + "VALUES (?,?,?,?,?,?,?,?,?)", id, user, key.id, encryptText("amount", id, data.amount.toPlainString()),
                    encryptText("beneficiary", id, data.beneficiary), encryptText("description", id, data.description),
                    digest, signature, Sql.time(data.created));
        } catch (SQLException error) {
            if (error.getErrorCode() == 1062) {
                return checkRetry(find(connection, id, false), user, signature, digest);
            }
            throw error;
        }
        int position = 0;
        for (OrderData.Document document : data.documents) {
            String context = id + "/" + (++position);
            Sql.update(connection, "INSERT INTO documento_respaldo (id_orden,posicion,nombre_archivo_cifrado,"
                    + "tipo_archivo,tamano_bytes,contenido_cifrado,hash_documento) VALUES (?,?,?,?,?,?,?)",
                    id, position, encryptText("document-name", context, document.name), document.type, document.size(),
                    cipher.encrypt("document", context, document.data()), document.digest());
        }
        return new Result(201, "Orden registrada", Json.object().put("orderId", id)
                .put("status", "PENDIENTE"), user, false);
    }

    private static Result checkRetry(Stored stored, long user, byte[] signature, byte[] digest) throws Fault {
        if (stored == null || stored.operator != user || stored.version != 1
                || !MessageDigest.isEqual(stored.signature, signature) || !MessageDigest.isEqual(stored.digest, digest)) {
            throw new Fault(409, "Identificador de orden en conflicto");
        }
        return Result.ok(stored.summary(), user);
    }

    Result list(Connection connection, ObjectNode payload, Auth.Session session) throws Exception {
        String after = payload.hasNonNull("after") ? Json.uuid(payload, "after").toString() : "";
        ObjectNode data = Json.object();
        ArrayNode items = data.putArray("entries");
        String cursor = Sql.query(connection, "SELECT id_orden,id_operador,estado,fecha_creacion FROM `orden` "
                + "WHERE estado='PENDIENTE' AND id_operador<>? AND id_orden>? ORDER BY id_orden LIMIT 101", rows -> {
                    String previous = null;
                    while (rows.next()) {
                        if (items.size() == 100) {
                            return previous;
                        }
                        previous = rows.getString("id_orden");
                        items.add(Json.object().put("orderId", previous).put("operatorId", rows.getLong("id_operador"))
                                .put("status", rows.getString("estado")).put("created", Sql.millis(rows, "fecha_creacion")));
                    }
                    return null;
                }, session.user.id, after);
        if (cursor != null) {
            data.put("nextAfter", cursor);
        }
        return Result.ok(data, session.user.id);
    }

    Result status(Connection connection, ObjectNode payload, Auth.Session session) throws Exception {
        Stored stored = require(connection, payload, false);
        if ("OPERADOR".equals(session.user.role) && stored.operator != session.user.id) {
            throw new Fault(404, "Orden no encontrada");
        }
        return Result.ok(stored.summary(), session.user.id);
    }

    Result inspect(Connection connection, ObjectNode payload, Auth.Session session, boolean includeDocuments)
            throws Exception {
        Stored stored = require(connection, payload, false);
        ensurePending(stored, session);
        Evaluation evaluation = evaluate(connection, stored);
        ObjectNode response = stored.summary();
        response.put("signatureValid", evaluation.authentic).put("integrityValid", evaluation.valid())
                .put("evaluatedHash", evaluation.evaluated);
        response.set("verification", evaluation.documents);
        if (includeDocuments) {
            response.set("order", evaluation.data.json());
            response.put("operatorSignature", stored.signature).put("storedHash", stored.digest);
            if (evaluation.publicKey != null) {
                response.put("operatorPublicKey", evaluation.publicKey);
            }
        }
        return evaluation.valid() ? Result.ok(response, session.user.id)
                : new Result(evaluation.authentic ? 461 : 460, "Se detectó una inconsistencia criptográfica",
                        response, session.user.id, false);
    }

    Result initResolution(Connection connection, ObjectNode payload, Auth.Session session, boolean authorize)
            throws Exception {
        Stored stored = require(connection, payload, true);
        ensurePending(stored, session);
        if (keys.active(connection, session.user.id) == null) {
            throw new Fault(409, "Registra primero una llave de firma");
        }
        Evaluation evaluation = evaluate(connection, stored);
        if (authorize && !evaluation.valid()) {
            throw new Fault(460, "Orden inválida para autorización");
        }
        String type = authorize ? "AUTORIZACION" : "RECHAZO";
        String reason = reason(payload, authorize);
        byte[] context = context(type, reason, evaluation.evaluated);
        ObjectNode response = auth.issue(connection, session.user.id, stored.id, session.claims.jti, context, type);
        response.put("orderId", stored.id).put("evaluatedHash", evaluation.evaluated);
        return new Result(202, "Se requiere MFA de resolución", response, session.user.id, false);
    }

    Result verifyMfa(Connection connection, Protocol.Request request, Auth.Session session) throws Exception {
        Auth.Challenge challenge = auth.require(connection, request.payload, session.user, session.claims.jti);
        if (challenge.order == null || "LOGIN".equals(challenge.type)) {
            throw Fault.forbidden();
        }
        if (!auth.checkCode(connection, request, session.user, challenge)) {
            return Result.denied(session.user.id);
        }
        return Result.ok(Json.object().put("challengeId", challenge.id).put("expiresAt", challenge.expires),
                session.user.id);
    }

    Result resolve(Connection connection, ObjectNode payload, Auth.Session session, boolean authorize)
            throws Exception {
        Stored stored = require(connection, payload, true);
        ensurePending(stored, session);
        Auth.Challenge challenge = auth.require(connection, payload, session.user, session.claims.jti);
        String expected = authorize ? "AUTORIZACION" : "RECHAZO";
        String decision = authorize ? "AUTORIZADA" : "RECHAZADA";
        if (!stored.id.equals(challenge.order) || !expected.equals(challenge.type)
                || !"VALIDADO".equals(challenge.state) || challenge.expires <= System.currentTimeMillis()) {
            throw Fault.credentials();
        }
        String reason = reason(payload, authorize);
        Evaluation evaluation = evaluate(connection, stored);
        if (!MessageDigest.isEqual(context(expected, reason, evaluation.evaluated), challenge.content)
                || authorize && !evaluation.valid()) {
            throw new Fault(461, "Ya no coincide el contenido evaluado");
        }
        long user = session.user.id;
        byte[] canonical = Signing.resolution(user, UUID.fromString(stored.id), UUID.fromString(challenge.id),
                decision, evaluation.evaluated, reason);
        byte[] signature = Json.binary(payload, "signature", 256);
        SigningKeys.Key key = keys.active(connection, user);
        if (key == null || !Crypto.verify(key.publicKey(), canonical, signature)) {
            throw new Fault(460, "Firma del supervisor inválida");
        }
        byte[] reasonCipher = reason == null ? null : encryptText("rejection", stored.id, reason);
        Sql.update(connection, "INSERT INTO resolucion (id_orden,id_supervisor,id_llave_supervisor,id_desafio,"
                + "tipo_resolucion,motivo_rechazo_cifrado,hash_contenido_evaluado,firma_supervisor) VALUES (?,?,?,?,?,?,?,?)",
                stored.id, user, key.id, challenge.id, decision, reasonCipher, evaluation.evaluated, signature);
        Sql.update(connection, "UPDATE `orden` SET estado=? WHERE id_orden=?", decision, stored.id);
        Auth.consume(connection, challenge.id);
        return Result.ok(stored.summary().put("status", decision), user);
    }

    private static String reason(ObjectNode payload, boolean authorize) {
        if (authorize) {
            if (payload.hasNonNull("reason")) {
                throw new IllegalArgumentException("Una autorización no lleva motivo de rechazo");
            }
            return null;
        }
        return OrderData.text(Json.string(payload, "reason", 3000), 3000, 12000);
    }

    private static byte[] context(String type, String reason, byte[] evaluated) throws Exception {
        return Crypto.sha256(new Canonical("SecureVault:resolution-challenge").text(type).text(reason)
                .bytes(evaluated).encode());
    }

    private static void ensurePending(Stored stored, Auth.Session session) throws Fault {
        if (stored.operator == session.user.id) {
            throw Fault.forbidden();
        }
        if (!"PENDIENTE".equals(stored.status)) {
            throw new Fault(409, "La orden ya se resolvió");
        }
    }

    private static Stored require(Connection connection, ObjectNode payload, boolean lock) throws Exception {
        Stored order = find(connection, Json.uuid(payload, "orderId").toString(), lock);
        if (order == null) {
            throw new Fault(404, "Orden no encontrada");
        }
        return order;
    }

    private static Stored find(Connection connection, String id, boolean lock) throws Exception {
        return Sql.query(connection, lock ? ORDER + " FOR UPDATE" : ORDER,
                row -> row.next() ? new Stored(row) : null, id);
    }

    private Evaluation evaluate(Connection connection, Stored stored) throws Exception {
        try {
            List<OrderData.Document> files = new ArrayList<>(5);
            ArrayNode results = Json.object().putArray("results");
            Canonical references = new Canonical("SecureVault:stored-document-references");
            boolean intact = Sql.query(connection, "SELECT * FROM documento_respaldo WHERE id_orden=? ORDER BY posicion",
                    rows -> {
                        int position = 0;
                        boolean valid = true;
                        while (rows.next()) {
                            int declared = rows.getInt("posicion");
                            String resource = stored.id + "/" + declared;
                            String name = decryptText("document-name", resource, rows.getBytes("nombre_archivo_cifrado"));
                            byte[] bytes = cipher.decrypt("document", resource, rows.getBytes("contenido_cifrado"));
                            OrderData.Document file = new OrderData.Document(name, rows.getString("tipo_archivo"), bytes);
                            byte[] saved = rows.getBytes("hash_documento");
                            int size = rows.getInt("tamano_bytes");
                            boolean local = declared == ++position && size == bytes.length
                                    && MessageDigest.isEqual(saved, file.digest());
                            files.add(file);
                            results.add(Json.object().put("position", declared).put("name", name).put("valid", local));
                            references.number(declared).number(size).bytes(saved);
                            valid &= local;
                        }
                        return valid;
                    }, stored.id);
            OrderData data = new OrderData(UUID.fromString(stored.id),
                    new BigDecimal(decryptText("amount", stored.id, stored.amount)),
                    decryptText("beneficiary", stored.id, stored.beneficiary),
                    decryptText("description", stored.id, stored.description), stored.created, files);
            byte[] canonical = data.canonical(stored.operator);
            SigningKeys.Key key = keys.historical(connection, stored.operator, stored.key);
            boolean authentic = key != null && stored.version == 1 && MessageDigest.isEqual(stored.digest, Crypto.sha256(canonical))
                    && Crypto.verify(key.publicKey(), canonical, stored.signature);
            byte[] evaluated = Crypto.sha256(new Canonical("SecureVault:evaluated-order").bytes(canonical)
                    .number(stored.key).number(stored.version).bytes(stored.digest).bytes(stored.signature)
                    .bytes(references.encode()).encode());
            return new Evaluation(data, results, intact, authentic, evaluated, key == null ? null : key.encoded);
        } catch (IllegalArgumentException | GeneralSecurityException malformed) {
            throw new Fault(461, "No se puede verificar el contenido guardado");
        }
    }

    private byte[] encryptText(String field, String resource, String value) throws Exception {
        return cipher.encrypt(field, resource, value.getBytes(StandardCharsets.UTF_8));
    }

    private String decryptText(String field, String resource, byte[] value) throws Exception {
        return new String(cipher.decrypt(field, resource, value), StandardCharsets.UTF_8);
    }

    private static final class Evaluation {
        final OrderData data;
        final ArrayNode documents;
        final boolean intact;
        final boolean authentic;
        final byte[] evaluated;
        final byte[] publicKey;

        Evaluation(OrderData data, ArrayNode documents, boolean intact, boolean authentic, byte[] evaluated, byte[] publicKey) {
            this.data = data;
            this.documents = documents;
            this.intact = intact;
            this.authentic = authentic;
            this.evaluated = evaluated;
            this.publicKey = publicKey;
        }

        boolean valid() {
            return intact && authentic;
        }
    }

    private static final class Stored {
        final String id;
        final long operator;
        final long key;
        final long created;
        final String status;
        final int version;
        final byte[] amount;
        final byte[] beneficiary;
        final byte[] description;
        final byte[] digest;
        final byte[] signature;

        Stored(ResultSet row) throws SQLException {
            id = row.getString("id_orden");
            operator = row.getLong("id_operador");
            key = row.getLong("id_llave_operador");
            created = Sql.millis(row, "fecha_creacion");
            status = row.getString("estado");
            version = row.getInt("version_formato_firma");
            amount = row.getBytes("monto_cifrado");
            beneficiary = row.getBytes("beneficiario_cifrado");
            description = row.getBytes("descripcion_cifrada");
            digest = row.getBytes("hash_solicitud");
            signature = row.getBytes("firma_operador");
        }

        ObjectNode summary() {
            return Json.object().put("orderId", id).put("operatorId", operator)
                    .put("status", status).put("created", created);
        }
    }
}
