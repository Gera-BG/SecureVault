package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Canonical;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import com.securevault.protocol.Signing;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

final class SigningKeys {
    private final byte[] bindingKey;

    SigningKeys(byte[] bindingKey) {
        this.bindingKey = bindingKey.clone();
    }

    Result get(Connection connection, Auth.Session session) throws Exception {
        Key key = active(connection, session.user.id);
        ObjectNode data = Json.object();
        if (key != null) {
            data.put("keyId", key.id).put("publicKey", key.encoded).put("fingerprint", key.digest);
        }
        return Result.ok(data, session.user.id);
    }

    Result register(Connection connection, ObjectNode payload, Auth.Session session) throws Exception {
        byte[] encoded = Json.binary(payload, "publicKey", 1024);
        PublicKey chosen = Crypto.publicRsa(encoded);
        byte[] canonical = Signing.registerKey(session.user.id, UUID.fromString(session.claims.jti), encoded);
        if (!MessageDigest.isEqual(chosen.getEncoded(), encoded)
                || !Crypto.verify(chosen, canonical, Json.binary(payload, "signature", 256))) {
            throw new Fault(460, "Prueba de posesión inválida");
        }
        Key current = active(connection, session.user.id);
        byte[] digest = Crypto.sha256(encoded);
        if (current != null) {
            if (MessageDigest.isEqual(current.digest, digest)) {
                return get(connection, session);
            }
            if (!payload.hasNonNull("rotationSignature")
                    || !Crypto.verify(current.publicKey(), canonical, Json.binary(payload, "rotationSignature", 256))) {
                throw new Fault(460, "La llave anterior debe autorizar el reemplazo");
            }
        }
        if (Sql.query(connection, "SELECT id_llave FROM llave_publica WHERE huella_digital=?", ResultSet::next, digest)) {
            throw new Fault(409, "Llave ya registrada");
        }
        if (current != null) {
            Sql.update(connection, "UPDATE llave_publica SET activa=0,fecha_revocacion=? WHERE id_llave=?",
                    Sql.time(System.currentTimeMillis()), current.id);
        }
        try {
            Sql.update(connection, "INSERT INTO llave_publica "
                    + "(id_usuario,llave_publica,huella_digital,mac_vinculacion) VALUES (?,?,?,?)",
                    session.user.id, encoded, digest, mac(session.user.id, encoded, digest));
        } catch (SQLException error) {
            if (error.getErrorCode() == 1062) {
                throw new Fault(409, "Llave ya registrada");
            }
            throw error;
        }
        return get(connection, session);
    }

    Key active(Connection connection, long user) throws Exception {
        return Sql.query(connection, "SELECT * FROM llave_publica WHERE id_usuario=? AND activa=1", rows -> {
            if (!rows.next()) {
                return null;
            }
            Key key = verified(rows);
            if (rows.next()) {
                throw new Fault(461, "Más de una llave activa");
            }
            return key;
        }, user);
    }

    Key historical(Connection connection, long user, long id) throws Exception {
        return Sql.query(connection, "SELECT * FROM llave_publica WHERE id_usuario=? AND id_llave=?",
                rows -> rows.next() ? verified(rows) : null, user, id);
    }

    private Key verified(ResultSet row) throws Exception {
        long user = row.getLong("id_usuario");
        byte[] key = row.getBytes("llave_publica");
        byte[] digest = row.getBytes("huella_digital");
        if (!MessageDigest.isEqual(digest, Crypto.sha256(key))
                || !MessageDigest.isEqual(row.getBytes("mac_vinculacion"), mac(user, key, digest))) {
            throw new Fault(461, "Vinculación de llave inválida");
        }
        return new Key(row.getLong("id_llave"), key, digest);
    }

    private byte[] mac(long user, byte[] key, byte[] digest) throws Exception {
        return Crypto.hmac("HmacSHA256", bindingKey,
                new Canonical("SecureVault:key-binding").number(user).bytes(key).bytes(digest).encode());
    }

    static final class Key {
        final long id;
        final byte[] encoded;
        final byte[] digest;

        Key(long id, byte[] encoded, byte[] digest) {
            this.id = id;
            this.encoded = encoded;
            this.digest = digest;
        }

        PublicKey publicKey() throws Exception {
            return Crypto.publicRsa(encoded);
        }
    }
}
