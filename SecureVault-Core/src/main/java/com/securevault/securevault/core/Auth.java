package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import com.securevault.protocol.Protocol;
import com.securevault.protocol.ReadOnceSecret;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

final class Auth {
    private static final String ACCOUNT = "SELECT u.*,r.nombre AS perfil FROM usuario u JOIN rol r "
            + "ON r.id_rol=u.id_rol WHERE ";
    private static final long CHALLENGE_MS = 120000L;
    private static final byte[] DECOY_SALT = Crypto.random(16);
    private static final int ITERATIONS = 600000;
    private final byte[] mfaKey;
    private final Jwt jwt;
    private final Map<String, Attempt> attempts = new HashMap<>();

    Auth(byte[] mfaKey, Jwt jwt) {
        this.mfaKey = mfaKey.clone();
        this.jwt = jwt;
    }

    Result login(Connection connection, Protocol.Request request) throws Exception {
        String username = Json.string(request.payload, "username", 50);
        if (!username.matches("[a-zA-Z0-9_.-]{1,50}") || !reserveAttempt(username)) {
            return Result.denied(null);
        }
        User observed = Sql.query(connection, ACCOUNT + "u.username=?", Auth::readUser, username);
        byte[] bytes = request.secret.take();
        byte[] actual = null;
        char[] password = null;
        try {
            if (bytes.length == 0) {
                return Result.denied(null);
            }
            password = ReadOnceSecret.decode(bytes);
            actual = Crypto.derive(password, observed == null ? DECOY_SALT : observed.salt,
                    observed == null ? ITERATIONS : observed.iterations);
            if (observed == null || !observed.active || !MessageDigest.isEqual(observed.password, actual)) {
                return Result.denied(null);
            }
            User user = user(connection, observed.id);
            if (user == null || !user.active || !MessageDigest.isEqual(user.password, observed.password)
                    || !MessageDigest.isEqual(user.salt, observed.salt) || user.iterations != observed.iterations) {
                return Result.denied(null);
            }
            resetAttempts(username);
            Sql.update(connection, "UPDATE desafio_mfa SET estado='CANCELADO' "
                    + "WHERE id_usuario=? AND tipo_desafio='LOGIN' AND estado='PENDIENTE'", user.id);
            ObjectNode challenge = issue(connection, user.id, null, null, null, "LOGIN");
            return new Result(202, "Se requiere MFA", challenge, null, "AUDITOR".equals(user.role));
        } finally {
            Arrays.fill(bytes, (byte) 0);
            if (actual != null) {
                Arrays.fill(actual, (byte) 0);
            }
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }

    Result finishLogin(Connection connection, Protocol.Request request) throws Exception {
        String id = Json.uuid(request.payload, "challengeId").toString();
        User user = challengeOwner(connection, id);
        Challenge challenge = require(connection, request.payload, user, null);
        if (!challenge.type.equals("LOGIN") || challenge.order != null
                || !checkCode(connection, request, user, challenge)) {
            return Result.denied(null);
        }
        consume(connection, id);
        ObjectNode data = Json.object().put("token", jwt.issue(user.id, user.role))
                .put("userId", user.id).put("username", user.username).put("role", user.role);
        return new Result(200, "Sesión iniciada", data, user.id, "AUDITOR".equals(user.role));
    }

    Result cancelLogin(Connection connection, Protocol.Request request) throws Exception {
        String id = Json.uuid(request.payload, "challengeId").toString();
        User user = challengeOwner(connection, id);
        Challenge challenge = require(connection, request.payload, user, null);
        if (!"LOGIN".equals(challenge.type) || !"PENDIENTE".equals(challenge.state)) {
            throw Fault.credentials();
        }
        Sql.update(connection, "UPDATE desafio_mfa SET estado='CANCELADO' WHERE id_desafio=?", id);
        return new Result(200, "Desafío cancelado", Json.object(), null, "AUDITOR".equals(user.role));
    }

    Session authenticate(Connection connection, String token) throws Exception {
        Jwt.Claims claims = jwt.verify(token);
        User user = user(connection, claims.user);
        if (user == null || !user.active || !user.role.equals(claims.role)
                || java.time.Instant.now().getEpochSecond() >= claims.expires
                || Sql.query(connection, "SELECT 1 FROM token_revocado WHERE jti=?", ResultSet::next, claims.jti)) {
            throw Fault.credentials();
        }
        return new Session(user, claims);
    }

    Result logout(Connection connection, Session session) throws SQLException {
        Sql.update(connection, "INSERT INTO token_revocado (jti,id_usuario,fecha_expiracion,motivo) VALUES (?,?,?,?)",
                session.claims.jti, session.user.id, Sql.time(session.claims.expires * 1000), "LOGOUT");
        return new Result(200, "Sesión revocada", Json.object(), session.user.id, true);
    }

    ObjectNode issue(Connection connection, long user, String order, String jti, byte[] digest, String type)
            throws Exception {
        String id = UUID.randomUUID().toString();
        byte[] possession = Crypto.random(32);
        long now = System.currentTimeMillis();
        try {
            Sql.update(connection, "INSERT INTO desafio_mfa (id_desafio,id_usuario,id_orden,jti_sesion,"
                    + "hash_secreto_desafio,hash_contenido,tipo_desafio,fecha_creacion,fecha_expiracion) "
                    + "VALUES (?,?,?,?,?,?,?,?,?)", id, user, order, jti, Crypto.sha256(possession), digest,
                    type, Sql.time(now), Sql.time(now + CHALLENGE_MS));
            return Json.object().put("challengeId", id)
                    .put("proof", Base64.getUrlEncoder().withoutPadding().encodeToString(possession))
                    .put("expiresAt", now + CHALLENGE_MS);
        } finally {
            Arrays.fill(possession, (byte) 0);
        }
    }

    Challenge require(Connection connection, ObjectNode payload, User user, String jti) throws Exception {
        String id = Json.uuid(payload, "challengeId").toString();
        Challenge challenge = Sql.query(connection, "SELECT * FROM desafio_mfa WHERE id_desafio=? FOR UPDATE",
                Auth::readChallenge, id);
        byte[] proof = Base64.getUrlDecoder().decode(Json.string(payload, "proof", 43));
        try {
            if (!user.active || challenge == null || user.id != challenge.user
                    || !java.util.Objects.equals(jti, challenge.jti) || proof.length != 32
                    || !MessageDigest.isEqual(Crypto.sha256(proof), challenge.proofHash)) {
                throw Fault.credentials();
            }
            return challenge;
        } finally {
            Arrays.fill(proof, (byte) 0);
        }
    }

    boolean checkCode(Connection connection, Protocol.Request request, User user, Challenge challenge)
            throws Exception {
        if (!"PENDIENTE".equals(challenge.state) || challenge.attempts >= 3) {
            return false;
        }
        long now = System.currentTimeMillis();
        if (challenge.expires <= now) {
            Sql.update(connection, "UPDATE desafio_mfa SET estado='EXPIRADO' WHERE id_desafio=?", challenge.id);
            return false;
        }
        if (!"mfa-v1".equals(user.keyId)) {
            throw new IllegalStateException("Identificador MFA no disponible");
        }
        byte[] seed = Crypto.aes(false, mfaKey, user.iv,
                ("SecureVault:MFA:v1:" + user.username).getBytes(StandardCharsets.UTF_8), user.seed);
        byte[] code = request.secret.take();
        try {
            long period = Totp.verify(seed, code, now / 30000, user.last);
            if (period < 0) {
                int count = challenge.attempts + 1;
                Sql.update(connection, "UPDATE desafio_mfa SET intentos=?,estado=? WHERE id_desafio=?",
                        count, count >= 3 ? "CANCELADO" : "PENDIENTE", challenge.id);
                return false;
            }
            int updated = Sql.update(connection, "UPDATE usuario SET ultimo_periodo_totp=? WHERE id_usuario=? "
                    + "AND (ultimo_periodo_totp IS NULL OR ultimo_periodo_totp<?)", period, user.id, period);
            if (updated != 1) {
                return false;
            }
            Sql.update(connection, "UPDATE desafio_mfa SET estado='VALIDADO',fecha_validacion=? WHERE id_desafio=?",
                    Sql.time(now), challenge.id);
            return true;
        } finally {
            Arrays.fill(seed, (byte) 0);
            Arrays.fill(code, (byte) 0);
        }
    }

    static void consume(Connection connection, String id) throws SQLException {
        Sql.update(connection, "UPDATE desafio_mfa SET estado='CONSUMIDO',fecha_consumo=? WHERE id_desafio=?",
                Sql.time(System.currentTimeMillis()), id);
    }

    static Result cancelResolution(Connection connection, Challenge challenge, long user) throws Exception {
        if (challenge.order == null || !("PENDIENTE".equals(challenge.state) || "VALIDADO".equals(challenge.state))) {
            throw Fault.credentials();
        }
        Sql.update(connection, "UPDATE desafio_mfa SET estado='CANCELADO' WHERE id_desafio=?", challenge.id);
        return Result.ok(Json.object(), user);
    }

    private User challengeOwner(Connection connection, String id) throws Exception {
        Long owner = Sql.query(connection, "SELECT id_usuario FROM desafio_mfa WHERE id_desafio=?",
                row -> row.next() ? row.getLong(1) : null, id);
        User user = owner == null ? null : user(connection, owner);
        if (user == null) {
            throw Fault.credentials();
        }
        return user;
    }

    private static User user(Connection connection, long id) throws Exception {
        return Sql.query(connection, ACCOUNT + "u.id_usuario=? FOR UPDATE OF u", Auth::readUser, id);
    }

    private static User readUser(ResultSet row) throws SQLException {
        return row.next() ? new User(row) : null;
    }

    private static Challenge readChallenge(ResultSet row) throws SQLException {
        return row.next() ? new Challenge(row) : null;
    }

    private synchronized boolean reserveAttempt(String username) {
        long now = System.currentTimeMillis();
        if (attempts.size() >= 512) {
            attempts.values().removeIf(attempt -> attempt.expires <= now);
        }
        Attempt attempt = attempts.get(username);
        if (attempt == null || attempt.expires <= now) {
            if (attempt == null && attempts.size() >= 512) {
                return false;
            }
            attempt = new Attempt(now + 60000);
            attempts.put(username, attempt);
        }
        if (attempt.count >= 5) {
            return false;
        }
        attempt.count++;
        return true;
    }

    private synchronized void resetAttempts(String username) {
        attempts.remove(username);
    }

    private static final class Attempt {
        final long expires;
        int count;

        Attempt(long expires) {
            this.expires = expires;
        }
    }

    static final class User {
        final long id;
        final String username;
        final String role;
        final boolean active;
        final byte[] salt;
        final byte[] password;
        final int iterations;
        final byte[] iv;
        final byte[] seed;
        final String keyId;
        final long last;

        User(ResultSet row) throws SQLException {
            id = row.getLong("id_usuario");
            username = row.getString("username");
            role = row.getString("perfil");
            active = row.getBoolean("activo");
            salt = row.getBytes("password_salt");
            password = row.getBytes("password_hash");
            iterations = row.getInt("password_iterations");
            iv = row.getBytes("mfa_secret_iv");
            seed = row.getBytes("mfa_secret_encrypted");
            keyId = row.getString("mfa_key_id");
            long previous = row.getLong("ultimo_periodo_totp");
            last = row.wasNull() ? -1 : previous;
        }
    }

    static final class Session {
        final User user;
        final Jwt.Claims claims;

        Session(User user, Jwt.Claims claims) {
            this.user = user;
            this.claims = claims;
        }

        void requireRole(String role) throws Fault {
            if (!role.equals(user.role)) {
                throw Fault.forbidden();
            }
        }

        void requireSigner() throws Fault {
            if (!"OPERADOR".equals(user.role) && !"SUPERVISOR".equals(user.role)) {
                throw Fault.forbidden();
            }
        }
    }

    static final class Challenge {
        final String id;
        final long user;
        final String order;
        final String jti;
        final byte[] proofHash;
        final byte[] content;
        final String type;
        final String state;
        final int attempts;
        final long expires;

        Challenge(ResultSet row) throws SQLException {
            id = row.getString("id_desafio");
            user = row.getLong("id_usuario");
            order = row.getString("id_orden");
            jti = row.getString("jti_sesion");
            proofHash = row.getBytes("hash_secreto_desafio");
            content = row.getBytes("hash_contenido");
            type = row.getString("tipo_desafio");
            state = row.getString("estado");
            attempts = row.getInt("intentos");
            expires = Sql.millis(row, "fecha_expiracion");
        }
    }
}
