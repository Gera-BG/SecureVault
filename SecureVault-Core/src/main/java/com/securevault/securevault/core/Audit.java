package com.securevault.securevault.core;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Canonical;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

final class Audit {
    private static final byte[] GENESIS = new byte[32];
    private static final String TABLE = "bitacora_seguridad";
    private static final String LOCK = "securevault_db:bitacora:v1";
    private static final int PAGE = 100;
    private static final int MAX_SNAPSHOT = 20000;
    private final Map<String, Snapshot> snapshots = new LinkedHashMap<>();

    static void lock(Connection connection) throws Exception {
        boolean acquired = Sql.query(connection, "SELECT GET_LOCK(?,5)", row -> row.next() && row.getInt(1) == 1, LOCK);
        if (!acquired) {
            throw new SQLException("Bitácora ocupada");
        }
    }

    static void unlock(Connection connection) {
        try {
            Sql.query(connection, "SELECT RELEASE_LOCK(?)", ResultSet::next, LOCK);
        } catch (Exception error) {
            System.err.println("No se pudo liberar la bitácora antes de cerrar JDBC");
        }
    }

    static void append(Connection connection, Long actor, String type, String origin, String resource, int code)
            throws Exception {
        List<Event> previous = Sql.query(connection, "SELECT * FROM " + TABLE + " ORDER BY secuencia DESC LIMIT 2",
                rows -> {
                    List<Event> events = new ArrayList<>(2);
                    while (rows.next()) {
                        events.add(new Event(rows));
                    }
                    return events;
                });
        Event tail = previous.isEmpty() ? null : previous.get(0);
        byte[] previousHash = GENESIS;
        long sequence = 1;
        if (tail != null) {
            Event before = previous.size() == 1 ? null : previous.get(1);
            if (!tail.localValid() || !tail.linksTo(before)) {
                throw new IllegalStateException("Integridad de cola de bitácora comprometida");
            }
            previousHash = tail.saved;
            sequence = Math.addExact(tail.sequence, 1);
        }
        Event event = new Event(UUID.randomUUID().toString(), sequence, actor, type, origin, null, resource,
                Integer.toString(code), code < 300 ? "Operación procesada" : "Operación denegada o fallida",
                System.currentTimeMillis(), 1, previousHash, null);
        Sql.update(connection, "INSERT INTO " + TABLE + " (id_evento,secuencia,id_usuario,tipo_evento,"
                + "componente_origen,direccion_ip,id_recurso,resultado,descripcion,fecha_hora,version_formato_hash,"
                + "hash_anterior,hash_actual) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", event.id, event.sequence, event.actor,
                event.type, event.origin, event.ip, event.resource, event.result, event.description,
                Sql.time(event.time), event.version, event.previous, event.calculate());
    }

    Result list(Connection connection, ObjectNode request, Auth.Session session) throws Exception {
        long after = request.has("after") ? Json.number(request, "after") : 0;
        String event = request.hasNonNull("event") ? Json.string(request, "event", 50) : null;
        String result = request.hasNonNull("result") ? Json.string(request, "result", 3) : null;
        if (after < 0) {
            throw new Fault(422, "Cursor inválido");
        }
        ObjectNode data = Json.object();
        ArrayNode entries = data.putArray("entries");
        long next = Sql.query(connection, "SELECT * FROM " + TABLE + " WHERE secuencia>? "
                + "AND (? IS NULL OR tipo_evento=?) AND (? IS NULL OR resultado=?) ORDER BY secuencia LIMIT ?",
                rows -> {
                    long cursor = after;
                    while (rows.next()) {
                        Event item = new Event(rows);
                        if (entries.size() == PAGE) {
                            return cursor;
                        }
                        entries.add(item.json());
                        cursor = item.sequence;
                    }
                    return -1L;
                }, after, event, event, result, result, PAGE + 1);
        if (next >= 0) {
            data.put("nextAfter", next);
        }
        return new Result(200, "Eventos consultados", data, session.user.id, true);
    }

    Result run(Connection connection, ObjectNode request, Auth.Session session) throws Exception {
        String snapshotId;
        Snapshot snapshot;
        int offset = 0;
        if (request.hasNonNull("snapshot")) {
            snapshotId = Json.uuid(request, "snapshot").toString();
            long supplied = Json.number(request, "offset");
            snapshot = find(snapshotId, session.claims.jti);
            if (snapshot == null || supplied < 0 || supplied >= snapshot.entries.size()) {
                throw new Fault(404, "Auditoría vencida o página inválida");
            }
            offset = (int) supplied;
        } else {
            snapshotId = UUID.randomUUID().toString();
            snapshot = createSnapshot(connection, session.claims.jti);
            remember(snapshotId, snapshot);
        }
        ObjectNode data = Json.object().put("snapshot", snapshotId).put("total", snapshot.entries.size())
                .put("complete", snapshot.complete).put("intact", snapshot.complete && snapshot.intact);
        ArrayNode page = data.putArray("entries");
        int end = Math.min(offset + PAGE, snapshot.entries.size());
        for (int i = offset; i < end; i++) {
            page.add(snapshot.entries.get(i));
        }
        if (end < snapshot.entries.size()) {
            data.put("nextOffset", end);
        }
        String message = !snapshot.complete ? "Auditoría incompleta"
                : snapshot.intact ? "Cadena íntegra" : "Alerta: cadena de bitácora alterada";
        return new Result(200, message, data, session.user.id, true);
    }

    private static Snapshot createSnapshot(Connection connection, String session) throws Exception {
        return Sql.query(connection, "SELECT * FROM " + TABLE + " ORDER BY secuencia LIMIT ?", rows -> {
            List<ObjectNode> entries = new ArrayList<>();
            boolean intact = true;
            Event last = null;
            while (rows.next()) {
                if (entries.size() == MAX_SNAPSHOT) {
                    return new Snapshot(session, entries, intact, false);
                }
                Event current = new Event(rows);
                byte[] calculated = current.calculate();
                boolean local = current.version == 1 && MessageDigest.isEqual(calculated, current.saved);
                boolean link = current.linksTo(last);
                intact = intact && local && link;
                entries.add(Json.object().put("id", current.id).put("sequence", current.sequence)
                        .put("stored", b64(current.saved)).put("computed", b64(calculated)).put("local", local)
                        .put("link", link).put("trusted", intact)
                        .put("detail", !local && !link ? "Hash y enlace inválidos"
                                : !local ? "Hash inválido" : !link ? "Enlace o secuencia inválidos"
                                : intact ? "Íntegro" : "Cadena anterior comprometida"));
                last = current;
            }
            return new Snapshot(session, entries, intact, true);
        }, MAX_SNAPSHOT + 1);
    }

    private synchronized Snapshot find(String id, String session) {
        Snapshot value = snapshots.get(id);
        return value != null && value.expires > System.currentTimeMillis() && value.session.equals(session) ? value : null;
    }

    private synchronized void remember(String id, Snapshot value) {
        snapshots.values().removeIf(snapshot -> snapshot.expires <= System.currentTimeMillis());
        if (snapshots.size() >= 8) {
            Iterator<String> keys = snapshots.keySet().iterator();
            keys.next();
            keys.remove();
        }
        snapshots.put(id, value);
    }

    private static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static final class Snapshot {
        final long expires = System.currentTimeMillis() + 120000L;
        final String session;
        final List<ObjectNode> entries;
        final boolean intact;
        final boolean complete;

        Snapshot(String session, List<ObjectNode> entries, boolean intact, boolean complete) {
            this.session = session;
            this.entries = entries;
            this.intact = intact;
            this.complete = complete;
        }
    }

    static final class Event {
        final String id;
        final long sequence;
        final Long actor;
        final String type;
        final String origin;
        final String ip;
        final String resource;
        final String result;
        final String description;
        final long time;
        final int version;
        final byte[] previous;
        final byte[] saved;

        Event(ResultSet row) throws SQLException {
            this(row.getString("id_evento"), row.getLong("secuencia"), row.getObject("id_usuario", Long.class),
                    row.getString("tipo_evento"), row.getString("componente_origen"), row.getString("direccion_ip"),
                    row.getString("id_recurso"), row.getString("resultado"), row.getString("descripcion"),
                    Sql.millis(row, "fecha_hora"), row.getInt("version_formato_hash"),
                    row.getBytes("hash_anterior"), row.getBytes("hash_actual"));
        }

        Event(String id, long sequence, Long actor, String type, String origin, String ip, String resource,
                String result, String description, long time, int version, byte[] previous, byte[] saved) {
            this.id = id;
            this.sequence = sequence;
            this.actor = actor;
            this.type = type;
            this.origin = origin;
            this.ip = ip;
            this.resource = resource;
            this.result = result;
            this.description = description;
            this.time = time;
            this.version = version;
            this.previous = previous;
            this.saved = saved;
        }

        byte[] calculate() throws Exception {
            return Crypto.sha256(new Canonical("SecureVault:audit").number(version).text(id).number(sequence)
                    .text(actor == null ? null : actor.toString()).text(type).text(origin).text(ip).text(resource)
                    .text(result).text(description).number(time).bytes(previous).encode());
        }

        boolean localValid() throws Exception {
            return version == 1 && MessageDigest.isEqual(calculate(), saved);
        }

        boolean linksTo(Event last) {
            return sequence == (last == null ? 1 : last.sequence + 1)
                    && MessageDigest.isEqual(previous, last == null ? GENESIS : last.saved);
        }

        ObjectNode json() {
            return Json.object().put("id", id).put("sequence", sequence).put("actor", actor).put("event", type)
                    .put("component", origin).put("resource", resource).put("result", result)
                    .put("message", description).put("timestamp", time);
        }
    }
}
