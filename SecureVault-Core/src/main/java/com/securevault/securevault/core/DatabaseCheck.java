package com.securevault.securevault.core;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

final class DatabaseCheck {
    static void run(Database database) throws SQLException {
        try (Connection connection = database.open()) {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT CURRENT_USER(), VERSION(), @@session.time_zone");
                    ResultSet row = statement.executeQuery()) {
                if (!row.next() || !row.getString(1).startsWith("securevault_app@")) {
                    throw new IllegalStateException("La conexión debe usar la cuenta JDBC restringida");
                }
                System.out.printf("JDBC conectado. MySQL %s, cuenta %s, zona %s%n",
                        row.getString(2), row.getString(1), row.getString(3));
            }
            int tables = count(connection, "SELECT COUNT(*) FROM information_schema.tables "
                    + "WHERE table_schema=DATABASE() AND table_type='BASE TABLE'");
            int foreignKeys = count(connection, "SELECT COUNT(*) FROM information_schema.referential_constraints "
                    + "WHERE constraint_schema=DATABASE()");
            System.out.printf("Tablas visibles: %d. Llaves foráneas: %d.%n", tables, foreignKeys);
            Set<String> roles = new HashSet<>();
            try (PreparedStatement statement = connection.prepareStatement("SELECT nombre FROM rol");
                    ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    roles.add(rows.getString(1));
                }
            }
            Set<String> expectedRoles = new HashSet<>(Arrays.asList("OPERADOR", "SUPERVISOR", "AUDITOR"));
            Map<String, String> users = new HashMap<>();
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT username, r.nombre FROM usuario u JOIN rol r ON u.id_rol=r.id_rol WHERE u.activo=1");
                    ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    users.put(rows.getString(1), rows.getString(2));
                }
            }
            Map<String, String> expected = new HashMap<>();
            for (int n = 1; n <= 3; n++) {
                expected.put("operador" + n, "OPERADOR");
                expected.put("supervisor" + n, "SUPERVISOR");
            }
            expected.put("auditor1", "AUDITOR");
            expected.put("auditor2", "AUDITOR");
            long observed = expected.entrySet().stream()
                    .filter(entry -> entry.getValue().equals(users.get(entry.getKey()))).count();
            System.out.printf("Roles: %s. Cuentas activas iniciales con rol correcto: %d/8.%n", roles, observed);
            try (PreparedStatement statement = connection.prepareStatement("SHOW GRANTS");
                    ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    String grant = rows.getString(1);
                    int end = grant.indexOf(" TO ");
                    if (end >= 0) {
                        System.out.println(grant.substring(0, end));
                    }
                }
            }
            assertDenied(connection, "UPDATE bitacora_seguridad SET resultado=resultado WHERE 1=0", "UPDATE");
            assertDenied(connection, "DELETE FROM bitacora_seguridad WHERE 1=0", "DELETE");
            if (tables != 9 || foreignKeys != 13 || !roles.equals(expectedRoles) || observed != 8) {
                throw new IllegalStateException("Esquema o aprovisionamiento incompleto");
            }
        }
    }

    private static int count(Connection connection, String sql) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql);
                ResultSet row = statement.executeQuery()) {
            row.next();
            return row.getInt(1);
        }
    }

    private static void assertDenied(Connection connection, String sql, String operation) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.executeUpdate();
        } catch (SQLException exception) {
            if (exception.getErrorCode() != 1142 && exception.getErrorCode() != 1143) {
                throw exception;
            }
            System.out.println(operation + " denegado en bitacora_seguridad.");
            return;
        }
        throw new IllegalStateException("Permiso indebido sobre bitacora_seguridad: " + operation);
    }
}
