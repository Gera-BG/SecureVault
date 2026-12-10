package com.securevault.securevault.core;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The central server is the only process that opens a JDBC connection. */
final class Database {
    private static final Pattern URL = Pattern.compile(
            "jdbc:mysql://([a-zA-Z0-9.-]+)(?::[0-9]{1,5})?/securevault_db");
    private final String url;
    private final Properties settings;

    Database(String url, String user, String password) {
        Matcher match = URL.matcher(url);
        if (!match.matches() || !"securevault_app".equals(user) || password.isEmpty()) {
            throw new IllegalArgumentException("Configuración JDBC inválida");
        }
        boolean local = "127.0.0.1".equals(match.group(1));
        this.url = url;
        settings = new Properties();
        settings.setProperty("user", user);
        settings.setProperty("password", password);
        settings.setProperty("sslMode", local ? "REQUIRED" : "VERIFY_IDENTITY");
        settings.setProperty("connectionTimeZone", "+00:00");
        settings.setProperty("forceConnectionTimeZoneToSession", "true");
        settings.setProperty("connectTimeout", "5000");
        settings.setProperty("socketTimeout", "55000");
        settings.setProperty("useServerPrepStmts", "true");
        settings.setProperty("allowMultiQueries", "false");
        settings.setProperty("allowLoadLocalInfile", "false");
    }

    static Database fromEnvironment() {
        String password = System.getenv("SECUREVAULT_DB_PASSWORD");
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Falta SECUREVAULT_DB_PASSWORD");
        }
        return new Database(System.getenv().getOrDefault("SECUREVAULT_DB_URL",
                "jdbc:mysql://127.0.0.1:3306/securevault_db"),
                System.getenv().getOrDefault("SECUREVAULT_DB_USER", "securevault_app"), password);
    }

    Connection open() throws SQLException {
        return DriverManager.getConnection(url, settings);
    }
}
