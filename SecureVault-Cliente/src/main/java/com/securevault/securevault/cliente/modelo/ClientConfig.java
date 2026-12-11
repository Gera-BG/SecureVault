package com.securevault.securevault.cliente.modelo;

import com.securevault.protocol.ClientChannel;
import com.securevault.protocol.KeyFiles;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Properties;

/** Configuración local del cliente. Solo contiene datos públicos: nunca secretos. */
public final class ClientConfig {
    public final String host;
    public final int port;
    public final Path proxyPublic;
    public final String fingerprint;
    public final Path keyDir;

    private ClientConfig(String host, int port, Path proxyPublic, String fingerprint, Path keyDir) {
        this.host = host;
        this.port = port;
        this.proxyPublic = proxyPublic;
        this.fingerprint = fingerprint;
        this.keyDir = keyDir;
    }

    public static ClientConfig load() throws IOException {
        Path home = Paths.get(System.getProperty("user.home"), ".securevault");
        Properties file = new Properties();
        Path[] candidates = {Paths.get("securevault-cliente.properties"), home.resolve("cliente.properties")};
        for (Path candidate : candidates) {
            if (Files.isRegularFile(candidate)) {
                try (InputStream input = Files.newInputStream(candidate)) {
                    file.load(input);
                }
                break;
            }
        }
        String host = value(file, "proxy.host", "SECUREVAULT_PROXY_HOST", "127.0.0.1");
        int port;
        try {
            port = Integer.parseInt(value(file, "proxy.port", "SECUREVAULT_PROXY_PORT", "5000"));
        } catch (NumberFormatException invalid) {
            throw new IOException("El puerto del Proxy no es un número válido");
        }
        if (port < 1 || port > 65535) {
            throw new IOException("El puerto del Proxy está fuera de rango");
        }
        String publicFile = value(file, "proxy.public", "SECUREVAULT_PROXY_PUBLIC", null);
        String fingerprint = value(file, "proxy.fingerprint", "SECUREVAULT_PROXY_FINGERPRINT", null);
        if (publicFile == null || fingerprint == null) {
            throw new IOException("Falta proxy.public o proxy.fingerprint. Revisa securevault-cliente.properties.example");
        }
        Path keys = Paths.get(value(file, "keys.dir", "SECUREVAULT_KEYS_DIR", home.toString()));
        return new ClientConfig(host, port, Paths.get(publicFile), fingerprint.trim(), keys);
    }

    /** Verifica la huella del DER público del Proxy antes de crear el canal. */
    public ClientChannel channel() throws IOException, GeneralSecurityException {
        return new ClientChannel(new InetSocketAddress(host, port), KeyFiles.pinnedProxy(proxyPublic, fingerprint));
    }

    public Path keyFile(String username) {
        return keyDir.resolve(username.replaceAll("[^A-Za-z0-9_.-]", "_") + ".keys.properties");
    }

    private static String value(Properties file, String key, String variable, String fallback) {
        String environment = System.getenv(variable);
        if (environment != null && !environment.trim().isEmpty()) {
            return environment.trim();
        }
        String stored = file.getProperty(key);
        return stored != null && !stored.trim().isEmpty() ? stored.trim() : fallback;
    }
}
