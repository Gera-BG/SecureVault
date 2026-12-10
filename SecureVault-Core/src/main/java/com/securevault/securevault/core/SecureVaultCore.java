/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 */

package com.securevault.securevault.core;

import com.securevault.protocol.Crypto;
import com.securevault.protocol.Environment;
import com.securevault.protocol.KeyFiles;
import com.securevault.protocol.MachineChannel;
import com.securevault.protocol.SocketServer;
import com.securevault.protocol.Tls;
import java.net.InetSocketAddress;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import javax.net.ssl.SSLServerSocket;

/**
 *
 * @author Gerardo
 */
public class SecureVaultCore {

    public static void main(String[] args) {
        try {
            if (args.length == 1 && "--check-db".equals(args[0])) {
                DatabaseCheck.run(Database.fromEnvironment());
                return;
            }
            if (args.length != 0) {
                throw new IllegalArgumentException("Argumentos inválidos");
            }
            start();
        } catch (SQLException error) {
            System.err.printf("Fallo JDBC (SQLState %s, MySQL %d).%n", error.getSQLState(), error.getErrorCode());
            System.exit(1);
        } catch (IllegalArgumentException | IllegalStateException error) {
            System.err.println(error.getMessage());
            System.exit(1);
        } catch (Exception error) {
            System.err.println("Fallo de arranque Core (" + error.getClass().getSimpleName() + ")");
            System.exit(1);
        }
    }

    private static void start() throws Exception {
        Database database = Database.fromEnvironment();
        try (Connection connection = database.open()) {
            if (!connection.isValid(5)) {
                throw new SQLException("MySQL no disponible");
            }
        }
        Jwt jwt = new Jwt(KeyFiles.open(Paths.get(Environment.required("SECUREVAULT_JWT_KEYS")),
                Environment.required("SECUREVAULT_JWT_KEY_PASSWORD").toCharArray()));
        byte[] mfa = Crypto.environmentKey("SECUREVAULT_MFA_KEY_B64");
        byte[] binding = Crypto.environmentKey("SECUREVAULT_BINDING_KEY_B64");
        byte[] storage = Crypto.environmentKey("SECUREVAULT_STORAGE_KEY_B64");
        VaultService vault;
        try {
            vault = new VaultService(database, new Auth(mfa, jwt), new SigningKeys(binding), new StorageCipher(storage));
        } finally {
            Arrays.fill(mfa, (byte) 0);
            Arrays.fill(binding, (byte) 0);
            Arrays.fill(storage, (byte) 0);
        }
        CoreServer core = new CoreServer(MachineChannel.fromEnvironment(), vault);
        int port = Environment.port("SECUREVAULT_CORE_PORT", 5001);
        try (SSLServerSocket server = Tls.listen(Tls.serverContext(
                Paths.get(Environment.required("SECUREVAULT_TLS_STORE")),
                Environment.required("SECUREVAULT_TLS_PASSWORD").toCharArray()),
                new InetSocketAddress(Environment.value("SECUREVAULT_CORE_BIND", "127.0.0.1"), port))) {
            System.out.println("SecureVault Core listo en el puerto " + port);
            new SocketServer(true).run(server, core::handle);
        }
    }
}
