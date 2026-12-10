/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 */

package com.securevault.securevault.consola;

import com.securevault.protocol.Environment;
import com.securevault.protocol.KeyFiles;
import com.securevault.protocol.MachineChannel;
import com.securevault.protocol.SocketServer;
import com.securevault.protocol.Tls;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Paths;

/**
 *
 * @author Gerardo
 */
public class SecureVaultConsola {

    public static void main(String[] args) {
        try (ServerSocket server = new ServerSocket()) {
            ProxyServer proxy = new ProxyServer(KeyFiles.open(Paths.get(Environment.required("SECUREVAULT_PROXY_KEYS")),
                    Environment.required("SECUREVAULT_PROXY_KEY_PASSWORD").toCharArray()).getPrivate(),
                    MachineChannel.fromEnvironment(),
                    Tls.clientContext(Paths.get(Environment.required("SECUREVAULT_CORE_CERT"))),
                    new InetSocketAddress(Environment.value("SECUREVAULT_CORE_HOST", "127.0.0.1"),
                            Environment.port("SECUREVAULT_CORE_PORT", 5001)));
            int port = Environment.port("SECUREVAULT_PROXY_PORT", 5000);
            server.bind(new InetSocketAddress(Environment.value("SECUREVAULT_PROXY_BIND", "127.0.0.1"), port), 32);
            System.out.println("SecureVault Proxy listo en el puerto " + port);
            new SocketServer(true).run(server, proxy::handle);
        } catch (Exception failure) {
            System.err.println("Fallo de configuración o arranque del Proxy (" + failure.getClass().getSimpleName() + ")");
            System.exit(1);
        }
    }
}
