package com.securevault.securevault.cliente.controlador;
import com.securevault.securevault.cliente.utilidades.Ui;
import com.securevault.securevault.cliente.vista.PassphraseDialog;

import com.securevault.protocol.KeyFiles;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import javafx.stage.Window;

public final class KeyAccess {
    private static final int ATTEMPTS = 3;

    private KeyAccess() {}

    /**
     * Pide la clave y abre el archivo de llaves. La llave privada solo vive en memoria durante la
     * operación que la pidió. Devuelve null si se cancela o se agotan los intentos.
     */
    public static KeyPair unlock(Window owner, Path file, String header) {
        if (!Files.isRegularFile(file)) {
            Ui.error(owner, "No existe el archivo de llaves:\n" + file + "\nGenéralo primero en la pestaña Llaves.");
            return null;
        }
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            char[] passphrase = PassphraseDialog.ask(owner, header, false);
            if (passphrase == null) {
                return null;
            }
            try {
                return KeyFiles.open(file, passphrase);
            } catch (Exception invalid) {
                Ui.error(owner, "Clave incorrecta o archivo de llaves dañado (intento " + attempt + " de " + ATTEMPTS + ").");
            }
        }
        return null;
    }
}
