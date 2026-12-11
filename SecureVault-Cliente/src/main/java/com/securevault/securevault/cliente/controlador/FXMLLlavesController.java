package com.securevault.securevault.cliente.controlador;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import com.securevault.protocol.KeyFiles;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.protocol.Protocol.Response;
import com.securevault.protocol.Signing;
import com.securevault.securevault.cliente.utilidades.Ui;
import com.securevault.securevault.cliente.vista.PassphraseDialog;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.stage.FileChooser;

/** RF-03: generar, almacenar y recuperar las llaves locales del usuario (vista: FXMLLlaves.fxml). */
public final class FXMLLlavesController {
    private Context ctx;
    private Path file;
    @FXML
    private Label archivo;
    @FXML
    private Label local;
    @FXML
    private Label remote;

    public void iniciar(Context ctx) {
        this.ctx = ctx;
        this.file = ctx.config.keyFile(ctx.api.username());
        archivo.setText("Archivo: " + file);
        refreshLocal();
    }

    private void refreshLocal() {
        local.setText("Estado local: " + (Files.isRegularFile(file) ? "archivo de llaves presente" : "no hay archivo de llaves"));
    }

    @FXML
    private void generate() {
        if (Files.exists(file)) {
            Ui.warning(ctx.stage, "Ya existe un archivo de llaves. No se sobrescribe para no perder tu llave actual.");
            return;
        }
        char[] passphrase = PassphraseDialog.ask(ctx.stage, "Define la clave que protegerá tu llave privada", true);
        if (passphrase == null) {
            return;
        }
        try {
            Files.createDirectories(file.getParent());
            KeyFiles.create(file, passphrase);
            Ui.info(ctx.stage, "Llaves generadas. Ahora regístralas en el servidor.");
        } catch (Exception error) {
            ctx.error(error);
        }
        refreshLocal();
    }

    @FXML
    private void check() {
        ctx.status("Consultando llave registrada…");
        ctx.api.async(() -> ctx.api.call(Operation.GET_PUBLIC_KEY, Json.object()), response -> {
            ctx.status(" ");
            if (!response.success) {
                ctx.fail(response);
                return;
            }
            remote.setText(response.payload.has("publicKey")
                    ? "Estado en el servidor: llave registrada (huella " + response.payload.path("fingerprint").asText() + ")"
                    : "Estado en el servidor: aún no hay llave registrada");
        }, ctx::error);
    }

    @FXML
    private void register() {
        KeyPair pair = KeyAccess.unlock(ctx.stage, file, "Desbloquea tu llave para registrarla");
        if (pair == null) {
            return;
        }
        ctx.status("Consultando llave registrada…");
        ctx.api.async(() -> ctx.api.call(Operation.GET_PUBLIC_KEY, Json.object()), response -> {
            if (!response.success) {
                ctx.fail(response);
                return;
            }
            byte[] encoded = pair.getPublic().getEncoded();
            try {
                if (response.payload.has("publicKey")) {
                    byte[] current = Json.binary(response.payload, "publicKey", 1024);
                    if (MessageDigest.isEqual(current, encoded)) {
                        ctx.status(" ");
                        Ui.info(ctx.stage, "Esta llave ya está registrada en el servidor.");
                        return;
                    }
                    rotate(pair, encoded);
                } else {
                    send(pair, encoded, null);
                }
            } catch (Exception error) {
                ctx.error(error);
            }
        }, ctx::error);
    }

    /** Sustituir una llave registrada exige firmar también con la llave anterior. */
    private void rotate(KeyPair pair, byte[] encoded) throws Exception {
        if (!Ui.confirm(ctx.stage, "Ya hay otra llave registrada. Para sustituirla necesitas el archivo de la llave anterior. ¿Continuar?")) {
            ctx.status(" ");
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Archivo de la llave anterior");
        File previous = chooser.showOpenDialog(ctx.stage);
        if (previous == null) {
            ctx.status(" ");
            return;
        }
        KeyPair old = KeyAccess.unlock(ctx.stage, previous.toPath(), "Desbloquea la llave anterior");
        if (old == null) {
            ctx.status(" ");
            return;
        }
        send(pair, encoded, old);
    }

    private void send(KeyPair pair, byte[] encoded, KeyPair old) throws Exception {
        byte[] signed = Signing.registerKey(ctx.api.userId(), ctx.api.session(), encoded);
        ObjectNode payload = Json.object().put("publicKey", encoded).put("signature",
                Crypto.sign(pair.getPrivate(), signed));
        if (old != null) {
            payload.put("rotationSignature", Crypto.sign(old.getPrivate(), signed));
        }
        ctx.api.async(() -> ctx.api.call(Operation.REGISTER_PUBLIC_KEY, payload), (Response response) -> {
            ctx.status(" ");
            if (response.success) {
                Ui.info(ctx.stage, "Llave pública registrada correctamente.");
                remote.setText("Estado en el servidor: llave registrada");
            } else {
                ctx.fail(response);
            }
        }, ctx::error);
    }
}
