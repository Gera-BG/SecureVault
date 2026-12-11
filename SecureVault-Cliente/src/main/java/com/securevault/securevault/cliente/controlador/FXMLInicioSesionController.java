package com.securevault.securevault.cliente.controlador;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Json;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.protocol.ReadOnceSecret;
import com.securevault.securevault.cliente.utilidades.Ui;
import com.securevault.securevault.cliente.vista.MfaDialog;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;

/** CU-01: usuario y contraseña, y después el código MFA con teclado virtual (vista: FXMLInicioSesion.fxml). */
public final class FXMLInicioSesionController {
    private static final int MFA_ATTEMPTS = 3;
    private Context ctx;
    private Runnable onSuccess;
    @FXML
    private TextField user;
    @FXML
    private PasswordField password;
    @FXML
    private Button login;

    public void iniciar(Context ctx, Runnable onSuccess) {
        this.ctx = ctx;
        this.onSuccess = onSuccess;
    }

    @FXML
    private void cancelar() {
        password.clear();
        Platform.exit();
    }

    @FXML
    private void start() {
        String name = user.getText().trim();
        if (name.isEmpty() || password.getText().isEmpty()) {
            Ui.warning(ctx.stage, "Campos vacíos, por favor verifique");
            return;
        }
        // La contraseña se pasa a un arreglo que ReadOnceSecret consume y se pone en ceros.
        char[] chars = password.getText().toCharArray();
        password.clear();
        final ReadOnceSecret secret = secretOf(chars);
        if (secret == null) {
            Ui.error(ctx.stage, "La contraseña contiene caracteres no válidos.");
            return;
        }
        login.setDisable(true);
        ctx.status("Validando credenciales…");
        ctx.api.async(() -> ctx.api.call(Operation.LOGIN, Json.object().put("username", name), secret, false),
                response -> {
                    ctx.status(" ");
                    login.setDisable(false);
                    if (response.code != 202) {
                        ctx.fail(response);
                        return;
                    }
                    askCode(response.payload, 1);
                }, error -> {
                    login.setDisable(false);
                    ctx.error(error);
                });
    }

    private static ReadOnceSecret secretOf(char[] chars) {
        try {
            return ReadOnceSecret.fromChars(chars);
        } catch (Exception invalid) {
            return null;
        }
    }

    private void askCode(ObjectNode challenge, int attempt) {
        byte[] code = MfaDialog.ask(ctx.stage, "Verificación en dos pasos",
                "Introduce tu código de 6 dígitos con el teclado en pantalla");
        ObjectNode proof = Json.object().put("challengeId", challenge.path("challengeId").asText())
                .put("proof", challenge.path("proof").asText());
        if (code == null) {
            ctx.api.async(() -> ctx.api.call(Operation.CANCEL_CHALLENGE, proof, null, false), r -> { }, e -> { });
            ctx.status("Inicio de sesión cancelado.");
            return;
        }
        ctx.status("Verificando código…");
        ctx.api.async(() -> ctx.api.call(Operation.VERIFY_LOGIN_MFA, proof, new ReadOnceSecret(code), false),
                response -> {
                    ctx.status(" ");
                    if (response.success) {
                        ctx.api.open(response.payload);
                        user.clear();
                        onSuccess.run();
                    } else if (response.code == 401 && attempt < MFA_ATTEMPTS) {
                        Ui.error(ctx.stage, "El código de autenticación no es válido");
                        askCode(challenge, attempt + 1);
                    } else {
                        ctx.fail(response);
                    }
                }, ctx::error);
    }
}
