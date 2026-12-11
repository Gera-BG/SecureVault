package com.securevault.securevault.cliente;
import com.securevault.securevault.cliente.controlador.Api;
import com.securevault.securevault.cliente.controlador.Context;
import com.securevault.securevault.cliente.controlador.FXMLInicioSesionController;
import com.securevault.securevault.cliente.controlador.FXMLPrincipalController;
import com.securevault.securevault.cliente.modelo.ClientConfig;
import com.securevault.securevault.cliente.utilidades.Ui;
import com.securevault.securevault.cliente.utilidades.Vistas;

import com.securevault.protocol.Json;
import com.securevault.protocol.Protocol.Operation;
import java.io.IOException;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

/** Cliente JavaFX de SecureVault. Solo habla con el Proxy por sockets TCP con cifrado híbrido. */
public class SecureVaultCliente extends Application {
    private Context ctx;

    @Override
    public void start(Stage stage) {
        try {
            ClientConfig config = ClientConfig.load();
            ctx = new Context(new Api(config.channel()), stage, config);
        } catch (Exception error) {
            Alert alert = new Alert(Alert.AlertType.ERROR, "No se pudo iniciar el cliente:\n" + Ui.describe(error)
                    + "\n\nRevisa securevault-cliente.properties (ver el archivo .example).", ButtonType.OK);
            alert.setHeaderText(null);
            alert.showAndWait();
            Platform.exit();
            return;
        }
        stage.setTitle("SecureVault");
        stage.setOnCloseRequest(event -> closeSession());
        showLogin();
        stage.show();
    }

    private void showLogin() {
        ctx.status(" ");
        try {
            Vistas.Carga<VBox, FXMLInicioSesionController> carga = Vistas.cargar("FXMLInicioSesion.fxml");
            carga.controlador.iniciar(ctx, this::showMain);
            stageScene(new Scene(carga.raiz, 520, 360));
        } catch (IOException error) {
            fatal(error);
        }
    }

    private void showMain() {
        try {
            Vistas.Carga<BorderPane, FXMLPrincipalController> carga = Vistas.cargar("FXMLPrincipal.fxml");
            carga.controlador.iniciar(ctx, this::showLogin);
            stageScene(new Scene(carga.raiz, 980, 640));
        } catch (IOException error) {
            fatal(error);
        }
    }

    /** Si no se puede cargar una pantalla (FXML), se informa y se cierra la aplicación. */
    private void fatal(Throwable error) {
        Ui.error(ctx.stage, "No se pudo cargar la pantalla: " + Ui.describe(error));
        Platform.exit();
    }

    private void stageScene(Scene scene) {
        ctx.stage.setScene(scene);
        ctx.stage.sizeToScene();
        ctx.stage.centerOnScreen();
    }

    /** Al cerrar la ventana se intenta revocar el token; luego se borra la sesión local. */
    private void closeSession() {
        if (ctx != null && ctx.api.active()) {
            try {
                ctx.api.call(Operation.LOGOUT, Json.object());
            } catch (Exception ignored) {
                // La sesión local se borra aunque no haya respuesta del servidor.
            }
            ctx.api.clear();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
