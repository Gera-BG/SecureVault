package com.securevault.securevault.cliente.controlador;
import com.securevault.securevault.cliente.modelo.ClientConfig;
import com.securevault.securevault.cliente.utilidades.Ui;

import com.securevault.protocol.Protocol;
import javafx.scene.control.Label;
import javafx.stage.Stage;

/** Datos compartidos por todas las pantallas. */
public final class Context {
    public final Api api;
    public final Stage stage;
    public final ClientConfig config;
    public final Label status = new Label(" ");

    public Context(Api api, Stage stage, ClientConfig config) {
        this.api = api;
        this.stage = stage;
        this.config = config;
    }

    public void status(String text) {
        status.setText(text);
    }

    /** Muestra el mensaje que devolvió el servidor. */
    public void fail(Protocol.Response response) {
        status(" ");
        String extra = response.code == 401
                ? "\nSi el problema continúa, cierra sesión e inicia de nuevo."
                : "";
        Ui.error(stage, response.message + " (código " + response.code + ")" + extra);
    }

    public void error(Throwable error) {
        status(" ");
        Ui.error(stage, Ui.describe(error));
    }
}
