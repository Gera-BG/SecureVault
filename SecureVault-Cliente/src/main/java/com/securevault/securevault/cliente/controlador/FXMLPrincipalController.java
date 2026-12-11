package com.securevault.securevault.cliente.controlador;

import com.securevault.protocol.Json;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.securevault.cliente.utilidades.Ui;
import com.securevault.securevault.cliente.utilidades.Vistas;
import java.io.IOException;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.layout.HBox;

/** Pantalla principal: solo muestra las funciones del rol del usuario (el servidor lo vuelve a validar). */
public final class FXMLPrincipalController {
    private Context ctx;
    private Runnable onLogout;
    @FXML
    private Label quien;
    @FXML
    private TabPane pestanas;
    @FXML
    private HBox barraEstado;

    public void iniciar(Context ctx, Runnable onLogout) throws IOException {
        this.ctx = ctx;
        this.onLogout = onLogout;
        quien.setText("Usuario: " + ctx.api.username() + "  |  Rol: " + ctx.api.role());
        String role = ctx.api.role();
        if ("OPERADOR".equals(role)) {
            pestanas.getTabs().addAll(operador(), llaves());
        } else if ("SUPERVISOR".equals(role)) {
            pestanas.getTabs().addAll(supervisor(), llaves());
        } else if ("AUDITOR".equals(role)) {
            pestanas.getTabs().add(auditor());
        }
        barraEstado.getChildren().add(ctx.status);
    }

    private Tab operador() throws IOException {
        Vistas.Carga<Tab, FXMLOperadorController> carga = Vistas.cargar("FXMLOperador.fxml");
        carga.controlador.iniciar(ctx);
        return carga.raiz;
    }

    private Tab supervisor() throws IOException {
        Vistas.Carga<Tab, FXMLSupervisorController> carga = Vistas.cargar("FXMLSupervisor.fxml");
        carga.controlador.iniciar(ctx);
        return carga.raiz;
    }

    private Tab auditor() throws IOException {
        Vistas.Carga<Tab, FXMLAuditorController> carga = Vistas.cargar("FXMLAuditor.fxml");
        carga.controlador.iniciar(ctx);
        return carga.raiz;
    }

    private Tab llaves() throws IOException {
        Vistas.Carga<Tab, FXMLLlavesController> carga = Vistas.cargar("FXMLLlaves.fxml");
        carga.controlador.iniciar(ctx);
        return carga.raiz;
    }

    /** CU-02: confirma, revoca el token en el servidor y borra la sesión local. */
    @FXML
    public void logout() {
        if (!Ui.confirm(ctx.stage, "¿Estás seguro de finalizar sesión?")) {
            return;
        }
        ctx.status("Cerrando sesión…");
        ctx.api.async(() -> ctx.api.call(Operation.LOGOUT, Json.object()), response -> {
            finish(response.success ? null : "La sesión local finalizó, pero el servidor respondió: " + response.message);
        }, error -> finish("La sesión local finalizó, pero no fue posible confirmar la revocación del token en el servidor."));
    }

    private void finish(String warning) {
        ctx.api.clear();
        ctx.status(" ");
        onLogout.run();
        if (warning != null) {
            Ui.warning(ctx.stage, warning);
        }
    }
}
