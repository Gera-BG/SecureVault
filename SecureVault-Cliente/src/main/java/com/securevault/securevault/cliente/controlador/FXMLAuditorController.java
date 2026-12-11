package com.securevault.securevault.cliente.controlador;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Json;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.protocol.Protocol.Response;
import com.securevault.securevault.cliente.utilidades.Ui;
import java.util.ArrayList;
import java.util.List;
import javafx.beans.property.SimpleStringProperty;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;

/** RF-10 y RF-11: consultar la bitácora y ejecutar la auditoría criptográfica (vista: FXMLAuditor.fxml). */
public final class FXMLAuditorController {
    private Context ctx;
    @FXML
    private TableView<JsonNode> logs;
    @FXML
    private TableColumn<JsonNode, String> logSec;
    @FXML
    private TableColumn<JsonNode, String> logFecha;
    @FXML
    private TableColumn<JsonNode, String> logActor;
    @FXML
    private TableColumn<JsonNode, String> logEvento;
    @FXML
    private TableColumn<JsonNode, String> logComponente;
    @FXML
    private TableColumn<JsonNode, String> logRecurso;
    @FXML
    private TableColumn<JsonNode, String> logResultado;
    @FXML
    private TableColumn<JsonNode, String> logMensaje;
    @FXML
    private TableView<JsonNode> audit;
    @FXML
    private TableColumn<JsonNode, String> audSec;
    @FXML
    private TableColumn<JsonNode, String> audGuardado;
    @FXML
    private TableColumn<JsonNode, String> audRecalculado;
    @FXML
    private TableColumn<JsonNode, String> audPropio;
    @FXML
    private TableColumn<JsonNode, String> audEnlace;
    @FXML
    private TableColumn<JsonNode, String> audConfianza;
    @FXML
    private TableColumn<JsonNode, String> audDetalle;
    @FXML
    private TextField event;
    @FXML
    private TextField result;
    @FXML
    private Button more;
    @FXML
    private Label verdict;
    private Long next;

    @FXML
    private void initialize() {
        valor(logSec, "sequence", false);
        valor(logFecha, "timestamp", true);
        valor(logActor, "actor", false);
        valor(logEvento, "event", false);
        valor(logComponente, "component", false);
        valor(logRecurso, "resource", false);
        valor(logResultado, "result", false);
        valor(logMensaje, "message", false);
        valor(audSec, "sequence", false);
        valor(audGuardado, "stored", false);
        valor(audRecalculado, "computed", false);
        bandera(audPropio, "local");
        bandera(audEnlace, "link");
        bandera(audConfianza, "trusted");
        valor(audDetalle, "detail", false);
        audit.setRowFactory(view -> new TableRow<JsonNode>() {
            @Override
            protected void updateItem(JsonNode item, boolean empty) {
                super.updateItem(item, empty);
                boolean broken = item != null && !(item.path("local").asBoolean()
                        && item.path("link").asBoolean() && item.path("trusted").asBoolean());
                setStyle(broken ? "-fx-background-color: #f8b4b4;" : "");
            }
        });
    }

    public void iniciar(Context ctx) {
        this.ctx = ctx;
        loadLogs(false);
    }

    private void valor(TableColumn<JsonNode, String> column, String field, boolean date) {
        column.setCellValueFactory(row -> {
            JsonNode value = row.getValue().path(field);
            String text = date ? Ui.date(value.asLong()) : value.asText();
            if (("stored".equals(field) || "computed".equals(field)) && text.length() > 16) {
                text = text.substring(0, 16) + "…";
            }
            return new SimpleStringProperty(text);
        });
    }

    private void bandera(TableColumn<JsonNode, String> column, String field) {
        column.setCellValueFactory(row -> new SimpleStringProperty(row.getValue().path(field).asBoolean() ? "OK" : "FALLA"));
    }

    @FXML
    private void consultar() {
        loadLogs(false);
    }

    @FXML
    private void cargarMas() {
        loadLogs(true);
    }

    private void loadLogs(boolean append) {
        ObjectNode payload = Json.object();
        if (append && next != null) {
            payload.put("after", next.longValue());
        }
        if (!event.getText().trim().isEmpty()) {
            payload.put("event", event.getText().trim());
        }
        if (!result.getText().trim().isEmpty()) {
            payload.put("result", result.getText().trim());
        }
        ctx.status("Consultando bitácora…");
        ctx.api.async(() -> ctx.api.call(Operation.GET_SECURITY_LOGS, payload), response -> {
            ctx.status(" ");
            if (!response.success) {
                ctx.fail(response);
                return;
            }
            if (!append) {
                logs.getItems().clear();
            }
            for (JsonNode entry : response.payload.path("entries")) {
                logs.getItems().add(entry);
            }
            next = response.payload.hasNonNull("nextAfter") ? Long.valueOf(response.payload.path("nextAfter").asLong()) : null;
            more.setVisible(next != null);
        }, ctx::error);
    }

    /** Recorre todas las páginas del resultado y muestra individualmente cada registro. */
    @FXML
    private void runAudit() {
        verdict.setText("Ejecutando auditoría…");
        verdict.setStyle("");
        audit.getItems().clear();
        ctx.status("Recalculando la cadena de hashes…");
        ctx.api.async(() -> {
            List<JsonNode> all = new ArrayList<>();
            Response page = ctx.api.call(Operation.RUN_CRYPTO_AUDIT, Json.object());
            Response first = page;
            while (page.success) {
                for (JsonNode entry : page.payload.path("entries")) {
                    all.add(entry);
                }
                if (!page.payload.hasNonNull("nextOffset")) {
                    break;
                }
                page = ctx.api.call(Operation.RUN_CRYPTO_AUDIT, Json.object()
                        .put("snapshot", first.payload.path("snapshot").asText())
                        .put("offset", page.payload.path("nextOffset").asInt()));
            }
            return new Object[] {first, page, all};
        }, outcome -> {
            ctx.status(" ");
            Response first = (Response) outcome[0];
            Response last = (Response) outcome[1];
            @SuppressWarnings("unchecked")
            List<JsonNode> all = (List<JsonNode>) outcome[2];
            if (!first.success || !last.success) {
                verdict.setText(" ");
                ctx.fail(first.success ? last : first);
                return;
            }
            audit.getItems().addAll(all);
            int broken = 0;
            for (JsonNode entry : all) {
                if (!(entry.path("local").asBoolean() && entry.path("link").asBoolean()
                        && entry.path("trusted").asBoolean())) {
                    broken++;
                }
            }
            boolean intact = first.payload.path("intact").asBoolean();
            boolean complete = first.payload.path("complete").asBoolean();
            if (!intact || broken > 0) {
                verdict.setText("ALERTA DE SEGURIDAD: se detectó alteración en la bitácora. Registros con inconsistencias: " + broken);
                verdict.setStyle("-fx-text-fill: #b00020; -fx-font-weight: bold;");
                Ui.error(ctx.stage, "ALERTA DE SEGURIDAD\nSe rompió la cadena criptográfica de la bitácora.\n"
                        + "Registros con inconsistencias: " + broken + ". Revisa las filas marcadas en rojo.");
            } else if (!complete) {
                verdict.setText("Auditoría incompleta: hay más registros que el límite por instantánea (" + all.size() + " revisados).");
                verdict.setStyle("-fx-text-fill: #8a5a00; -fx-font-weight: bold;");
            } else {
                verdict.setText("Cadena íntegra: " + all.size() + " registros verificados sin inconsistencias.");
                verdict.setStyle("-fx-text-fill: #1b6e2d; -fx-font-weight: bold;");
            }
        }, error -> {
            verdict.setText(" ");
            ctx.error(error);
        });
    }
}
