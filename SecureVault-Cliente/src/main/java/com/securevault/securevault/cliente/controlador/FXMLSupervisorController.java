package com.securevault.securevault.cliente.controlador;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import com.securevault.protocol.OrderData;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.protocol.Protocol.Response;
import com.securevault.protocol.ReadOnceSecret;
import com.securevault.protocol.Signing;
import com.securevault.securevault.cliente.utilidades.Ui;
import com.securevault.securevault.cliente.vista.MfaDialog;
import java.io.File;
import java.nio.file.Files;
import java.security.KeyPair;
import java.util.Optional;
import java.util.UUID;
import javafx.beans.property.SimpleStringProperty;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextInputDialog;
import javafx.stage.FileChooser;

/** RF-05 a RF-08: consultar pendientes, verificar la firma del solicitante y resolver con MFA y firma digital (vista: FXMLSupervisor.fxml). */
public final class FXMLSupervisorController {
    private static final int MFA_ATTEMPTS = 3;
    private Context ctx;
    @FXML
    private TableView<ObjectNode> table;
    @FXML
    private TableColumn<ObjectNode, String> colOrden;
    @FXML
    private TableColumn<ObjectNode, String> colSolicitante;
    @FXML
    private TableColumn<ObjectNode, String> colCreada;
    @FXML
    private TableColumn<ObjectNode, String> colEstado;
    @FXML
    private TextArea detail;
    @FXML
    private Button more;
    @FXML
    private Button save;
    @FXML
    private Button authorize;
    @FXML
    private Button reject;
    private String next;
    private OrderData shown;
    private boolean shownValid;

    @FXML
    private void initialize() {
        valor(colOrden, "orderId", false);
        valor(colSolicitante, "operatorId", false);
        valor(colCreada, "created", true);
        valor(colEstado, "status", false);
    }

    public void iniciar(Context ctx) {
        this.ctx = ctx;
        load(false);
    }

    private void valor(TableColumn<ObjectNode, String> column, String field, boolean date) {
        column.setCellValueFactory(row -> new SimpleStringProperty(date
                ? Ui.date(row.getValue().path(field).asLong()) : row.getValue().path(field).asText()));
    }

    @FXML
    private void actualizar() {
        load(false);
    }

    @FXML
    private void cargarMas() {
        load(true);
    }

    @FXML
    private void autorizar() {
        resolve(true);
    }

    @FXML
    private void rechazar() {
        resolve(false);
    }

    private void load(boolean append) {
        ObjectNode payload = Json.object();
        if (append && next != null) {
            payload.put("after", next);
        }
        ctx.status("Consultando órdenes pendientes…");
        ctx.api.async(() -> ctx.api.call(Operation.GET_PENDING_ORDERS, payload), response -> {
            ctx.status(" ");
            if (!response.success) {
                ctx.fail(response);
                return;
            }
            if (!append) {
                table.getItems().clear();
                clearDetail();
            }
            for (JsonNode entry : response.payload.path("entries")) {
                table.getItems().add((ObjectNode) entry);
            }
            next = response.payload.hasNonNull("nextAfter") ? response.payload.path("nextAfter").asText() : null;
            more.setVisible(next != null);
        }, ctx::error);
    }

    private void clearDetail() {
        detail.clear();
        shown = null;
        shownValid = false;
        save.setDisable(true);
        authorize.setDisable(true);
        reject.setDisable(true);
    }

    private String selected() {
        ObjectNode row = table.getSelectionModel().getSelectedItem();
        if (row == null) {
            Ui.warning(ctx.stage, "Selecciona una orden de la lista.");
            return null;
        }
        return row.path("orderId").asText();
    }

    /** RF-06: pide los datos y la verificación de la firma y de cada documento. */
    @FXML
    private void inspect() {
        final String id = selected();
        if (id == null) {
            return;
        }
        clearDetail();
        ctx.status("Verificando firma e integridad…");
        ctx.api.async(() -> ctx.api.call(Operation.GET_ORDER_DETAILS, Json.object().put("orderId", id)), response -> {
            ctx.status(" ");
            // Con firma o documentos alterados el servidor responde 460/461 pero devuelve el resultado.
            if (!response.payload.has("signatureValid")) {
                ctx.fail(response);
                return;
            }
            render(id, response);
        }, ctx::error);
    }

    private void render(String id, Response response) {
        ObjectNode data = response.payload;
        boolean signature = data.path("signatureValid").asBoolean();
        boolean integrity = data.path("integrityValid").asBoolean();
        StringBuilder text = new StringBuilder();
        text.append("Orden: ").append(id).append('\n');
        if (data.has("order")) {
            try {
                shown = OrderData.fromJson((ObjectNode) data.path("order"));
                text.append("Monto: ").append(shown.amount.toPlainString()).append('\n')
                        .append("Beneficiario: ").append(shown.beneficiary).append('\n')
                        .append("Descripción: ").append(shown.description).append('\n')
                        .append("Creada: ").append(Ui.date(shown.created)).append('\n')
                        .append("Documentos:\n");
                int position = 1;
                for (OrderData.Document document : shown.documents) {
                    text.append("  ").append(position++).append(". ").append(document.name).append(" (")
                            .append(document.type).append(", ").append(document.size()).append(" bytes)\n");
                }
            } catch (Exception error) {
                shown = null;
                text.append("No se pudo leer el contenido de la orden: ").append(Ui.describe(error)).append('\n');
            }
        }
        text.append("\nFirma del solicitante: ").append(signature ? "VÁLIDA" : "INVÁLIDA").append('\n')
                .append("Integridad de la orden y documentos: ").append(integrity ? "CORRECTA" : "ALTERADA").append('\n');
        for (JsonNode item : data.path("verification")) {
            text.append("  Documento ").append(item.path("position").asInt()).append(" ")
                    .append(item.path("name").asText()).append(": ")
                    .append(item.path("valid").asBoolean() ? "íntegro" : "NO COINCIDE").append('\n');
        }
        if (data.hasNonNull("evaluatedHash")) {
            text.append("Hash evaluado: ").append(data.path("evaluatedHash").asText()).append('\n');
        }
        shownValid = signature && integrity && response.success;
        text.append('\n').append(shownValid
                ? "La orden puede resolverse."
                : "ATENCIÓN: la orden presenta inconsistencias criptográficas y no debe autorizarse.");
        detail.setText(text.toString());
        save.setDisable(shown == null);
        authorize.setDisable(!shownValid);
        reject.setDisable(false);
        if (!shownValid) {
            Ui.warning(ctx.stage, "La verificación de firma o integridad falló. El servidor impedirá su autorización.");
        }
    }

    @FXML
    private void saveDocuments() {
        if (shown == null) {
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Guardar documento de respaldo");
        for (OrderData.Document document : shown.documents) {
            chooser.setInitialFileName(document.name);
            File target = chooser.showSaveDialog(ctx.stage);
            if (target == null) {
                return;
            }
            try {
                Files.write(target.toPath(), document.data());
            } catch (Exception error) {
                ctx.error(error);
                return;
            }
        }
    }

    /** RF-07 y RF-08: iniciar, MFA adicional, firma digital de la resolución y envío. */
    private void resolve(boolean approve) {
        final String id = selected();
        if (id == null) {
            return;
        }
        String reason = null;
        if (!approve) {
            TextInputDialog dialog = new TextInputDialog();
            dialog.initOwner(ctx.stage);
            dialog.setTitle("Rechazar orden");
            dialog.setHeaderText("Indica el motivo del rechazo");
            Optional<String> answer = dialog.showAndWait();
            if (!answer.isPresent() || answer.get().trim().isEmpty()) {
                return;
            }
            reason = answer.get().trim();
        }
        final String why = reason;
        ObjectNode payload = Json.object().put("orderId", id);
        if (why != null) {
            payload.put("reason", why);
        }
        ctx.status("Iniciando resolución…");
        ctx.api.async(() -> ctx.api.call(approve ? Operation.INIT_AUTHORIZE_ORDER : Operation.INIT_REJECT_ORDER, payload),
                response -> {
                    ctx.status(" ");
                    if (response.code != 202) {
                        ctx.fail(response);
                        return;
                    }
                    askMfa(id, approve, why, response.payload, 1);
                }, ctx::error);
    }

    private void askMfa(String id, boolean approve, String reason, ObjectNode challenge, int attempt) {
        byte[] code = MfaDialog.ask(ctx.stage, "Verificación adicional (MFA)",
                "Introduce tu código para " + (approve ? "autorizar" : "rechazar") + " la orden");
        if (code == null) {
            cancel(challenge);
            return;
        }
        ObjectNode presence = Json.object().put("challengeId", challenge.path("challengeId").asText())
                .put("proof", challenge.path("proof").asText()).put("orderId", id);
        ctx.status("Verificando código…");
        ctx.api.async(() -> ctx.api.call(Operation.VERIFY_RESOLUTION_MFA, presence, new ReadOnceSecret(code), true),
                response -> {
                    ctx.status(" ");
                    if (response.success) {
                        sign(id, approve, reason, challenge, presence);
                    } else if (attempt < MFA_ATTEMPTS) {
                        Ui.error(ctx.stage, response.message + "\nSi usaste un código reciente, espera al siguiente periodo de 30 s.");
                        askMfa(id, approve, reason, challenge, attempt + 1);
                    } else {
                        ctx.fail(response);
                    }
                }, ctx::error);
    }

    private void sign(String id, boolean approve, String reason, ObjectNode challenge, ObjectNode presence) {
        KeyPair pair = KeyAccess.unlock(ctx.stage, ctx.config.keyFile(ctx.api.username()),
                "Desbloquea tu llave privada para firmar la resolución");
        if (pair == null) {
            cancel(challenge);
            return;
        }
        ObjectNode payload;
        try {
            byte[] canonical = Signing.resolution(ctx.api.userId(), UUID.fromString(id),
                    UUID.fromString(challenge.path("challengeId").asText()), approve ? "AUTORIZADA" : "RECHAZADA",
                    Json.binary(challenge, "evaluatedHash", 32), reason);
            payload = presence.deepCopy().put("signature", Crypto.sign(pair.getPrivate(), canonical));
            if (reason != null) {
                payload.put("reason", reason);
            }
        } catch (Exception error) {
            ctx.error(error);
            return;
        }
        final ObjectNode request = payload;
        ctx.status("Enviando resolución firmada…");
        ctx.api.async(() -> ctx.api.call(approve ? Operation.AUTHORIZE_ORDER : Operation.REJECT_ORDER, request),
                response -> {
                    ctx.status(" ");
                    if (response.success) {
                        Ui.info(ctx.stage, approve ? "Orden autorizada y firmada." : "Orden rechazada y firmada.");
                        load(false);
                    } else {
                        ctx.fail(response);
                    }
                }, ctx::error);
    }

    private void cancel(ObjectNode challenge) {
        ObjectNode payload = Json.object().put("challengeId", challenge.path("challengeId").asText())
                .put("proof", challenge.path("proof").asText());
        ctx.api.async(() -> ctx.api.call(Operation.CANCEL_CHALLENGE, payload), response -> ctx.status("Resolución cancelada."),
                error -> ctx.status("Resolución cancelada."));
    }
}
