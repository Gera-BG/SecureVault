package com.securevault.securevault.cliente.controlador;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securevault.protocol.Crypto;
import com.securevault.protocol.Json;
import com.securevault.protocol.OrderData;
import com.securevault.protocol.Protocol.Operation;
import com.securevault.securevault.cliente.utilidades.Ui;
import java.io.File;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.ListView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;

/** RF-04: registrar órdenes firmadas con la llave privada del operador y consultar su estado (vista: FXMLOperador.fxml). */
public final class FXMLOperadorController {
    private static final String AMOUNT = "[0-9]{1,16}(\\.[0-9]{1,2})?";
    private Context ctx;
    @FXML
    private TextField amount;
    @FXML
    private TextField beneficiary;
    @FXML
    private TextArea description;
    @FXML
    private ListView<String> attachments;
    @FXML
    private Button retry;
    @FXML
    private TextField lookup;
    @FXML
    private ListView<String> orders;
    private final List<Path> files = new ArrayList<>();
    private final Map<String, String> created = new LinkedHashMap<>();
    private ObjectNode lastPayload;

    public void iniciar(Context ctx) {
        this.ctx = ctx;
    }

    @FXML
    private void quitar() {
        int index = attachments.getSelectionModel().getSelectedIndex();
        if (index >= 0) {
            files.remove(index);
            attachments.getItems().remove(index);
        }
    }

    @FXML
    private void consultar() {
        status(lookup.getText().trim());
    }

    @FXML
    private void addFiles() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Documento de respaldo");
        List<File> chosen = chooser.showOpenMultipleDialog(ctx.stage);
        if (chosen == null) {
            return;
        }
        for (File item : chosen) {
            if (files.size() == 5) {
                Ui.warning(ctx.stage, "Máximo cinco documentos por orden.");
                break;
            }
            files.add(item.toPath());
            attachments.getItems().add(item.getName());
        }
    }

    @FXML
    private void submit() {
        String value = amount.getText().trim();
        if (!value.matches(AMOUNT)) {
            Ui.error(ctx.stage, "El monto debe ser positivo, con hasta dos decimales.");
            return;
        }
        if (files.isEmpty()) {
            Ui.error(ctx.stage, "Agrega al menos un documento de respaldo.");
            return;
        }
        OrderData order;
        try {
            List<OrderData.Document> documents = new ArrayList<>();
            for (Path path : files) {
                String type = Files.probeContentType(path);
                documents.add(new OrderData.Document(path.getFileName().toString(),
                        type == null ? "application/octet-stream" : type, Files.readAllBytes(path)));
            }
            order = new OrderData(UUID.randomUUID(), new BigDecimal(value), beneficiary.getText().trim(),
                    description.getText().trim(), System.currentTimeMillis(), documents);
        } catch (IllegalArgumentException invalid) {
            Ui.error(ctx.stage, "Datos de la orden inválidos: " + invalid.getMessage()
                    + "\nRevisa monto, beneficiario, descripción, nombre, tipo y tamaño (5 MiB en total).");
            return;
        } catch (Exception error) {
            ctx.error(error);
            return;
        }
        KeyPair pair = KeyAccess.unlock(ctx.stage, ctx.config.keyFile(ctx.api.username()),
                "Desbloquea tu llave privada para firmar la orden");
        if (pair == null) {
            return;
        }
        try {
            lastPayload = order.json().put("signature", Crypto.sign(pair.getPrivate(), order.canonical(ctx.api.userId())));
        } catch (Exception error) {
            ctx.error(error);
            return;
        }
        resend();
    }

    /** Reenvía el mismo contenido firmado: el servidor responde 200 si ya la había registrado. */
    @FXML
    private void resend() {
        final ObjectNode payload = lastPayload;
        ctx.status("Enviando orden firmada…");
        ctx.api.async(() -> ctx.api.call(Operation.CREATE_ORDER, payload), response -> {
            ctx.status(" ");
            if (!response.success) {
                lastPayload = null;
                retry.setVisible(false);
                retry.setManaged(false);
                ctx.fail(response);
                return;
            }
            String id = response.payload.path("orderId").asText();
            created.put(id, response.payload.path("status").asText());
            showOrders();
            lastPayload = null;
            retry.setVisible(false);
            retry.setManaged(false);
            amount.clear();
            beneficiary.clear();
            description.clear();
            files.clear();
            attachments.getItems().clear();
            Ui.info(ctx.stage, "Orden registrada con estado " + response.payload.path("status").asText() + ".\nId: " + id);
        }, error -> {
            // Falló la red: se conserva la orden firmada para reintentar con el mismo identificador.
            retry.setVisible(true);
            retry.setManaged(true);
            ctx.error(error);
        });
    }

    private void status(String id) {
        if (id.isEmpty()) {
            return;
        }
        ctx.api.async(() -> ctx.api.call(Operation.GET_ORDER_STATUS, Json.object().put("orderId", id)), response -> {
            if (!response.success) {
                ctx.fail(response);
                return;
            }
            created.put(id, response.payload.path("status").asText());
            showOrders();
        }, ctx::error);
    }

    @FXML
    private void refreshAll() {
        final List<String> ids = new ArrayList<>(created.keySet());
        ctx.status("Actualizando estados…");
        ctx.api.async(() -> {
            Map<String, String> result = new LinkedHashMap<>();
            for (String id : ids) {
                com.securevault.protocol.Protocol.Response response =
                        ctx.api.call(Operation.GET_ORDER_STATUS, Json.object().put("orderId", id));
                result.put(id, response.success ? response.payload.path("status").asText() : "sin datos");
            }
            return result;
        }, result -> {
            ctx.status(" ");
            created.putAll(result);
            showOrders();
        }, ctx::error);
    }

    private void showOrders() {
        orders.getItems().clear();
        for (Map.Entry<String, String> entry : created.entrySet()) {
            orders.getItems().add(entry.getKey() + "  —  " + entry.getValue());
        }
    }
}
