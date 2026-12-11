package com.securevault.securevault.cliente.utilidades;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.text.SimpleDateFormat;
import java.util.Date;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.stage.Window;

public final class Ui {
    private Ui() {}

    public static void error(Window owner, String text) {
        show(Alert.AlertType.ERROR, owner, text);
    }

    public static void info(Window owner, String text) {
        show(Alert.AlertType.INFORMATION, owner, text);
    }

    public static void warning(Window owner, String text) {
        show(Alert.AlertType.WARNING, owner, text);
    }

    public static boolean confirm(Window owner, String text) {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION, text, ButtonType.OK, ButtonType.CANCEL);
        alert.initOwner(owner);
        alert.setHeaderText(null);
        return alert.showAndWait().filter(button -> button == ButtonType.OK).isPresent();
    }

    private static void show(Alert.AlertType type, Window owner, String text) {
        Alert alert = new Alert(type, text, ButtonType.OK);
        alert.initOwner(owner);
        alert.setHeaderText(null);
        alert.showAndWait();
    }

    public static String date(long millis) {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date(millis));
    }

    public static String describe(Throwable error) {
        if (error instanceof IOException) {
            return "No fue posible comunicarse con el Proxy. Verifica que esté en ejecución. (" + error.getMessage() + ")";
        }
        if (error instanceof GeneralSecurityException) {
            return "Falló una verificación criptográfica: " + error.getMessage();
        }
        String message = error.getMessage();
        return message == null ? error.getClass().getSimpleName() : message;
    }

    public static Label heading(String text) {
        Label label = new Label(text);
        label.setStyle("-fx-font-size: 15px; -fx-font-weight: bold;");
        return label;
    }
}
