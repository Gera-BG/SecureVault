package com.securevault.securevault.cliente.vista;

import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.layout.VBox;
import javafx.stage.Window;

public final class PassphraseDialog {
    public static final int MIN_LENGTH = 12;

    private PassphraseDialog() {}

    /**
     * Pide la clave del archivo de llaves. Con confirmación exige al menos 12 caracteres y que coincidan.
     * Devuelve un arreglo que el receptor debe borrar, o null si se cancela.
     */
    public static char[] ask(Window owner, String header, boolean confirm) {
        Dialog<char[]> dialog = new Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle("Clave del archivo de llaves");
        dialog.setHeaderText(header);
        PasswordField first = new PasswordField();
        first.setPromptText(confirm ? "Nueva clave (mínimo 12 caracteres)" : "Clave del archivo de llaves");
        PasswordField second = new PasswordField();
        second.setPromptText("Repite la clave");
        VBox box = new VBox(8, new Label("Esta clave es independiente de tu contraseña de la cuenta."), first);
        if (confirm) {
            box.getChildren().add(second);
        }
        box.setPadding(new Insets(10));
        ButtonType accept = new ButtonType("Aceptar", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().setContent(box);
        dialog.getDialogPane().getButtonTypes().addAll(accept, ButtonType.CANCEL);
        Node button = dialog.getDialogPane().lookupButton(accept);
        Runnable validate = () -> button.setDisable(confirm
                ? first.getText().length() < MIN_LENGTH || !first.getText().equals(second.getText())
                : first.getText().isEmpty());
        first.textProperty().addListener((observable, before, after) -> validate.run());
        second.textProperty().addListener((observable, before, after) -> validate.run());
        validate.run();
        dialog.setResultConverter(type -> type == accept ? first.getText().toCharArray() : null);
        char[] result = dialog.showAndWait().orElse(null);
        first.clear();
        second.clear();
        return result;
    }
}
