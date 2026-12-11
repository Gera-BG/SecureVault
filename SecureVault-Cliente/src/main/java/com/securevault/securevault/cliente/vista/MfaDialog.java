package com.securevault.securevault.cliente.vista;

import javafx.scene.Node;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.stage.Window;

public final class MfaDialog {
    private MfaDialog() {}

    /** Devuelve los seis dígitos como bytes ASCII o null si el usuario cancela. */
    public static byte[] ask(Window owner, String title, String header) {
        Dialog<byte[]> dialog = new Dialog<>();
        dialog.initOwner(owner);
        dialog.setTitle(title);
        dialog.setHeaderText(header);
        VirtualKeypad keypad = new VirtualKeypad();
        ButtonType accept = new ButtonType("Aceptar", ButtonBar.ButtonData.OK_DONE);
        dialog.getDialogPane().setContent(keypad);
        dialog.getDialogPane().getButtonTypes().addAll(accept, ButtonType.CANCEL);
        Node button = dialog.getDialogPane().lookupButton(accept);
        button.disableProperty().bind(keypad.completeProperty().not());
        dialog.setResultConverter(type -> type == accept ? keypad.take() : null);
        byte[] result = dialog.showAndWait().orElse(null);
        keypad.clear();
        return result;
    }
}
