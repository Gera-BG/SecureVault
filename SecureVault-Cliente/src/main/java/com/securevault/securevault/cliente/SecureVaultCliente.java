package com.securevault.securevault.cliente;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;

public class SecureVaultCliente extends Application {

    @Override
    public void start(Stage stage) {
        Label mensaje = new Label("JavaFX funciona correctamente");

        StackPane root = new StackPane();
        root.getChildren().add(mensaje);

        Scene scene = new Scene(root, 400, 200);

        stage.setTitle("SecureVault - Prueba JavaFX");
        stage.setScene(scene);
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}