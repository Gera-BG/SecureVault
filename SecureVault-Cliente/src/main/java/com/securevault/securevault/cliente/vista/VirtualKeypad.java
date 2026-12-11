package com.securevault.securevault.cliente.vista;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;

/**
 * Teclado virtual para el código MFA. Solo acepta clics, con los dígitos en orden aleatorio, y guarda
 * el código en un arreglo byte[] que se sobrescribe con ceros al entregarlo (Read-Once).
 */
public final class VirtualKeypad extends VBox {
    public static final int LENGTH = 6;
    private final byte[] digits = new byte[LENGTH];
    private int count;
    private final Label display = new Label();
    private final BooleanProperty complete = new SimpleBooleanProperty(false);

    public VirtualKeypad() {
        super(12);
        setAlignment(Pos.CENTER);
        setPadding(new Insets(10));
        display.setStyle("-fx-font-size: 22px; -fx-font-family: monospace;");
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            order.add(i);
        }
        Collections.shuffle(order, new SecureRandom());
        GridPane grid = new GridPane();
        grid.setHgap(8);
        grid.setVgap(8);
        grid.setAlignment(Pos.CENTER);
        for (int i = 0; i < 9; i++) {
            grid.add(digit(order.get(i)), i % 3, i / 3);
        }
        Button erase = new Button("Borrar");
        erase.setFocusTraversable(false);
        erase.setPrefSize(70, 40);
        erase.setOnAction(event -> {
            if (count > 0) {
                digits[--count] = 0;
                refresh();
            }
        });
        Button reset = new Button("Limpiar");
        reset.setFocusTraversable(false);
        reset.setPrefSize(70, 40);
        reset.setOnAction(event -> clear());
        grid.add(erase, 0, 3);
        grid.add(digit(order.get(9)), 1, 3);
        grid.add(reset, 2, 3);
        getChildren().addAll(display, grid);
        refresh();
    }

    private Button digit(int value) {
        Button button = new Button(Integer.toString(value));
        button.setFocusTraversable(false);
        button.setPrefSize(70, 40);
        button.setOnAction(event -> {
            if (count < LENGTH) {
                digits[count++] = (byte) ('0' + value);
                refresh();
            }
        });
        return button;
    }

    private void refresh() {
        StringBuilder dots = new StringBuilder();
        for (int i = 0; i < LENGTH; i++) {
            dots.append(i < count ? "● " : "○ ");
        }
        display.setText(dots.toString().trim());
        complete.set(count == LENGTH);
    }

    public BooleanProperty completeProperty() {
        return complete;
    }

    /** Entrega una copia del código y borra el arreglo interno. */
    public byte[] take() {
        byte[] result = Arrays.copyOf(digits, count);
        clear();
        return result;
    }

    public void clear() {
        Arrays.fill(digits, (byte) 0);
        count = 0;
        refresh();
    }
}
