package com.securevault.securevault.cliente.utilidades;

import java.io.IOException;
import javafx.fxml.FXMLLoader;

/** Carga las pantallas FXML (carpeta vista de los recursos) junto con su controlador. */
public final class Vistas {
    private static final String RUTA = "/com/securevault/securevault/cliente/vista/";

    private Vistas() {}

    public static final class Carga<N, C> {
        public final N raiz;
        public final C controlador;

        Carga(N raiz, C controlador) {
            this.raiz = raiz;
            this.controlador = controlador;
        }
    }

    public static <N, C> Carga<N, C> cargar(String archivo) throws IOException {
        FXMLLoader loader = new FXMLLoader(Vistas.class.getResource(RUTA + archivo));
        N raiz = loader.load();
        C controlador = loader.getController();
        return new Carga<>(raiz, controlador);
    }
}
