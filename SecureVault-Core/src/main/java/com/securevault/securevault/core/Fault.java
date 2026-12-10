package com.securevault.securevault.core;

final class Fault extends Exception {
    final int code;

    Fault(int code, String message) {
        super(message);
        this.code = code;
    }

    static Fault credentials() {
        return new Fault(401, "Autenticación inválida o vencida");
    }

    static Fault forbidden() {
        return new Fault(403, "Operación denegada");
    }
}
