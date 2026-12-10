package com.securevault.protocol;

public final class Environment {
    private Environment() {}

    public static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("Falta " + name);
        }
        return value;
    }

    public static String value(String name, String fallback) {
        return System.getenv().getOrDefault(name, fallback);
    }

    public static int port(String name, int fallback) {
        return number(name, fallback, 1, 65535);
    }

    public static int number(String name, int fallback, int minimum, int maximum) {
        int value;
        try {
            value = Integer.parseInt(value(name, Integer.toString(fallback)));
        } catch (NumberFormatException invalid) {
            throw new IllegalArgumentException("Número inválido en " + name);
        }
        if (value < minimum || value > maximum) {
            throw new IllegalArgumentException("Valor fuera de límite en " + name);
        }
        return value;
    }
}
