package com.securevault.protocol;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Properties;

public final class KeyFiles {
    private static final int ITERATIONS = 600000;
    private static final Base64.Encoder BASE64 = Base64.getEncoder();
    private static final Base64.Decoder DECODE = Base64.getDecoder();

    private KeyFiles() {}

    public static void create(Path file, char[] passphrase) throws GeneralSecurityException, IOException {
        try {
            if (passphrase.length < 12) {
                throw new IllegalArgumentException("La clave de archivo debe tener al menos 12 caracteres");
            }
            KeyPair pair = Crypto.rsa();
            byte[] salt = Crypto.random(16);
            byte[] iv = Crypto.random(12);
            byte[] key = Crypto.derive(passphrase, salt, ITERATIONS);
            byte[] secret = pair.getPrivate().getEncoded();
            byte[] pub = pair.getPublic().getEncoded();
            try {
                Properties properties = new Properties();
                properties.setProperty("version", "1");
                properties.setProperty("salt", BASE64.encodeToString(salt));
                properties.setProperty("iv", BASE64.encodeToString(iv));
                properties.setProperty("public", BASE64.encodeToString(pub));
                properties.setProperty("private.encrypted",
                        BASE64.encodeToString(Crypto.aes(true, key, iv, aad(pub), secret)));
                try (OutputStream out = Files.newOutputStream(file, StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE)) {
                    properties.store(out, "SecureVault RSA");
                }
            } finally {
                Arrays.fill(key, (byte) 0);
                Arrays.fill(secret, (byte) 0);
            }
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    public static KeyPair open(Path file, char[] passphrase) throws IOException, GeneralSecurityException {
        try {
            if (Files.size(file) > 8192) {
                throw new IOException("Archivo de llaves fuera de límite");
            }
            Properties properties = new Properties();
            try (InputStream input = Files.newInputStream(file)) {
                properties.load(input);
            }
            if (!"1".equals(properties.getProperty("version"))) {
                throw new IOException("Versión de llaves inválida");
            }
            byte[] pub = read(properties, "public");
            PublicKey publicKey = Crypto.publicRsa(pub);
            byte[] salt = read(properties, "salt");
            if (salt.length != 16) {
                throw new IOException("Salt inválido");
            }
            byte[] key = Crypto.derive(passphrase, salt, ITERATIONS);
            try {
                byte[] secret = Crypto.aes(false, key, read(properties, "iv"), aad(pub),
                        read(properties, "private.encrypted"));
                try {
                    PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(secret));
                    byte[] probe = Crypto.random(32);
                    if (!Crypto.verify(publicKey, probe, Crypto.sign(privateKey, probe))) {
                        throw new GeneralSecurityException("Par de llaves inconsistente");
                    }
                    return new KeyPair(publicKey, privateKey);
                } finally {
                    Arrays.fill(secret, (byte) 0);
                }
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    public static PublicKey pinnedProxy(Path publicFile, String fingerprint) throws IOException, GeneralSecurityException {
        if (Files.size(publicFile) > 4096) {
            throw new IOException("Llave pública fuera de límite");
        }
        byte[] encoded = Files.readAllBytes(publicFile);
        if (!MessageDigest.isEqual(Crypto.sha256(encoded), DECODE.decode(fingerprint))) {
            throw new GeneralSecurityException("Huella del Proxy incorrecta");
        }
        return Crypto.publicRsa(encoded);
    }

    private static byte[] aad(byte[] pub) {
        return new Canonical("SecureVault:key-file").bytes(pub).encode();
    }

    private static byte[] read(Properties properties, String name) throws IOException {
        String value = properties.getProperty(name);
        if (value == null) {
            throw new IOException("Archivo de llaves incompleto");
        }
        return DECODE.decode(value.getBytes(StandardCharsets.US_ASCII));
    }
}
