package com.securevault.securevault.core;

import com.securevault.protocol.Crypto;
import com.securevault.protocol.Environment;
import com.securevault.protocol.KeyFiles;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.Base64;

/** Local bootstrap helper. The password is provided through the process environment. */
public final class KeyFileTool {
    public static void main(String[] args) throws Exception {
        if (args.length < 1 || args.length > 2) {
            throw new IllegalArgumentException("Indica la ruta privada y, opcionalmente, el DER público");
        }
        Path path = Paths.get(args[0]);
        String password = Environment.required("SECUREVAULT_KEYFILE_PASSWORD");
        KeyFiles.create(path, password.toCharArray());
        if (args.length == 2) {
            byte[] pub = KeyFiles.open(path, password.toCharArray()).getPublic().getEncoded();
            Files.write(Paths.get(args[1]), pub, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            System.out.println(Base64.getEncoder().encodeToString(Crypto.sha256(pub)));
        }
    }
}
