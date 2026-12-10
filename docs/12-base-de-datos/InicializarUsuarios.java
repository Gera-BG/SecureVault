import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Java 8: genera SQL de 8 cuentas de laboratorio y credenciales locales.
 * No requiere Maven, JDBC ni bibliotecas externas. No ejecutar en produccion.
 */
public class InicializarUsuarios {
    private static final SecureRandom RNG = new SecureRandom();
    private static final int ITERACIONES = 600000;
    private static byte[] random(int n) { byte[] b = new byte[n]; RNG.nextBytes(b); return b; }
    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 255));
        return "X'" + s + "'";
    }
    private static String base32(byte[] b) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        int buf = 0, bits = 0;
        StringBuilder out = new StringBuilder();
        for (byte x : b) {
            buf = (buf << 8) | (x & 255); bits += 8;
            while (bits >= 5) { bits -= 5; out.append(alphabet.charAt((buf >>> bits) & 31)); }
            buf &= (1 << bits) - 1;
        }
        if (bits > 0) out.append(alphabet.charAt((buf << (5 - bits)) & 31));
        return out.toString();
    }
    private static byte[] derive(char[] pass, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pass, salt, ITERACIONES, 256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); }
        finally { spec.clearPassword(); }
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Indica una carpeta NUEVA y privada fuera del repositorio");
        Path dir = Paths.get(args[0]).toAbsolutePath();
        String envKey = System.getenv("SECUREVAULT_MFA_KEY_B64");
        byte[] key = envKey == null || envKey.trim().isEmpty() ? random(32) : Base64.getDecoder().decode(envKey);
        if (key.length != 32) throw new IllegalArgumentException("La llave MFA debe tener 32 bytes");
        if (Cipher.getMaxAllowedKeyLength("AES") < 256) throw new IllegalStateException("El JDK no permite AES-256");
        String[] users = {"operador1","operador2","operador3","supervisor1","supervisor2","supervisor3","auditor1","auditor2"};
        StringBuilder sql = new StringBuilder("-- Datos de laboratorio; no publicar sin revisar.\nUSE securevault_db;\nSET SESSION time_zone = '+00:00';\nSTART TRANSACTION;\nINSERT INTO usuario (id_usuario,id_rol,nombre_completo,username,password_hash,password_salt,password_iterations,mfa_secret_encrypted,mfa_secret_iv,mfa_key_id,activo) VALUES\n");
        StringBuilder secrets = new StringBuilder("PRIVADO - NO COMPARTIR NI SUBIR A GIT\nSECUREVAULT_MFA_KEY_B64=" + Base64.getEncoder().encodeToString(key) + "\nMFA_KEY_ID=mfa-v1\nTOTP: SHA1, 6 digitos, 30 segundos, secreto Base32.\n\n");
        try {
            for (int i = 0; i < users.length; i++) {
                String user = users[i];
                int role = i < 3 ? 1 : i < 6 ? 2 : 3;
                String name = (role == 1 ? "Operador " + (i+1) : role == 2 ? "Supervisor " + (i-2) : "Auditor " + (i-5));
                String password = "Sv!" + Base64.getUrlEncoder().withoutPadding().encodeToString(random(18));
                char[] pass = password.toCharArray();
                byte[] salt = random(16), secret = random(20), iv = random(12), hash = null;
                try {
                    hash = derive(pass, salt);
                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key,"AES"), new GCMParameterSpec(128,iv));
                    cipher.updateAAD(("SecureVault:MFA:v1:" + user).getBytes(StandardCharsets.UTF_8));
                    byte[] encrypted = cipher.doFinal(secret);
                    sql.append(" (").append(i+1).append(',').append(role).append(",'" ).append(name).append("','").append(user).append("',")
                       .append(hex(hash)).append(',').append(hex(salt)).append(',').append(ITERACIONES).append(',')
                       .append(hex(encrypted)).append(',').append(hex(iv)).append(",'mfa-v1',TRUE)")
                       .append(i == users.length-1 ? ";\n" : ",\n");
                    secrets.append(user).append("\n  password: ").append(password).append("\n  TOTP Base32: ").append(base32(secret)).append("\n\n");
                } finally { Arrays.fill(pass,'\0'); Arrays.fill(secret,(byte)0); if(hash != null) Arrays.fill(hash,(byte)0); }
            }
            sql.append("COMMIT;\nSELECT r.nombre,COUNT(*) AS total FROM usuario u JOIN rol r ON r.id_rol=u.id_rol GROUP BY r.id_rol,r.nombre ORDER BY r.id_rol;\n");
            Files.createDirectory(dir); // falla si ya existe, evita sobrescribir credenciales
            Files.write(dir.resolve("credenciales-privadas.txt"), secrets.toString().getBytes(StandardCharsets.UTF_8),StandardOpenOption.CREATE_NEW);
            Files.write(dir.resolve("03_securevault_usuarios.sql"),sql.toString().getBytes(StandardCharsets.UTF_8),StandardOpenOption.CREATE_NEW);
            System.out.println("Archivos creados en: " + dir + " (mantener privados)");
        } finally { Arrays.fill(key,(byte)0); }
    }
}
