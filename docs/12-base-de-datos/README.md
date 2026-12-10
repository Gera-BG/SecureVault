# Base de datos SecureVault

- `01_securevault_schema.sql` crea el esquema MySQL 8 con 9 tablas, 13 llaves foráneas y 3 roles. Inicialización para un esquema vacío.
- `02_securevault_jdbc.sql` aprovisiona `securevault_app@localhost` con una contraseña aleatoria devuelta localmente y acceso TLS. Otorga actualización únicamente a las columnas requeridas. Para una cuenta existente usa el verificador JDBC del Core.
- `InicializarUsuarios.java` genera el SQL inicial y sus credenciales en una carpeta nueva privada. Compila con `javac -encoding UTF-8 InicializarUsuarios.java` y ejécutalo con `java InicializarUsuarios RUTA_PRIVADA_NUEVA`. Carga el SQL resultante como administrador únicamente en una instalación nueva. Conserva la llave MFA generada o proporcionada por `SECUREVAULT_MFA_KEY_B64`.
- [Modelo relacional](../ModeloRelacional_SecureVault.mwb)

La única cuenta JDBC es `securevault_app`. Los ocho usuarios de aplicación son `operador1` a `operador3`, `supervisor1` a `supervisor3` y `auditor1` a `auditor2`. La BD contiene salt y hash PBKDF2 y el secreto MFA cifrado. En loopback el JDBC exige TLS. Fuera de loopback valida el certificado y la identidad mediante el almacén de confianza de Java.

Usa `scripts/Iniciar-Backend.ps1 -Modo Verificar` para confirmar que la cuenta restringida se conecta, lee las 9 tablas y conserva permisos de solo SELECT e INSERT para bitácora. Las comprobaciones UPDATE y DELETE tienen un predicado que nunca selecciona filas.
