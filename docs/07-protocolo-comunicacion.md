# Protocolo SecureVault v1

## Integración con JavaFX

El código de red, los contratos y la firma canónica están en `shared/src/main/java/com/securevault/protocol`. Agrega esa ruta como fuente Maven del cliente y la dependencia Jackson Databind 2.20.1. El POM de Consola muestra la configuración `build-helper-maven-plugin`. `NetworkFlow.java` en las pruebas del Core demuestra el uso de todas las operaciones activas sin depender de JavaFX.

1. Verifica la huella del DER público mediante `KeyFiles.pinnedProxy`. Configura `ClientChannel` con la dirección del Proxy.
2. Crea `Protocol.Request` con un UUID nuevo, hora Unix en ms, operación, JWT cuando aplique, objeto JSON del caso de uso y un `ReadOnceSecret`. Pasa una matriz vacía si la operación carece de contraseña o TOTP.
3. Ejecuta `ClientChannel.request` fuera del hilo de JavaFX. Usa `response.code`, `response.message` y `response.payload`. Cada llamada consume su secreto.
4. Usa `KeyFiles` para llaves privadas RSA locales cifradas en properties y `Signing` y `OrderData` para generar los bytes a firmar. La clave de desbloqueo del archivo es independiente de la contraseña de la cuenta. Obtén los seis dígitos por teclado virtual y pásalos como bytes ASCII, sin incorporarlos al JSON ni a los registros.

### Autenticación, sesión y llaves

| Operación | Petición | Respuesta exitosa |
|---|---|---|
| LOGIN | `username`, contraseña UTF-8 en el secreto de lectura única | 202 con `challengeId`, `proof` y `expiresAt` |
| VERIFY_LOGIN_MFA | `challengeId`, `proof`, TOTP en el secreto | 200 con `token`, `userId`, `username`, `role` |
| CANCEL_CHALLENGE | `challengeId`, `proof` y JWT solo para resolución | 200 al cancelar |
| LOGOUT | JWT, payload vacío | 200 con revocación persistida |
| GET_PUBLIC_KEY | JWT de Operador o Supervisor, payload vacío | `keyId`, `publicKey` DER y `fingerprint`. Objeto vacío cuando falta registrar llave |
| REGISTER_PUBLIC_KEY | `publicKey` y `signature` generada por la nueva llave sobre `Signing.registerKey(userId, jti, publicKey)` | Llave activa. Para sustituirla, agrega `rotationSignature` sobre los mismos bytes con la llave anterior |

El desafío dura 120 s y admite tres intentos. El TOTP de seis dígitos tiene periodo de 30 s. Tras usar el código de acceso se requiere un nuevo periodo para usar TOTP en una resolución. El JWT dura 15 minutos. Su `jti` se lee del payload para construir la prueba de posesión local. Borra la sesión local al salir y comunica un fallo de revocación si no recibes confirmación.

### Órdenes financieras

| Operación | Petición | Respuesta exitosa |
|---|---|---|
| CREATE_ORDER | `OrderData.json()` y `signature` SHA256withRSA sobre `order.canonical(userId)` | 201 con `orderId` y `status=PENDIENTE`. 200 ante reintento idéntico |
| GET_ORDER_STATUS | `orderId` | Estado visible al propietario y Supervisor |
| GET_PENDING_ORDERS | Opcional `after` UUID | `entries` y, si procede, `nextAfter` |
| GET_ORDER_DETAILS | `orderId` pendiente | `order`, firma, llave e integridad por documento |
| VERIFY_ORDER_SIGNATURE | `orderId` pendiente | `signatureValid`, `integrityValid`, `evaluatedHash` y `verification` individual |
| INIT_AUTHORIZE_ORDER | `orderId` | 202 con desafío y `evaluatedHash` |
| INIT_REJECT_ORDER | `orderId` y `reason` | 202 con desafío y `evaluatedHash` |
| VERIFY_RESOLUTION_MFA | `challengeId`, `proof` y TOTP en el secreto | 200 con desafío validado |
| AUTHORIZE_ORDER / REJECT_ORDER | `orderId`, `challengeId`, `proof`, `signature` y `reason` para rechazo | 200 con estado terminal. Si se perdió la respuesta, consultar el estado |

El monto es decimal positivo de hasta 16 enteros y dos decimales. La fecha de creación es Unix en ms. Los documentos se mantienen en orden y se envían como `{name,type,content}`, con `content` Base64. El límite es de uno a cinco adjuntos y 5 MiB en conjunto. El operador conserva UUID, fecha y contenido firmado para reintentar. El supervisor firma `Signing.resolution(userId, orderId, challengeId, decision, evaluatedHash, reason)`. El valor `decision` es `AUTORIZADA` o `RECHAZADA`. Para autorizar usa `reason=null`.

### Auditoría

| Operación | Petición | Respuesta exitosa |
|---|---|---|
| GET_SECURITY_LOGS | Opcionales `after` (secuencia), `event` y `result` | `entries` y `nextAfter` si aplica |
| RUN_CRYPTO_AUDIT | Objeto vacío para empezar. `snapshot` y `offset` para páginas adicionales | `snapshot`, `total`, `complete`, `intact`, resultados individuales y `nextOffset` si aplica |

Muestra por registro `id`, `sequence`, hashes Base64 `stored` y `computed`, validez local `local`, continuidad `link`, confianza acumulada `trusted` y `detail`. Muestra una alerta cuando `intact=false` y el mensaje indica alteración. Una captura de más de 20 000 eventos se devuelve como incompleta. Los resultados por ejecución se conservan dos minutos y se asocian con el `jti` del auditor.

`REPORT_SECURITY_EVENT` se reserva para el Proxy. Códigos frecuentes: 200 operación completada, 201 creada, 202 MFA, 400 formato, 401 autenticación, 403 permiso, 404 recurso, 408 tiempo, 409 conflicto, 422 entrada, 460 firma, 461 integridad, 463 repetición, 503 disponibilidad. La conexión se cierra ante longitud externa inválida, autenticación M2M inválida o limitación temprana sin descifrar campos del cliente.

## Transporte y configuración

Cada conexión realiza una petición y una respuesta. La longitud exterior es un entero positivo big-endian de cuatro bytes. Los mensajes de operación son objetos UTF-8 JSON con versión, identificador, operación o código y payload. Para contraseña o MFA, `ClientChannel` incluye un campo binario opcional `secret` dentro del mensaje cifrado. El codec escribe y lee su Base64 directamente desde y hacia arreglos borrables, sin convertirlo a un `String`.

Cliente–Proxy usa RSA-OAEP con SHA-256 y MGF1 SHA-256, AES-256-GCM e IV de 12 bytes. La cabecera autenticada fija versión, dirección, UUID y tiempo de la petición. Proxy–Core usa TLS 1.2 con verificación de identidad de Core y HMAC-SHA256 por mensaje en ambas direcciones. El sobre M2M autentica versión, tipo, Access Key ID, timestamp, nonce y payload exacto. El Core compara el MAC antes de procesar solicitudes. El Proxy y el Core comprueban una ventana de 30 s y rechazan identificadores repetidos.

| Variable | Predeterminado / uso |
|---|---|
| `SECUREVAULT_PROXY_BIND`, `SECUREVAULT_PROXY_PORT` | `127.0.0.1`, `5000` |
| `SECUREVAULT_CORE_BIND`, `SECUREVAULT_CORE_HOST`, `SECUREVAULT_CORE_PORT` | `127.0.0.1`, `127.0.0.1`, `5001` |
| `SECUREVAULT_FRAME_MAX` | 12 MiB. Coordina su valor entre los módulos y conserva margen para adjuntos Base64 |
| `SECUREVAULT_REQUESTS_PER_SECOND` | 10 por IP y componente |
| `SECUREVAULT_CONNECT_MS`, `SECUREVAULT_READ_MS`, `SECUREVAULT_AUDIT_MS` | 5000, 10000, 60000 ms |
| `SECUREVAULT_ACCESS_KEY_ID`, `SECUREVAULT_PSK` | Identificador y secreto Base64 de 32 bytes, compartidos solo por Proxy y Core |
| `SECUREVAULT_DB_URL`, `SECUREVAULT_DB_USER`, `SECUREVAULT_DB_PASSWORD` | Solo Core. URL local y usuario `securevault_app` por defecto |
| `SECUREVAULT_TLS_STORE`, `SECUREVAULT_TLS_PASSWORD`, `SECUREVAULT_CORE_CERT` | PKCS12 y credencial en Core. Certificado público en Proxy |
| `SECUREVAULT_MFA_KEY_B64`, `SECUREVAULT_STORAGE_KEY_B64`, `SECUREVAULT_BINDING_KEY_B64` | Llaves de 32 bytes separadas, solo Core |
| `SECUREVAULT_JWT_KEYS`, `SECUREVAULT_JWT_KEY_PASSWORD` | Archivo protegido y credencial solo en Core |
| `SECUREVAULT_PROXY_KEYS`, `SECUREVAULT_PROXY_KEY_PASSWORD` | Archivo protegido y credencial solo en Proxy |

En un despliegue compartido, asigna archivos y variables de entorno a las cuentas de servicio correspondientes. Los identificadores de usuario, sesión, orden y desafío se verifican en Core.
