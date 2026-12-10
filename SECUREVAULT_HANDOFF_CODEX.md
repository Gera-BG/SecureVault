# SecureVault — Plan maestro y traspaso de desarrollo a Codex

**Actualización posterior al traspaso.** Consulta el [avance y los resultados comprobados](docs/avance.md). El estado inicial de este documento se conserva como referencia histórica.

**Corte de avance:** 9 de diciembre de 2026, 19:47 (hora de México). **Entrega oficial:** 11 de diciembre de 2026. El equipo tiene un plazo operativo mucho más corto: el usuario indicó anteriormente menos de 10 horas disponibles. Priorizar implementación y evidencias sobre redacción adicional. No asumir que quedan las mismas 10 horas.

## 1. Instrucción principal para Codex

Actúa como agente de desarrollo de SecureVault. Continúa sobre el repositorio existente, no crees otro proyecto desde cero. Inspecciona `git status`, archivos, POM, documentación, SQL y clases reales antes de modificar. Determina qué está implementado de verdad, qué solo está diseñado y qué falta. Empieza en fase 2.8–2.11 (usuarios, permisos y conexión JDBC) y avanza con las siguientes fases en orden de dependencias. Implementa, compila y prueba cada incremento; no te limites a proponer código o un plan. Si tienes acceso a terminal y archivos, realiza las modificaciones ahí. No sobrescribas cambios del compañero, no hagas reset/clean destructivo, no borres bases de datos ni regeneres credenciales existentes sin autorización. Usa commits pequeños y descriptivos; no publiques secretos. Reporta archivos modificados, comandos ejecutados, resultados reales, pendientes y bloqueos. No marques una fase completa solo porque exista documentación o código que no se haya probado. No uses respuestas simuladas como evidencias reales.

## 2. Contexto técnico y requisitos

Proyecto académico de Aspectos de Seguridad para el Desarrollo de Software, Ingeniería de Software. SecureVault gestiona órdenes financieras críticas con confianza cero, segregación de funciones, mínimo privilegio, integridad, confidencialidad y trazabilidad. No requiere transferir dinero real; el flujo termina con una resolución de autorización o rechazo. Priorizar seguridad sobre apariencia de la interfaz.

- Repositorio: `https://github.com/Gera-BG/SecureVault.git` (privado), rama `main`; equipo de dos personas. Ruta histórica en Windows: `C:\Users\Gerardo\OneDrive\Documentos\NetBeansProjects\SecureVault`; comprobar ruta actual.
- NetBeans 23, JDK 8 (`1.8.0_503` fue verificado), JavaFX 8, Maven, Scene Builder, MySQL Server 8.0, Workbench y Wireshark. IDE puede usar JDK 17, pero los tres proyectos deben compilar/ejecutar con compatibilidad Java 8. No migrar a Spring, Java 21, HTTP REST u otro stack.
- Tres proyectos Maven independientes en el mismo repositorio: `SecureVault-Cliente` (JavaFX), `SecureVault-Consola` (Proxy/Firewall de consola), `SecureVault-Core` (servidor central de consola + JDBC). No asumir un POM padre existente. Se permite compartir código de protocolo mediante una estrategia compatible, sin convertirlo en otro servicio desplegable ni duplicar contratos divergentes.
- Arquitectura: Cliente → Proxy (TCP 5000) → Core (TCP 5001, privado) → MySQL (JDBC 3306). Respuestas por el mismo camino. Cliente sin conexión directa a Core ni BD, Proxy sin BD. Desarrollo localhost; en LAN configurar enlaces/ACL, no exponer Core innecesariamente.
- Roles: OPERADOR registra solicitudes firmadas; SUPERVISOR consulta pendientes, verifica firma y autoriza/rechaza con MFA adicional y firma propia; AUDITOR consulta bitácora y realiza auditoría criptográfica por registro. Validar RBAC en Core, nunca solo en UI. Nadie resuelve su propia orden.
- Ajustes del profesor posteriores al PDF: de 1 a 5 documentos de respaldo por orden; llaves del cliente en `.properties`; llaves del servidor pueden quedar en properties o BD cifradas (se eligió properties protegidos); mínimo tres operadores y tres supervisores, uno o dos auditores (se eligieron dos); auditoría visible por cada registro, no solo por bloque; diagramas de secuencia de todos los flujos. Conservar 11 CU; no agregar actores ni casos de uso sin necesidad. El límite exacto adicional de CU no quedó expresado en la conversación.
- Documento base: `ProyectoFinal.pdf`, págs. 1–5. Requisitos del profesor: Java 8, sockets, JDBC, HmacSHA256 con PSK/Access Key ID por mensaje, secretos M2M en variables de entorno, límites de peticiones y trama, token firmado por solicitud protegida, primitivas de dominio inmutables, SHA256withRSA, cifrado en reposo, bitácora, teclado virtual y Read-Once Objects, privilegios mínimos, tres pruebas reales y documentación técnica. Los demás parámetros de este plan son decisiones de diseño acordadas/propuestas, no todos exigencias textuales.

## 3. Estado real al traspaso

| Fase | Peso orientativo | Estado al corte |
|---|---:|---|
| 0. Preparación | 3% | 100%, verificada previamente |
| 1. Análisis y diseño | 5% | 12/13 (92.3%); diagramas de secuencia pospuestos |
| 2. Base de datos | 7% | 8/12 (66.7%) según último estado; usuarios, comprobaciones, conexión y versionado por verificar |
| 3. Sockets y protocolo | 8% | Pendiente de implementación/verificación |
| 4. Servicios criptográficos | 12% | Pendiente de implementación/verificación |
| 5. Proxy/Firewall | 8% | Pendiente |
| 6. Autenticación, MFA, tokens y permisos | 12% | Pendiente |
| 7. Órdenes financieras | 12% | Pendiente |
| 8. Bitácora y auditoría | 8% | Pendiente |
| 9. JavaFX | 8% | Solo ventana inicial de prueba verificada en fase 0; funcionalidades pendientes |
| 10. Integración y despliegue | 5% | Pendiente |
| 11. Pruebas de seguridad | 7% | Plan redactado; ejecución pendiente |
| 12. Documentación final y entrega | 5% | Documentación preliminar existente; cierre pendiente |

Avance ponderado orientativo: 3 + 5×12/13 + 7×8/12 = 12.3% del plan original. No es porcentaje medido de código ni de cumplimiento final; no contabiliza como completadas actividades meramente diseñadas. Recalcular tras inspección del repositorio. Fase 1 y fase 2 pueden cerrarse en paralelo con implementación posterior.

### Fase 0 — Preparación (completada)

- [x] JDK 8 y JavaFX disponibles; Maven `clean install` exitoso en los tres módulos en su estado inicial. Ventana JavaFX básica abierta.
- [x] Git inicializado, rama main, remoto, commits iniciales `740d79d` y `4763818` enviados anteriormente; estado actual por comprobar.
- [x] MySQL80 activo, puerto 3306 y Wireshark loopback comprobados previamente. Scene Builder y Workbench instalados.
- [ ] Verificar de nuevo entorno y POM antes de programar; la preparación previa no garantiza compilación del código nuevo. Mantener `.gitignore` para `target`, archivos privados, `.env` y llaves reales.

### Fase 1 — Análisis y diseño (12/13)

- [x] 1.1 RF: 11 requisitos funcionales.
- [x] 1.2 RNF: 22 requisitos no funcionales/de seguridad.
- [x] 1.3 Actores (tres) y 1.4 permisos.
- [x] 1.5 Diagrama CU y 1.6 descripciones de los 11 CU.
- [x] 1.7 Ciclo de vida, 17 reglas de negocio y trazabilidad CU–RN.
- [x] 1.8 Arquitectura de cuatro capas y responsabilidades.
- [x] 1.9 Protocolo de comunicación (17 reglas PC).
- [x] Actualizaciones del profesor incorporadas según confirmación del usuario.
- [x] 1.10 Diseño criptográfico (22 especificaciones MC).
- [ ] 1.11 Diagramas de secuencia: DS-01 a DS-11, flujo básico, alternativos y excepciones. Solo se propuso el diseño de DS-01 en chat; el usuario pospuso elaborarlos. Hacerlos al estabilizar código, mediante UML/PlantUML si facilita, sin omitir flujos documentados.
- [x] 1.12 Seis vulnerabilidades potenciales con cadena Bug → Vulnerabilidad → Amenaza → Riesgo, OWASP 2025 y mitigaciones.
- [x] 1.13 Plan de pruebas PS-01 a PS-12. No confundir planificación con pruebas realizadas.

Documentación esperada (comprobar en repo y Google Docs si está disponible): `docs/01-requisitos-funcionales.md`, `02-requisitos-no-funcionales.md`, `03-actores-permisos.md`, `04-casos-de-uso/`, `05-ciclo-vida-orden.md`, `06-arquitectura-componentes.md`, `07-protocolo-comunicacion.md`, `08-mecanismos-criptograficos.md`, `09-diagramas-secuencia/` pendiente, `10-analisis-vulnerabilidades.md`, `11-plan-pruebas-seguridad.md`, `12-base-de-datos/`. No asumir que todos los documentos de Google Docs fueron exportados o versionados.

### Fase 2 — MySQL (PUNTO ACTUAL)

- [x] 2.1 Entidades y esquema `securevault_db`.
- [x] 2.2 Diccionario de datos.
- [x] 2.3 Modelo conceptual ER con nueve entidades y 13 relaciones, correcciones discutidas.
- [x] 2.4 Modelo relacional corregido obtenido mediante Reverse Engineer, mostrado en captura de Workbench; nombre recomendado `ModeloRelacional_SecureVault.mwb`, guardado final por verificar.
- [x] 2.5 SQL de esquema preparado.
- [x] 2.6 Tablas creadas según avance y captura de modelo importado; comprobar las nueve en BD.
- [x] 2.7 Tres roles incluidos en script; comprobar registros reales.
- [ ] 2.8 Ocho usuarios iniciales: se entregó generador, no se recibió confirmación de inserción. NO regenerar si existen. Verificar primero.
- [x] 2.9 Usuario JDBC `securevault_app`@`localhost` creado (captura). Contraseña se mostró en captura, se recomendó rotarla; rotación y concesiones completas por confirmar.
- [ ] 2.10 Verificar restricciones y permisos efectivos, incluidos intentos denegados sobre bitácora.
- [ ] 2.11 Conectar SecureVault-Core mediante JDBC, ejecutar consulta de prueba con usuario restringido.
- [ ] 2.12 Versionar scripts y modelo (commit/push no confirmados). Excluir datos sensibles y verificar que no se suba el archivo de credenciales.

Archivos preparados: `01_securevault_schema.sql`, `02_securevault_jdbc.sql`, `InicializarUsuarios.java`. El generador produce `03_securevault_usuarios.sql` y `credenciales-privadas.txt` en una carpeta nueva fuera del repositorio, normalmente `%USERPROFILE%\SecureVault-local`. El directorio privado ya aparece en una captura, pero no sabemos si se insertaron los usuarios. No ejecutar los scripts 01/02 nuevamente sobre una BD inicializada. No usar `root` en el Core.

## 4. Arranque inmediato: completar fase 2

1. Ejecutar como administrador estas consultas sin mostrar secretos:

```sql
USE securevault_db;
SHOW TABLES;
SELECT id_rol,nombre FROM rol ORDER BY id_rol;
SELECT u.id_usuario,u.username,r.nombre AS rol,u.activo
FROM usuario u JOIN rol r ON u.id_rol=r.id_rol ORDER BY u.id_usuario;
SHOW GRANTS FOR 'securevault_app'@'localhost';
SELECT COUNT(*) AS total_fk FROM information_schema.TABLE_CONSTRAINTS
WHERE CONSTRAINT_SCHEMA='securevault_db' AND CONSTRAINT_TYPE='FOREIGN KEY';
```

Esperado: 9 tablas, 13 FK, tres roles y ocho usuarios (operador1–3, supervisor1–3, auditor1–2). Si usuarios faltan y el SQL generado existe, ejecutarlo una sola vez como admin, sin reemplazar registros existentes. Si no existe, ejecutar `javac InicializarUsuarios.java` y `java InicializarUsuarios <ruta-nueva-privada>` con JDK8. El generador falla intencionalmente si la carpeta ya existe; no borrarla para forzar ejecución. Si hay carga parcial, conciliar cuidadosamente antes de insertar. Guardar las credenciales y llaves en entorno privado, no imprimirlas. Rotar contraseña JDBC si no se ha hecho tras la captura; no regenerar la llave MFA ya utilizada.

2. Leer `01_securevault_schema.sql` como contrato físico. Nombres reales SINGULARES: `rol`, `usuario`, `llave_publica`, `orden`, `documento_respaldo`, `resolucion`, `desafio_mfa`, `token_revocado`, `bitacora_seguridad`. `id_rol`, no `idrol`. El PDF original usa nombres plurales en tablas mínimas, pero el modelo actual contiene los equivalentes singulares; conservar consistencia o confirmar antes de renombrar. Usar backticks para `orden` en SQL. No crear tablas duplicadas.
3. Añadir al POM del Core un MySQL Connector/J compatible con Java 8 y MySQL 8 (por ejemplo, 8.0.33 como punto de partida; verificar dependencias y compatibilidad efectiva). Crear `DatabaseConfig`/`ConnectionFactory` y prueba de conexión. Configurar `SECUREVAULT_DB_URL`, `SECUREVAULT_DB_USER`, `SECUREVAULT_DB_PASSWORD` mediante variables de entorno (nombres propuestos); URL local `jdbc:mysql://127.0.0.1:3306/securevault_db`, UTC y TLS con verificación de certificado cuando haya red no local. No resolver errores de TLS deshabilitando validación en una red hostil. Usar try-with-resources, PreparedStatement, transacciones.
4. Comprobar que usuario restringido puede leer roles y usuarios y que UPDATE/DELETE de bitácora son denegados; no modificar datos legítimos para probar permisos. Usar un entorno de laboratorio/transacción segura. El usuario JDBC solo tiene SELECT e INSERT en bitácora; UPDATE de tablas operativas está limitado a columnas específicas según script.
5. Guardar SQL y modelo en `docs/12-base-de-datos/` o ruta ya usada. Confirmar compilación, conexión y pruebas de permisos antes de declarar fase 2 completa.

### Compatibilidad imprescindible con el generador existente

`InicializarUsuarios.java` genera PBKDF2WithHmacSHA256 (600000 iteraciones, salt 16 bytes, resultado 32 bytes), secreto TOTP de 20 bytes, AES/GCM/NoPadding con IV 12 bytes y tag 128 bits anexado al ciphertext (36 bytes en total). La llave MFA de 32 bytes viene de `SECUREVAULT_MFA_KEY_B64` o se genera inicialmente. **AAD exacto UTF-8: `SecureVault:MFA:v1:` + username**. `mfa_key_id = mfa-v1`. TOTP HmacSHA1, 6 dígitos, 30 segundos. Mantener esta compatibilidad al descifrar en Core; de otro modo los ocho usuarios no podrán autenticar. El generador no crea llaves RSA de firma. El fichero de credenciales contiene secretos de laboratorio; no subirlo ni copiarlo a logs. El generador se probó previamente con JDK moderno en modo Java 8, no se ha confirmado su ejecución en JDK 8 local.

## 5. Fases restantes: implementación y criterios de cierre

### Fase 3 — Sockets y protocolo

- [ ] Implementar framing común: 4 bytes big-endian (longitud positiva), luego bytes de contenido; validar antes de asignar memoria, `readFully`, UTF-8, JSON, timeouts, cierre de recursos. Sin deserialización Java de objetos remotos. Limitar conexiones concurrentes y parsing.
- [ ] Crear transporte en cliente, listener Proxy y listener Core. Configuración externa de hosts/puertos. Solicitudes y respuestas correlacionadas por UUID. Core no acepta operaciones sin autenticación M2M; no dejar un bypass de prueba habilitado. Pruebas unitarias de tramas truncadas, inválidas y excedidas.
- [ ] Acordar contrato único entre módulos: `version`, `requestId`, `operation`, `timestamp` (ms Unix), `token`, `payload`; respuesta `version`, `requestId`, `success`, `code`, `message`, `payload`.
- [ ] Límite 12 MiB/trama, total documentos 5 MiB, 10 solicitudes/seg/IP, conexión 5 s, lectura normal 10 s, auditoría hasta 60 s. Valores propuestos configurables. Paginar consultas y resultados de auditoría para no exceder trama.
- **Cierre:** pruebas de framing e intercambio real protegido con Proxy/Core (depende de fases 4 y 5), sin salto de capas. No declarar canal seguro hasta completar esas fases.

### Fase 4 — Criptografía y llaves

- [ ] Servicios reutilizables con pruebas: AES-256-GCM (IV 12 bytes único por llave, tag 128 bits), RSA-OAEP 2048 (SHA-256 y MGF1 SHA-256 explícitos), SHA256withRSA, SHA-256, HmacSHA256, PBKDF2, SecureRandom, TOTP, JWT RS256 con biblioteca compatible o implementación revisada según RFC.
- [ ] Cliente–Proxy: cifrado híbrido por intercambio, llave AES aleatoria protegida con llave pública RSA del Proxy autenticada previamente; respuesta cifrada con IV distinto, AAD que vincule versión, dirección y requestId. Validar replay del mensaje externo antes de reenviar. Proxy descifra por diseño, por lo que es componente privilegiado; no registrar plaintext. No confundir Base64 con cifrado.
- [ ] Proxy–Core: TLS 1.2 o superior disponible, certificado confiable/validado, más PSK/HMAC. PSK 32 bytes en `SECUREVAULT_PSK` (Base64), Access Key ID en `SECUREVAULT_ACCESS_KEY_ID`. HMAC sobre representación inequívoca de versión, Access Key ID, timestamp, nonce y bytes exactos del payload. Ventana 30 s; cache de nonces atómica y acotada por vigencia. Comparación segura. HMAC no cifra.
- [ ] Generar llaves independientes para usuarios (RSA por cada operador/supervisor), Proxy (intercambio), Core (firma de JWT), almacenamiento y HMAC de vinculación. Archivos `.properties` con privada PKCS#8 cifrada AES-GCM; PBKDF2/salt para llaves locales y secreto de protección externo para servicios. Nunca llaves privadas en repo/recursos empaquetados o BD de usuarios. Llaves públicas X.509 DER y huella SHA-256. Registrar llave pública con prueba de posesión e identidad validada; HMAC independiente de vinculación (`mac_vinculacion`); impedir sustitución no autorizada. Mantener llave histórica para verificar firmas previas.
- [ ] Cifrado en reposo en Core: monto, beneficiario, descripción, nombre y contenido de documentos, motivo rechazo, secreto MFA. Sobre campos generales definir formato binario versionado (key ID, IV, ciphertext+tag) y AAD ligada a campo/orden/documento. Para MFA conservar exactamente formato del generador. No exceder tamaños SQL. No guardar llaves de descifrado junto a datos sin protección.
- [ ] Definir `CanonicalDataEncoder` versionado: UTF-8, orden fijo, prefijos de longitud, null explícito, decimal normalizado con BigDecimal, fechas UTC milisegundos, UUID, documentos en orden de posición. Cliente/Core deben producir exactamente mismos bytes. Definir dominios separados para firma de orden, resolución, HMAC y bitácora. Probar roundtrip y rechazo de datos alterados.
- [ ] `ReadOnceSecret`: char[]/byte[] de consumo único, `Arrays.fill` y `PBEKeySpec.clearPassword`; evitar String en contraseñas/secretos y minimizar copias de frameworks. No prometer borrado absoluto de JVM.
- **Cierre:** pruebas criptográficas reales positivas y negativas, JDK8 validado, llaves y secretos protegidos, contratos interoperables.

### Fase 5 — Proxy/Firewall

- [ ] Escuchar 5000; controlar longitud y conexiones, aplicar rate limiting por IP/socket antes de operaciones costosas; limitar memoria, concurrencia y tiempo. Rechazar solicitudes inválidas sin reenviarlas.
- [ ] Descifrar/validar trama Cliente–Proxy, generar envoltorio autenticado M2M, reenviar por TLS hacia 5001, recibir y cifrar respuesta vinculada a solicitud. Reportar eventos propios por canal autenticado o diagnóstico independiente cuando no sea posible. `REPORT_SECURITY_EVENT` es exclusivamente M2M, no una operación libre para usuario; distinguir solicitudes originadas por Proxy de solicitudes cliente.
- [ ] Core verifica Access Key ID, HMAC, timestamp/nonce y rechaza antes de negocio. Respuestas protegidas en ambos enlaces. No mostrar host/puerto privado ni detalles de errores al cliente. Configurar aislamiento de red; localhost por sí solo no impide acceso local directo, HMAC es obligatorio.
- **Cierre:** petición válida extremo a extremo, HMAC inválido/repetido y trama excesiva rechazados, rate limiting comprobado.

### Fase 6 — Autenticación, MFA, JWT y RBAC (CU-01, CU-02, CU-03)

- [ ] DAO de usuarios/roles y desafíos; validar cuenta activa, PBKDF2 y límites de intentos. Respuesta genérica a credenciales erróneas; nunca emitir JWT antes de MFA.
- [ ] Login en dos pasos: `LOGIN` → desafío 120 s, máximo 3 intentos, secreto aleatorio de posesión cuyo hash queda en BD → `VERIFY_LOGIN_MFA`. TOTP individual según generador; tolerancia máximo un periodo adyacente; actualizar `ultimo_periodo_totp` atómicamente para impedir reutilización. Consumir desafío de forma atómica. Manejar cancelación y expiración.
- [ ] JWT RS256, vigencia 15 min, `sub`, `role`, `iss=SecureVault-Core`, `aud=SecureVault`, `iat`, `exp` (segundos), `jti` UUID. Validar algoritmo fijo, firma, issuer/audience, fechas, revocación, rol y cuenta activa en cada operación protegida. No secretos en payload. `LOGOUT` registra jti en `token_revocado`, limpiar sesión local incluso ante fallo; advertir si revocación no confirmada.
- [ ] RBAC en Core, denegación por defecto; gestionar llaves públicas (CU-03) para operador/supervisor, generar/recuperar privadas localmente. Registro seguro con prueba de posesión, sin enviar privada. Separar credencial de desbloqueo de archivo de llaves de la autenticación del servidor.
- [ ] MFA adicional de supervisor: desafío de un solo uso vinculado a sesión jti, usuario, orden, tipo de resolución y hash de contenido, revalidar y consumir atómicamente con resolución.
- **Cierre:** ocho cuentas funcionan con TOTP real, roles correctos, logout/revocación, rechazo de JWT alterado, MFA incorrecto/reutilizado y permiso indebido; no omitir MFA por falta de tiempo.

### Fase 7 — Órdenes financieras (CU-04 a CU-08)

- [ ] Implementar primitivas de dominio inmutables (monto BigDecimal positivo y escala acordada, beneficiario, descripción, identificadores, documentos, resolución). Validaciones en Core y preliminares en UI. Mínimo 1 máximo 5 archivos, 5 MiB total; validar tamaño real y nombres, no ejecutar adjuntos.
- [ ] Operador: UUID antes de firmar; hash SHA-256 individual de documentos; firma SHA256withRSA del contenido canónico (identidad, UUID, monto, beneficiario, descripción, fecha de creación, cantidad y referencias de cada documento). Core verifica actor/llave/firmas/hashes, cifra campos, guarda orden PENDIENTE y documentos más evento de seguridad en una transacción. Reintentos con mismo UUID: misma identidad y contenido firmado devuelven estado existente; conflicto si no coinciden.
- [ ] Supervisor: listar pendientes, consultar detalles y documentos, verificar firma original y cada hash; mostrar resultado individual. Revalidar en servidor antes de autorizar, no confiar en estado visual anterior. `GET_ORDER_STATUS` con autorización por propietario/rol, útil para fallos de comunicación.
- [ ] Autorizar/rechazar: únicamente supervisor, no propia orden, orden PENDIENTE, MFA adicional, firma supervisor vinculada a hash del contenido evaluado, orden, supervisor, decisión, desafío, motivo obligatorio para rechazo. Una firma original inválida impide autorización, pero puede motivar rechazo si el contenido evaluado puede identificarse con seguridad. Preservar firma original. Bloquear orden y desafío en transacción, revalidar contenido exacto y vigencia, guardar resolución única, actualizar estado, consumir desafío y agregar evento de bitácora; rollback completo ante error. Mantener orden AUTORIZADA/RECHAZADA terminal, sin edición ni reapertura.
- [ ] Esquema ya refuerza titularidad de llaves y asociación desafío–supervisor–orden mediante FK compuestas. No confiar solo en FK: validar tipo de desafío, sesión, hash, estado, vigencia, rol y segregación.
- **Cierre:** registrar, consultar, verificar, autorizar y rechazar con usuarios distintos, pruebas de 0/1/5/6 documentos, firma inválida, MFA, resolución concurrente/idempotencia y rollback. No mover dinero real.

### Fase 8 — Bitácora y auditoría (CU-09 a CU-11)

- [ ] `AuditChainService`: campos de evento según SQL, secuencia lógica consecutiva (no auto_increment), hash génesis 32 bytes cero, SHA256(canonicalEvent + hash anterior con codificación inequívoca). Registrar logins, fallos, logout, llaves, operaciones, denegaciones, errores M2M, eventos de Proxy y auditorías, sin contraseñas, tokens completos, códigos MFA ni secretos. No atribuir identidad no validada.
- [ ] Serializar append mediante `GET_LOCK`/`RELEASE_LOCK` en misma conexión JDBC o mecanismo transaccional equivalente. Mantener bloqueo hasta commit/rollback, liberar en finally, manejar timeout; adquirir bloqueos en orden consistente. Validar estado de cadena antes de incorporar evento (al menos cola; definir cuándo auditoría completa es necesaria). Las operaciones financieras y su evento deben ser atómicas. Si bitácora falla, no permitir nuevas operaciones críticas sin trazabilidad. Revocación de token debe mantenerse aun si falla log. Para consulta/auditoría, no impedir investigación por fallo de append; emitir diagnóstico independiente, no intentar reparar cadena.
- [ ] Auditor: consultar logs con filtros/paginación y permisos. Auditoría consistente (snapshot), recorrer secuencia completa, detectar secuencias faltantes, hash individual recalculado, enlace anterior incorrecto y génesis; continuar tras inconsistencias cuando sea posible. Reportar **cada registro** (id, secuencia, hash guardado, hash recalculado, integridad local, enlace y confianza acumulada, detalle de error). Resumen general y alerta, sin editar hashes. Un registro posterior puede tener hash local válido pero confianza comprometida. Resultado incompleto no equivale a íntegro.
- [ ] Referencia externa protegida del último hash y secuencia es mejora propuesta, no requisito textual; sin ella no garantizar detección de truncamiento final o reconstrucción completa. Documentar limitación si no se implementa. Resolver acceso de emergencia de auditor cuando bitácora esté rota: propuesta restringida a auditor con credenciales y MFA válidos, solo lectura y diagnóstico independiente, sin acceso financiero; documentar decisión y probar. En la prueba obligatoria, autenticar auditor antes de alterar log para evitar depender de esa mejora.
- **Cierre:** auditoría válida inicial, alteración real de un registro detectada con detalle individual, alertas y privilegios mínimos comprobados. Esta fase se debe desarrollar parcialmente antes de fases 6/7 para que login y transacciones usen bitácora real, no un stub permanente.

### Fase 9 — Cliente JavaFX

- [ ] Login, pantalla MFA con teclado virtual (captura en char[]/byte[] cuando sea posible), sesión y menú por rol, cerrar sesión. No considerar teclado virtual como MFA por sí mismo.
- [ ] Operador: gestionar llaves protegidas, formulario de orden, FileChooser múltiple 1–5, validaciones, firma y envío, resultado/estado.
- [ ] Supervisor: TableView pendientes, detalle, documentos y resultados de verificación, botones autorizar/rechazar, motivo de rechazo, desafío MFA y firma de resolución.
- [ ] Auditor: TableView logs, filtros básicos, botón ejecutar auditoría, TableView de TODOS los registros con resultados individuales, detalle de hashes y alerta. No permitir editar bitácora.
- [ ] Usar servicios cliente y `Task`/`Service` para red/criptografía fuera de JavaFX Application Thread; mostrar errores y no bloquear UI. Interfaz sencilla y funcional, no gastar tiempo en decoración. FXML opcional según código existente.
- **Cierre:** tres perfiles pueden ejecutar los 11 CU aplicables desde cliente, sin acceso directo a BD ni Core.

### Fase 10 — Integración y despliegue

- [ ] Compilar módulos por separado con Java8: `mvn clean test` y `mvn clean package` (adaptar POM/comandos). Arranque reproducible: MySQL → Core → Proxy → Cliente, configuración externa y ejemplo sin valores secretos. Probar desde dos instancias de cliente/usuarios distintos.
- [ ] Verificar rutas, puertos, TLS, pinning/confianza de llave pública, permisos y aislamiento. Probar instalación limpia sin destruir BD real. Scripts README de PowerShell/Windows y pasos para compañero. Tratar errores/reconexión sin duplicar órdenes.
- [ ] Revisar dependencias, configuración, logs, Git diff y secretos; no exponer contraseñas. Capturar resultados de compilación/arranque reales.
- **Cierre:** demostración extremo a extremo: operador1 crea orden con documentos → supervisor1 verifica y autoriza → auditor1 consulta y verifica; segunda orden rechazada; cierre de sesión. Usar datos ficticios.

### Fase 11 — Pruebas de seguridad y evidencias

- [ ] PS-01 Anti-Sniffing (obligatoria): capturar con Wireshark tráfico de laboratorio en loopback/LAN (puertos 5000/5001), ejecutar login y orden de prueba, comprobar ausencia de credenciales, token y datos sensibles en plaintext en solicitudes y respuestas. Captura cifrada demuestra observación concreta, no prueba absoluta de seguridad.
- [ ] PS-02 Tampering (obligatoria): copia de BD de laboratorio, auditoría sana y auditor autenticado, modificar un campo de un evento con cuenta admin autorizada sin recalcular hash, nueva auditoría, resultado individual/alerta y comparación de hashes. Preservar evidencia y restaurar solo entorno de laboratorio. Verificar denegación del UPDATE con usuario JDBC.
- [ ] PS-03 No repudio/integridad de token (obligatoria): pruebas controladas A y B. JWT legítimo vs copia con bit/campo del payload modificado sin volver a firmar: rechazo antes de negocio. Orden legítima vs firma/datos/documento alterados: rechazo y prohibición de autorización. Verificar firmas de supervisor como evidencia adicional. No divulgar tokens activos.
- [ ] PS-04 RBAC; PS-05 inyección SQL en laboratorio; PS-06 HMAC inválido/replay; PS-07 límites de peticiones/trama; PS-08 MFA erróneo/reutilizado; PS-09 expiración/revocación; PS-10 cifrado BD; PS-11 privadas cifradas en properties; PS-12 cardinalidad e integridad de archivos (0,1,2,4,5,6). Priorizar tres obligatorias, luego complementarias críticas.
- **Cierre:** resultados esperado/obtenido, PASS/FAIL, capturas reales y relación a requisitos; no inventar datos si una prueba no pudo ejecutarse.

### Fase 12 — Documentación final y entrega

- [ ] Terminar DS-01…DS-11, todos los flujos básicos, alternativos y excepciones con fragmentos alt/opt/loop/break/ref o diagramas complementarios. Basarlos en documentación y código definitivo. Actualizar CU, requisitos, modelo y trazabilidad si hubo cambios reales.
- [ ] Entregar documento ingeniería (diagramas CU, descripciones detalladas, secuencias) y documento seguridad (seis vulnerabilidades, OWASP y pruebas reales con capturas). Seis riesgos ya seleccionados: interceptación (A04:2025), token inválido (A07), escalamiento (A01), SQL injection (A05), alteración de órdenes (A08), bitácora (A09). Revisar coherencia y limitaciones.
- [ ] SQL con información inicial reproducible, scripts de aprovisionamiento, instrucciones de credenciales de laboratorio por canal privado, modelo relacional, código fuente de los tres proyectos. No subir credenciales, secretos MFA ni llaves privadas en claro. Si datos de inicialización cifrados dependen de llave externa, documentar cómo proporcionarla/generarla de forma segura.
- [ ] README con requisitos, configuración, ejecución, cuentas de laboratorio (nombres, no passwords públicos), pruebas y pendientes. Commit/push revisado y verificar que archivos de entrega abren.
- **Cierre:** entregables completos y verificables según PDF. Indicar lo que no se terminó, sin simular cumplimiento.

## 6. Contrato de operaciones y permisos

| CU | Operaciones | Actor |
|---|---|---|
| CU-01 Iniciar sesión | LOGIN, VERIFY_LOGIN_MFA | Todos (segundo paso con desafío) |
| CU-02 Cerrar sesión | LOGOUT | Todos |
| CU-03 Gestionar llaves locales | GET_PUBLIC_KEY, REGISTER_PUBLIC_KEY; privada local | Operador/Supervisor |
| CU-04 Registrar orden | CREATE_ORDER | Operador |
| CU-05 Consultar pendientes | GET_PENDING_ORDERS, GET_ORDER_DETAILS | Supervisor |
| CU-06 Verificar firma | VERIFY_ORDER_SIGNATURE | Supervisor |
| CU-07 Autorizar | INIT_AUTHORIZE_ORDER, VERIFY_RESOLUTION_MFA, AUTHORIZE_ORDER | Supervisor |
| CU-08 Rechazar | INIT_REJECT_ORDER, VERIFY_RESOLUTION_MFA, REJECT_ORDER | Supervisor |
| CU-09 Registrar eventos | Servicio interno, REPORT_SECURITY_EVENT restringida a Proxy | Core/Proxy autenticado |
| CU-10 Consultar logs | GET_SECURITY_LOGS | Auditor |
| CU-11 Ejecutar auditoría | RUN_CRYPTO_AUDIT | Auditor |

Operaciones de soporte: CANCEL_CHALLENGE (titular autenticado por sesión o posesión del desafío), GET_ORDER_STATUS (propietario o supervisor autorizado). Si auditoría necesita paginación, mantener snapshot/identificador de ejecución y vinculación a auditor sin crear nuevos CU. Códigos propios sobre TCP (no HTTP): 200 éxito, 201 creado, 202 MFA requerido, 400 inválido, 401 autenticación, 403 permiso, 404 no encontrado, 408 timeout, 409 conflicto, 413 trama grande, 422 validación, 429 límite, 460 firma inválida, 461 integridad, 462 HMAC, 463 replay, 500 error interno, 503 no disponible.

## 7. Dependencias y prioridad por urgencia

No esperar a completar todas las capas horizontalmente antes de probar: construir incrementos verticales. Orden sugerido:

1. Confirmar usuarios/BD y conexión JDBC. Asegurar contratos comunes, configuración y build.
2. Implementar criptografía y transporte autenticado/cifrado conjuntamente (fases 3–5). Probar antes de conectar datos sensibles.
3. Implementar append básico real de bitácora y login/MFA/JWT/RBAC (fases 8 y 6), con una pantalla JavaFX mínima. Demostrar autenticación.
4. Implementar llaves públicas y órdenes firmadas, consulta y resolución MFA+firma (fase 7), conectarlas con UI.
5. Completar auditoría individual y alertas y UI de auditor. Demostrar flujo de los tres roles.
6. Integrar, ejecutar pruebas obligatorias y completar secuencias/evidencias/entrega. En paralelo, el compañero puede desarrollar UI y documentación a partir de contratos acordados.

No sacrificar HMAC, cifrado, MFA, verificación JWT, firma, permisos o auditoría para simular que funciona. Si tiempo insuficiente, entregar flujo seguro y declarar lo pendiente; posponer estética, funcionalidades opcionales y documentación redundante. Las mejoras de referencia externa, recuperación de llaves, rotación avanzada y despliegue multinodo pueden quedar documentadas como limitaciones si no son necesarias para los requisitos obligatorios; no confundir con controles requeridos.

## 8. Pendientes técnicos que Codex debe resolver explícitamente

- Verificar esquema real, datos, permisos, versión del JDK/Maven, dependencias y cambios del compañero. No hay acceso confirmado al repo ni a MySQL desde el chat que generó este traspaso.
- Confirmar si el modelo `.mwb` se guardó y si todos los documentos están en Git. En captura se observaba también esquema `mydb` del modelo; no confundirlo con la BD implementada ni borrarlo sin verificar.
- Fijar codificación canónica exacta, envelope y AAD, librerías y pruebas de interoperabilidad. Validar límites de longitud con sobrecarga Base64 y criptográfica.
- Configurar llaves del Proxy/Core y certificados TLS, PSK, llave MFA existente, llave de almacenamiento y de vinculación de llaves públicas. Secretos externos y separados por propósito.
- Ajustar, si fuera necesario, restricciones SQL con una migración versionada no destructiva. La restricción de desafío existente no impone todos los casos de contexto (p. ej. id_orden) por sí sola; Core debe validarlos. Evitar acceso directo y verificar mínimos/máximos de archivos y resolución atómica.
- Resolver acceso restringido de auditor ante bitácora dañada, diagnóstico independiente y alcance de referencia externa. Registrar limitaciones. No presentar protección absoluta de memoria, no repudio jurídico absoluto ni integridad total sin una referencia independiente.
- No asumir que haber generado SQL, diagramas o código implica que haya pasado una prueba.

## 9. Primer mensaje esperado de Codex tras inspección

Informar: rama y estado Git (sin volcar secretos), estructura de módulos, archivos realmente presentes, compilación inicial, estado de tablas/roles/usuarios y conexión (si dispone de acceso), bloqueos y el primer incremento que ejecutó. Actualizar la matriz de fases con evidencia. Si no tiene acceso a MySQL local o credenciales, pedir al usuario únicamente ejecutar el comando necesario o configurar variables de entorno sin pegar secretos al chat; continuar con las demás tareas que sí puede realizar.
