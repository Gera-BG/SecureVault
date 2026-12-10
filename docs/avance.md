# Avance de SecureVault

Corte del 9 de diciembre de 2026, hora de Ciudad de México. El repositorio partió del modelo relacional, tres documentos de requisitos y tres proyectos Maven con puntos de entrada de prueba. El alcance acordado de esta intervención es Proxy y Core. El desarrollo de la interfaz JavaFX corresponde al compañero.

Se contrastaron las reglas del documento de ingeniería con el código. Para PC-03 la petición completa es JSON UTF-8 y el codec procesa las credenciales mutables sin materializarlas como texto. Para PC-17 los puertos, límites y tiempos se leen del entorno. Para CU-05 y CU-06 el Core comprueba que el registro seleccionado siga pendiente. Las 17 reglas de negocio se reflejan en el flujo de órdenes, la segregación y la transacción de resolución.

## Avance estimado por fase

Los porcentajes indican cierre de actividades verificables. La fase JavaFX es ajena al avance del backend.

| Fase | Avance | Evidencia o pendiente |
|---|---:|---|
| 0. Preparación | 100% | JDK 8u503, Maven 3.9.9, MySQL 8.0.46 y TShark/Npcap comprobados |
| 1. Análisis y diseño | 100% | RF, RNF, reglas, casos de uso y 11 diagramas de secuencia en el repositorio y el documento de ingeniería |
| 2. Base de datos | 100% | 9 tablas, 13 relaciones FK, 3 roles, 8 cuentas, JDBC y grants verificados. Modelo, SQL y generador en el historial local |
| 3. Sockets y protocolo | 100% | Framing, JSON, correlación, pruebas de truncamiento, límites y tránsito protegido |
| 4. Criptografía | 95% | AES-GCM, RSA-OAEP, firmas, HMAC, TOTP, RS256, PBKDF2 y configuración separada. Uso local desde JavaFX pendiente |
| 5. Proxy/Firewall | 85% | Rate limiting, límites y HMAC implementados. Flujo protegido probado. Falta evidencia de rate limiting bajo carga controlada |
| 6. Autenticación y permisos | 90% | 8 cuentas con TOTP, roles, llaves, reutilización de desafío y revocación evaluados. Falta verificar expiración, cancelación y rotación en integración |
| 7. Órdenes | 90% | Alta, idempotencia, adjuntos, verificación, autorización y rechazo. Pendiente probar concurrencia y rollback inducido |
| 8. Bitácora y auditoría | 95% | Consulta y auditoría íntegra, alteración localizada y confianza posterior comprobadas. Falta probar paginación extensa y acceso de emergencia |
| 9. JavaFX | 0% evaluado | Responsabilidad del compañero. El cliente de prueba por sockets se encuentra en las pruebas del Core |
| 10. Integración y despliegue | 70% | JDK 8, arranque local y demostración backend para los roles. Pendiente integración con JavaFX y prueba de topología LAN |
| 11. Pruebas de seguridad | 80% | Captura, alerta de auditoría y validación de firmas ejecutadas. Pendientes capturas de pantalla de JavaFX y pruebas complementarias |
| 12. Entrega | 70% | Contrato, arranque, SQL, secuencias y matriz de riesgos disponibles. Pendientes consolidación documental y publicación en el remoto |

Avance ponderado orientativo **83.0%** con los pesos del plan maestro. Incluye el aporte cero de la fase JavaFX sin evaluar el trabajo del compañero fuera del repositorio. [Plan maestro](../SECUREVAULT_HANDOFF_CODEX.md)

## Comprobaciones ejecutadas

- La base existente respondió por JDBC con `securevault_app@localhost`, en UTC y sobre MySQL 8.0.46. `SHOW GRANTS` confirmó actualización limitada por columna y permisos SELECT e INSERT en bitácora. MySQL denegó UPDATE y DELETE en bitácora mediante consultas con predicado que no selecciona filas.
- Maven y JDK 8 compilaron los tres proyectos. **11 pruebas JUnit pasaron**. Cubren TOTP con un vector fijo, rechazo de replay HMAC, firma RS256 y firma de contenido, AES-GCM vinculado al recurso, inmutabilidad y cardinalidad, lectura única, cálculo de la cadena, JSON estricto y framing inválido o truncado.
- El cliente de pruebas inició sesión en las ocho cuentas de una instalación MySQL temporal, comprobó RBAC, registró llaves públicas con prueba de posesión, envió dos órdenes ficticias de cinco y un adjunto y verificó ambas. Un supervisor autorizó y otro rechazó con MFA adicional y firma. Los reintentos no duplicaron órdenes. Las sesiones revocadas se denegaron.
- PS-01. TShark observó 670 segmentos con datos en el enlace cliente–Proxy y 1210 en el enlace Proxy–Core del laboratorio. Los filtros de los marcadores ficticios y del formato JWT no encontraron coincidencias en claro.
- PS-02. La primera auditoría declaró íntegra la cadena de 56 eventos. Tras modificar el registro ficticio de secuencia 2, su hash recalculado difirió del guardado. La secuencia 3 conservó su hash local y perdió confianza acumulada. El auditor recibió la alerta y el detalle de ambos registros.
- PS-03. Una petición con claims JWT inconsistentes recibió 401. La orden cuyo contenido ya no coincidía con la firma recibió 460. Las versiones legítimas se procesaron. La verificación unitaria también comparó firmas válidas con contenido distinto.
- MySQL conservó cifrado el beneficiario de ambas órdenes de prueba. La restauración del laboratorio se realizó cerrando sus procesos. La base de trabajo se consultó únicamente para verificar esquema, cuentas y permisos.

Reproducción y configuración local. [README](../README.md)

La captura `backend.pcapng` y la salida `flow-out.log` están guardadas localmente en `docs/evidencias-locales` como evidencias excluidas de Git.

## Límites verificados y pendientes

La auditoría admite hasta 20 000 registros por instantánea. Superar ese límite produce una respuesta incompleta. El encadenamiento detecta inconsistencias entre registros disponibles. Confirmar un truncamiento final o una reescritura completa requeriría una referencia externa.

Las evidencias registradas corresponden al cliente de pruebas por sockets. La demostración gráfica y las capturas de pantalla de la entrega quedan pendientes de integrar la interfaz JavaFX.
