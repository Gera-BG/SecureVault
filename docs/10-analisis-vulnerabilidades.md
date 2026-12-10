# Matriz de riesgos de SecureVault

| Riesgo | Cadena de exposición | Categoría | Control en el código |
|---|---|---|---|
| Interceptación de datos | Socket en texto claro → datos observables → escucha de red → exposición de credenciales y órdenes | A04:2025 | RSA-OAEP y AES-GCM del cliente al Proxy, TLS y HMAC entre servicios |
| Sesión indebidamente aceptada | Omisión al verificar token → claims sin autenticar → suplantación → acceso a operaciones protegidas | A07:2025 | RS256 y comprobación de emisor, audiencia, tiempo, rol y revocación en Core |
| Escalamiento | Autorización solo en interfaz → ejecución sin RBAC en el servidor → abuso de permisos → resolución o consulta indebida | A01:2025 | RBAC en Core, segregación y cuenta JDBC con permisos mínimos |
| Inyección | Concatenación de datos en SQL → sintaxis alterable → consultas no previstas → lectura o escritura indebida | A05:2025 | PreparedStatement y consultas de estructura fija |
| Firma o adjunto alterados | Firma desvinculada del contenido → imposibilidad de probar integridad → sustitución de datos → autorización de contenido distinto | A08:2025 | SHA256withRSA, hash SHA-256 por adjunto y verificación antes de autorizar |
| Bitácora modificada | Eventos sobrescribibles → historial sin trazabilidad → alteración de evidencias → operaciones sin evidencia confiable | A09:2025 | Permisos sin UPDATE ni DELETE, cadena SHA-256 y auditoría por registro |

Referencia para la clasificación. [OWASP Top 10:2025](https://top10.owasp.org/2025/)

La cadena valida contenido y continuidad de los registros disponibles. La implementación carece de un punto de control externo que permita confirmar el último hash ante un posible truncamiento final o una reescritura completa con privilegio administrativo.
