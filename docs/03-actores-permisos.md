\# Identificación de actores



\## ACT-01. Operador/Solicitante



\*\*Descripción:\*\* Usuario responsable de registrar solicitudes de órdenes financieras críticas dentro del sistema SecureVault, proporcionando la información correspondiente y firmando digitalmente las solicitudes mediante su llave privada.



\*\*Responsabilidades:\*\*



\- Iniciar y cerrar sesión en el sistema.

\- Gestionar sus llaves criptográficas locales.

\- Registrar solicitudes de órdenes financieras.

\- Proporcionar el monto, beneficiario, descripción y documento de respaldo.

\- Firmar digitalmente las órdenes financieras.



\*\*Restricciones:\*\* No podrá autorizar ni rechazar órdenes financieras, consultar las bitácoras de seguridad o ejecutar auditorías criptográficas.





\## ACT-02. Autorizador/Supervisor



\*\*Descripción:\*\* Usuario responsable de evaluar las solicitudes de órdenes financieras pendientes, verificar su integridad y autenticidad, y emitir una resolución mediante autenticación multifactor y firma digital.



\*\*Responsabilidades:\*\*



\- Iniciar y cerrar sesión en el sistema.

\- Gestionar sus llaves criptográficas locales.

\- Consultar las órdenes financieras pendientes.

\- Verificar la integridad y autenticidad de las firmas digitales de los solicitantes.

\- Autorizar órdenes financieras.

\- Rechazar órdenes financieras.

\- Firmar digitalmente las resoluciones.



\*\*Restricciones:\*\* No podrá registrar órdenes financieras, autorizar solicitudes propias, modificar bitácoras de seguridad ni ejecutar auditorías criptográficas.





\## ACT-03. Oficial de seguridad/Auditor



\*\*Descripción:\*\* Usuario responsable de supervisar los eventos de seguridad registrados en SecureVault y comprobar la integridad de las bitácoras mediante mecanismos de auditoría criptográfica, con el propósito de detectar modificaciones no autorizadas.



\*\*Responsabilidades:\*\*



\- Iniciar y cerrar sesión en el sistema.

\- Consultar las bitácoras de eventos de seguridad.

\- Ejecutar auditorías criptográficas.

\- Identificar alteraciones en los registros mediante las alertas generadas por el sistema.



\*\*Restricciones:\*\* No podrá registrar, autorizar o rechazar órdenes financieras, ni modificar o eliminar los registros de las bitácoras de seguridad.





