\## RF-01. Registrar orden financiera





\*\*Descripción:\*\* El sistema deberá permitir al operador registrar una solicitud de orden financiera indicando el monto, beneficiario, descripción y documento de respaldo



\*\*Actor:\*\* Operador/Solicitante



\*\*Módulo:\*\* Gestión de órdenes







\## RF-02. Consultar órdenes pendientes





\*\*Descripción:\*\* El sistema deberá permitir al supervisor visualizar las órdenes con estado "pendiente".





\*\*Actor:\*\* Autorizador/Supervisor



\*\*Módulo:\*\* Gestión de órdenes









\## RF-03. Verificar la integridad y autenticidad de la firma digital





\*\*Descripción:\*\* El sistema deberá permitir al supervisor revisar la integridad y autenticidad de la firma digital de una orden.



\*\*Actor:\*\* Autorizador/Supervisor



\*\*Módulo:\*\* Gestión de órdenes









\## RF-04. Autorizar una  orden financiera





\*\*Descripción:\*\* El sistema deberá permitir al autorizador cambiar el estado de una orden financiera de <<pendiente>> a <<autorizada>>.

&#x20;

\*\*Actor:\*\* Autorizador/Supervisor



\*\*Módulo:\*\* Gestión de órdenes







\## RF-05. Rechazar una orden financiera





\*\*Descripción:\*\* El sistema deberá permitir al supervisor cambiar el estado de una orden financiera de <<pendiente>> a <<rechazada>>.



\*\*Actor:\*\* Autorizador/ Supervisor



\*\*Módulo:\*\* Gestión de órdenes







\## RF-06. Consultar bitácoras de eventos





\*\*Descripción:\*\* El sistema deberá permitir al auditor visualizar las bitácoras de eventos del sistema.



\*\*Actor:\*\* Oficial de seguridad/Auditor



\*\*Módulo:\*\* Bitácora y Auditoría







\## RF-07. Ejecutar auditoría criptográfica





\*\*Descripción:\*\* El sistema deberá permitir al auditor comprobar la integridad de los registros de la bitácora de seguridad mediante una auditoría criptográfica.



\*\*Actor:\*\* Oficial de seguridad/Auditor



\*\*Módulo:\*\* Bitácora y Auditoría







\## RF-08. Intermediar solicitudes





\*\*Descripción:\*\* El sistema deberá permitir al proxy recibir las solicitudes provenientes del cliente JavaFX, reenviarlas al servidor central y retornar las respuestas correspondientes, ocultando al cliente la dirección IP y el puerto del servidor central y de la base de datos.



\*\*Actor:\*\* Proxy/Firewall



\*\*Módulo:\*\* Comunicación distribuida







\## RF-09. Validar autenticidad de solicitudes del proxy





\*\*Descripción:\*\* El servidor central deberá verificar el código de autenticación HMAC de cada solicitud recibida del proxy y rechazar aquellas que no cuenten con un código de autenticación válido.



\*\*Actor:\*\* Servidor central



\*\*Módulo:\*\* Autenticación entre componentes







\## RF-10. Iniciar sesión





\*\*Descripción:\*\* El sistema deberá permitir a los usuarios iniciar sesión mediante la validación de sus credenciales de acceso.



\*\*Actor:\*\* Solicitante, Supervisor y Auditor



\*\*Módulo:\*\* Autenticación







\## RF-11. Validar segundo factor de autenticación (MFA)





\*\*Descripción:\*\* El sistema deberá solicitar y validar un segundo factor de autenticación después de comprobar las credenciales del usuario, permitiendo el acceso únicamente cuando ambas verificaciones sean exitosas.



\*\*Actor:\*\* Solicitante, Supervisor y Auditor



\*\*Módulo:\*\* Autenticación







\## RF-12. Registrar eventos de seguridad





\*\*Descripción:\*\* El sistema deberá registrar los eventos relevantes de seguridad, incluyendo los intentos de autenticación, accesos denegados, registros de órdenes, autorizaciones, rechazos y fallos de validación criptográfica.



\*\*Actor:\*\* Servidor central



\*\*Módulo:\*\* Bitácora y Auditoría







\## RF-13. Notificar alteraciones de registros





\*\*Descripción:\*\* El sistema deberá generar y mostrar una alerta al auditor cuando se detecte una alteración en los registros de la bitácora de seguridad durante la auditoría criptográfica.



\*\*Actor:\*\* Oficial de seguridad/Auditor



\*\*Módulo:\*\* Bitácora y Auditoría







\## RF-14. Ingresar código MFA mediante teclado virtual





\*\*Descripción:\*\* El sistema deberá mostrar un teclado en pantalla para que el usuario ingrese el segundo factor de autenticación.



\*\*Actor:\*\* Operador, Supervisor y Auditor



\*\*Módulo:\*\* Autenticación







\## RF-15. Generar token de acceso





\*\*Descripción:\*\* El servidor central deberá generar un token de acceso después de que el usuario complete exitosamente el proceso de autenticación, permitiendo su utilización en las solicitudes posteriores durante su periodo de vigencia.



\*\*Actor:\*\* Servidor central



\*\*Módulo:\*\* Autenticación







\## RF-16. Validar token de acceso





\*\*Descripción:\*\* El servidor central deberá verificar la autenticidad, integridad, vigencia y estado de revocación del token de acceso incluido en cada solicitud protegida, rechazando aquellas que contengan un token inválido, expirado o revocado.



\*\*Actor:\*\* Servidor central



\*\*Módulo:\*\* Autenticación







\## RF-17. Cerrar sesión y revocar token





\*\*Descripción:\*\* El sistema deberá permitir al usuario finalizar su sesión, revocando el token de acceso en el servidor central, eliminándolo del cliente y retornando a la pantalla de autenticación.



\*\*Actor:\*\* Operador, Supervisor y Auditor



\*\*Módulo:\*\* Autenticación







\## RF-18. Verificar permisos de usuario





\*\*Descripción:\*\* El servidor central deberá verificar que el usuario cuente con los permisos correspondientes a su rol antes de ejecutar cualquier operación protegida, rechazando aquellas para las cuales no se encuentre autorizado.



\*\*Actor:\*\* Servidor central



\*\*Módulo:\*\* Control de acceso y autorización





&#x20;

\## RF-19. Generar par de llaves criptográficas





\*\*Descripción:\*\* El sistema deberá permitir al usuario generar un par de llaves criptográficas, compuesto por una llave pública y una llave privada, para realizar las operaciones criptográficas correspondientes a su rol.



\*\*Actor:\*\* Operador, Supervisor y Auditor



\*\*Módulo:\*\* Gestión de llaves criptográficas







\## RF-20. Gestionar llaves criptográficas locales





\*\*Descripción:\*\* El sistema deberá permitir al usuario almacenar de manera protegida y recuperar sus llaves criptográficas locales para utilizarlas en las operaciones correspondientes, evitando la exposición o la transferencia no autorizada de su llave privada.



\*\*Actor:\*\* Operador, Supervisor y Auditor



\*\*Módulo:\*\* Gestión de llaves criptográficas







\## RF-21. Firmar digitalmente una orden financiera





\*\*Descripción:\*\* El sistema deberá permitir al operador firmar digitalmente una orden financiera utilizando su llave privada antes de enviarla al servidor central, garantizando que su autenticidad e integridad puedan ser verificadas.



\*\*Actor:\*\* Operador/Solicitante.



\*\*Módulo:\*\* Gestión de órdenes.







\## RF-22. Validar datos de entrada de una orden





\*\*Descripción:\*\* El servidor central deberá validar que el monto, beneficiario, descripción y documento de respaldo de una orden financiera cumplan con las restricciones establecidas, rechazando aquellas solicitudes que contengan información inválida.



\*\*Componente:\*\* Servidor central.



\*\*Módulo:\*\* Gestión de órdenes.







\## RF-23. Validar segundo factor para resolver una orden





\*\*Descripción:\*\* El sistema deberá solicitar y validar un segundo factor de autenticación al supervisor antes de permitirle autorizar o rechazar una orden financiera.



\*\*Actor:\*\* Autorizador/Supervisor.



\*\*Módulo:\*\* Gestión de órdenes.







\## RF-24. Firmar digitalmente la resolución de una orden





\*\*Descripción:\*\* El sistema deberá permitir al supervisor firmar digitalmente la autorización o rechazo de una orden financiera utilizando su llave privada, vinculando la decisión con su identidad y garantizando que pueda verificarse su autenticidad e integridad.



\*\*Actor:\*\* Autorizador/Supervisor.



\*\*Módulo:\*\* Gestión de órdenes.







\## RF-25. Impedir la autorización de órdenes propias





\*\*Descripción:\*\* El servidor central deberá comprobar que el usuario que intenta autorizar una orden financiera sea diferente del usuario que la registró, rechazando la operación cuando ambos correspondan a la misma identidad.



\*\*Componente:\*\* Servidor central.



\*\*Módulo:\*\* Gestión de órdenes.







\## RF-26. Limitar la cantidad de solicitudes





\*\*Descripción:\*\* El Proxy deberá controlar la cantidad de solicitudes recibidas por dirección IP o conexión durante un periodo determinado, rechazando aquellas que excedan el límite establecido.



\*\*Componente:\*\* Proxy/Firewall.



\*\*Módulo:\*\* Comunicación distribuida.







\## RF-27. Validar el tamaño de las tramas





\*\*Descripción:\*\* El Proxy deberá comprobar que el tamaño de las tramas recibidas no exceda el límite máximo establecido, rechazándolas antes de procesar su contenido cuando superen dicho límite.



\*\*Componente:\*\* Proxy/Firewall.



\*\*Módulo:\*\* Comunicación distribuida.







\## RF-28. Autenticar solicitudes reenviadas por el Proxy





\*\*Descripción:\*\* El Proxy deberá generar un código de autenticación HMAC para cada solicitud reenviada al servidor central utilizando una llave compartida e incluyendo su identificador de acceso, permitiendo al servidor comprobar la autenticidad e integridad del mensaje.



\*\*Componente:\*\* Proxy/Firewall.



\*\*Módulo:\*\* Autenticación entre componentes. 







\## RF-29. Almacenar órdenes financieras





\*\*Descripción:\*\* El servidor central deberá almacenar en la base de datos las órdenes financieras que hayan superado las validaciones correspondientes, incluyendo su información, documento de respaldo, firma digital, solicitante y estado.



\*\*Componente:\*\* Servidor central.



\*\*Módulo:\*\* Persistencia.







\## RF-30. Recuperar información de órdenes financieras





\*\*Descripción:\*\* El servidor central deberá recuperar de la base de datos la información de las órdenes financieras solicitadas por los usuarios, verificando previamente que cuenten con los permisos correspondientes.



\*\*Componente:\*\* Servidor central.



\*\*Módulo:\*\* Persistencia.







\## RF-31. Almacenar tokens revocados





\*\*Descripción:\*\* El servidor central deberá registrar en la base de datos los identificadores de los tokens de acceso revocados y su fecha de expiración, permitiendo identificar y rechazar cualquier intento de reutilización.



\*\*Componente:\*\* Servidor central.



\*\*Módulo:\*\* Persistencia.

