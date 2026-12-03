\# Requisitos no funcionales y de seguridad — SecureVault



\# Confidencialidad



\## RNF-01. Cifrado de información en tránsito



\*\*Descripción:\*\* El sistema deberá proteger la información transmitida entre el cliente JavaFX y el Proxy mediante un mecanismo de cifrado híbrido que utilice RSA y AES con un vector de inicialización (IV), evitando la exposición de información sensible en texto plano durante la comunicación.



\*\*Componente:\*\* Cliente JavaFX y Proxy/Firewall.



\*\*Categoría:\*\* Confidencialidad.





\## RNF-02. Cifrado de información en reposo



\*\*Descripción:\*\* El servidor central deberá cifrar los campos que contengan información sensible antes de almacenarlos en la base de datos MySQL, evitando que su contenido pueda ser interpretado directamente mediante consultas no autorizadas.



\*\*Componente:\*\* Servidor central.



\*\*Categoría:\*\* Confidencialidad.





\## RNF-03. Protección de llaves criptográficas privadas



\*\*Descripción:\*\* Las llaves privadas de los usuarios deberán almacenarse de manera protegida en el dispositivo local, evitando su exposición, transferencia o utilización por personas no autorizadas.



\*\*Componente:\*\* Cliente JavaFX.



\*\*Categoría:\*\* Confidencialidad.





\# Autenticación y sesiones



\## RNF-04. Autenticación multifactor



\*\*Descripción:\*\* El sistema deberá utilizar al menos dos factores de autenticación independientes para verificar la identidad de los usuarios durante el inicio de sesión. Asimismo, deberá requerir una verificación adicional mediante MFA al supervisor antes de autorizar o rechazar una orden financiera.



\*\*Componente:\*\* Cliente JavaFX y servidor central.



\*\*Categoría:\*\* Autenticación.





\## RNF-05. Protección mediante tokens de acceso



\*\*Descripción:\*\* El sistema deberá utilizar tokens de acceso firmados criptográficamente, conformados por una estructura de encabezado, contenido y firma (Header.Payload.Signature). Los tokens deberán emitirse únicamente después de completar exitosamente el proceso de autenticación.



\*\*Componente:\*\* Servidor central.



\*\*Categoría:\*\* Autenticación.





\## RNF-06. Validación de tokens de acceso



\*\*Descripción:\*\* El servidor central deberá verificar la autenticidad, integridad, vigencia y estado de revocación del token incluido en cada solicitud protegida, rechazando aquellas que contengan tokens inválidos, alterados, expirados o revocados.



\*\*Componente:\*\* Servidor central.



\*\*Categoría:\*\* Autenticación.





\## RNF-07. Revocación de tokens



\*\*Descripción:\*\* El sistema deberá invalidar los tokens de acceso cuando el usuario cierre sesión, registrando sus identificadores en la base de datos para impedir su reutilización durante el periodo restante de vigencia.



\*\*Componente:\*\* Servidor central y base de datos MySQL.



\*\*Categoría:\*\* Seguridad de sesiones.





\## RNF-08. Autenticación entre componentes



\*\*Descripción:\*\* La comunicación entre el Proxy y el servidor central deberá utilizar un mecanismo de autenticación máquina a máquina (M2M) mediante llaves compartidas (PSK), un identificador de acceso (Access Key ID) y códigos de autenticación generados con HmacSHA256. El servidor central deberá rechazar las solicitudes que no presenten un código de autenticación válido.



\*\*Componente:\*\* Proxy/Firewall y servidor central.



\*\*Categoría:\*\* Autenticación entre componentes.





\# Integridad y no repudio



\## RNF-09. Firmas digitales y no repudio



\*\*Descripción:\*\* Las órdenes financieras y sus correspondientes resoluciones deberán firmarse digitalmente mediante el algoritmo SHA256withRSA, utilizando la llave privada del usuario responsable. La autenticidad e integridad de la información firmada deberán comprobarse mediante la llave pública correspondiente, rechazando cualquier operación cuya firma sea inválida.



\*\*Componente:\*\* Cliente JavaFX y servidor central.



\*\*Categoría:\*\* Integridad y no repudio.





\## RNF-10. Integridad criptográfica de la bitácora



\*\*Descripción:\*\* Los registros de la bitácora de seguridad deberán protegerse mediante una cadena de hashes SHA-256, en la que cada registro incorpore el hash del registro anterior, permitiendo detectar modificaciones no autorizadas mediante una auditoría criptográfica.



\*\*Componente:\*\* Servidor central y módulo de auditoría.



\*\*Categoría:\*\* Integridad.





\# Control de acceso



\## RNF-11. Principio de menor privilegio



\*\*Descripción:\*\* El sistema deberá proporcionar a cada usuario únicamente los permisos necesarios para realizar las operaciones correspondientes a su rol, evitando el acceso a funcionalidades e información que no sean necesarias para el cumplimiento de sus responsabilidades.



\*\*Componente:\*\* Cliente JavaFX y servidor central.



\*\*Categoría:\*\* Control de acceso.





\## RNF-12. Segregación de funciones



\*\*Descripción:\*\* El sistema deberá mantener separados los roles de Operador/Solicitante, Autorizador/Supervisor y Oficial de seguridad/Auditor. El servidor central deberá impedir que un usuario autorice una orden financiera registrada por él mismo.



\*\*Componente:\*\* Servidor central.



\*\*Categoría:\*\* Control de acceso.





\## RNF-13. Validación de permisos por rol



\*\*Descripción:\*\* El servidor central deberá verificar los permisos asociados al rol del usuario antes de ejecutar cualquier operación protegida, independientemente de las restricciones establecidas en la interfaz gráfica, rechazando las solicitudes que no estén autorizadas.



\*\*Componente:\*\* Servidor central.



\*\*Categoría:\*\* Control de acceso.





\# Disponibilidad



\## RNF-14. Limitación de solicitudes (Rate Limiting)



\*\*Descripción:\*\* El Proxy deberá limitar la cantidad de solicitudes recibidas por dirección IP o conexión de socket durante un intervalo de tiempo determinado, rechazando aquellas que excedan el límite establecido, con el propósito de mitigar ataques de denegación de servicio (DoS).



\*\*Componente:\*\* Proxy/Firewall.



\*\*Categoría:\*\* Disponibilidad.





\## RNF-15. Limitación del tamaño de tramas



\*\*Descripción:\*\* El Proxy deberá establecer un tamaño máximo permitido para las tramas recibidas mediante sockets TCP/IP, rechazando aquellas que excedan dicho límite antes de reservar memoria para su contenido, evitando el consumo excesivo de recursos.



\*\*Componente:\*\* Proxy/Firewall.



\*\*Categoría:\*\* Disponibilidad.





\# Protección de información sensible



\## RNF-16. Protección de credenciales en memoria



\*\*Descripción:\*\* El cliente JavaFX deberá utilizar el patrón Read-Once Objects para encapsular contraseñas y claves sensibles mediante arreglos de tipo char\[] o byte\[], evitando en la medida de lo posible su almacenamiento como objetos String inmutables.



Los arreglos deberán sobrescribirse con ceros mediante Arrays.fill inmediatamente después de su utilización.



\*\*Componente:\*\* Cliente JavaFX.



\*\*Categoría:\*\* Protección de información sensible.





\## RNF-17. Mitigación de capturadores de pulsaciones



\*\*Descripción:\*\* El cliente JavaFX deberá incorporar un teclado virtual en pantalla para el ingreso de códigos PIN o MFA, permitiendo su captura mediante interacciones con el ratón, con el propósito de reducir el riesgo asociado a los capturadores de pulsaciones (keyloggers).



\*\*Componente:\*\* Cliente JavaFX.



\*\*Categoría:\*\* Protección de información sensible.





\## RNF-18. Protección de secretos de configuración



\*\*Descripción:\*\* La llave compartida (PSK) utilizada para la autenticación entre el Proxy y el servidor central deberá obtenerse mediante variables de entorno del sistema operativo, evitando su incorporación directa en el código fuente o su almacenamiento en el repositorio de control de versiones.



\*\*Componente:\*\* Proxy/Firewall y servidor central.



\*\*Categoría:\*\* Protección de información sensible.





\# Validación y persistencia segura



\## RNF-19. Validación mediante primitivas de dominio



\*\*Descripción:\*\* El servidor central deberá validar los datos de entrada mediante primitivas de dominio inmutables que garanticen el cumplimiento de las restricciones correspondientes a cada dato, impidiendo el procesamiento y almacenamiento de información inválida.



\*\*Componente:\*\* Servidor central.



\*\*Categoría:\*\* Validación de datos.





\## RNF-20. Acceso seguro a la base de datos



\*\*Descripción:\*\* El servidor central deberá utilizar consultas parametrizadas mediante PreparedStatement para las operaciones con parámetros en la base de datos MySQL, evitando la concatenación directa de datos proporcionados por los usuarios en las sentencias SQL.



El usuario utilizado para establecer la conexión mediante JDBC deberá operar bajo el principio de menor privilegio, contando únicamente con permisos SELECT, INSERT y UPDATE sobre las tablas operativas, y exclusivamente SELECT e INSERT sobre la tabla bitacora\_seguridad, sin permisos de modificación o eliminación de sus registros.



\*\*Componente:\*\* Servidor central y base de datos MySQL.



\*\*Categoría:\*\* Persistencia segura.





\# Arquitectura y compatibilidad



\## RNF-21. Aislamiento de componentes



\*\*Descripción:\*\* El sistema deberá implementarse mediante una arquitectura distribuida conformada por cuatro capas físicas o lógicas aisladas: cliente JavaFX, Proxy/Firewall, servidor central y base de datos MySQL.



El cliente JavaFX deberá comunicarse exclusivamente con el Proxy mediante sockets TCP/IP. El Proxy deberá actuar como intermediario entre el cliente y el servidor central, ocultando las direcciones IP y los puertos internos. Únicamente el servidor central deberá establecer conexiones con la base de datos mediante JDBC.



Los componentes deberán operar bajo un modelo de confianza cero, verificando la autenticidad de las comunicaciones correspondientes.



\*\*Componente:\*\* Arquitectura general del sistema.



\*\*Categoría:\*\* Arquitectura.





\## RNF-22. Compatibilidad tecnológica



\*\*Descripción:\*\* El sistema deberá desarrollarse utilizando Java y JDK 8. El cliente visual deberá implementarse mediante JavaFX, mientras que el Proxy/Firewall y el servidor central deberán implementarse como aplicaciones de consola Java. La comunicación entre componentes deberá realizarse mediante sockets TCP/IP y la persistencia de información mediante MySQL y JDBC.



\*\*Componente:\*\* Arquitectura general del sistema.



\*\*Categoría:\*\* Compatibilidad tecnológica.

