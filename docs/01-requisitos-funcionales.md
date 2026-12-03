## RF-01. Iniciar sesión


**Descripción:** El sistema deberá permitir a los usuarios iniciar sesión mediante la validación de sus credenciales de acceso y el segundo factor de autenticación, habilitando las funcionalidades correspondientes a su rol.

**Actor:** Operador, Supervisor y Auditor.

**Módulo:** Autenticación.



## RF-02. Cerrar sesión


**Descripción:** El sistema deberá permitir al usuario finalizar su sesión, invalidando su acceso a las funcionalidades protegidas y retornando a la pantalla de autenticación.

**Actor:** Operador, Supervisor y Auditor.

**Módulo:** Autenticación.



## RF-03. Gestionar llaves criptográficas locales


**Descripción:** El sistema deberá permitir al usuario generar, almacenar y recuperar sus llaves criptográficas locales para realizar las operaciones correspondientes a su rol.

**Actor:** Operador, Supervisor y Auditor, según corresponda.

**Módulo:** Gestión de llaves criptográficas.



## RF-04. Registrar orden financiera


**Descripción:** El sistema deberá permitir al operador registrar una solicitud de orden financiera indicando el monto, beneficiario, descripción y documento de respaldo. La orden deberá ser firmada digitalmente por el solicitante, validada y almacenada con estado «pendiente».

**Actor:** Operador/Solicitante.

**Módulo:** Gestión de órdenes.



## RF-05. Consultar órdenes pendientes


**Descripción:** El sistema deberá permitir al supervisor consultar las órdenes financieras con estado «pendiente» y visualizar su información, documento de respaldo y firma digital.

**Actor:** Autorizador/Supervisor.

**Módulo:** Gestión de órdenes.



## RF-06. Verificar la integridad y autenticidad de la firma digital


**Descripción:** El sistema deberá permitir al supervisor verificar la integridad y autenticidad de la firma digital del solicitante de una orden financiera, mostrando el resultado de la verificación.

**Actor:** Autorizador/Supervisor.

**Módulo:** Gestión de órdenes.



## RF-07. Autorizar una orden financiera


**Descripción:** El sistema deberá permitir al supervisor autorizar una orden financiera pendiente, previa validación de su integridad, autenticidad y de las condiciones de seguridad correspondientes. La autorización deberá firmarse digitalmente y cambiar el estado de la orden a «autorizada».

**Actor:** Autorizador/Supervisor.

**Módulo:** Gestión de órdenes.



## RF-08. Rechazar una orden financiera

**Descripción:** El sistema deberá permitir al supervisor rechazar una orden financiera pendiente, cumpliendo las condiciones de seguridad correspondientes. El rechazo deberá firmarse digitalmente y cambiar el estado de la orden a «rechazada».

**Actor:** Autorizador/Supervisor.

**Módulo:** Gestión de órdenes.



## RF-09. Registrar eventos de seguridad


**Descripción:** El sistema deberá registrar los eventos relevantes de seguridad, incluyendo los intentos de autenticación, accesos denegados, registros de órdenes, autorizaciones, rechazos y fallos de validación criptográfica.

**Componente:** Servidor central.

**Módulo:** Bitácora y Auditoría.



## RF-10. Consultar bitácoras de eventos


**Descripción:** El sistema deberá permitir al auditor consultar y visualizar los registros de eventos almacenados en la bitácora de seguridad.

**Actor:** Oficial de seguridad/Auditor.

**Módulo:** Bitácora y Auditoría.



## RF-11. Ejecutar auditoría criptográfica


**Descripción:** El sistema deberá permitir al auditor comprobar la integridad de los registros de la bitácora de seguridad mediante una auditoría criptográfica, generando y mostrando una alerta cuando se detecten alteraciones.

**Actor:** Oficial de seguridad/Auditor.

**Módulo:** Bitácora y Auditoría.
