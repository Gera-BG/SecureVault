# Diagramas de secuencia de SecureVault

Los diagramas del backend corresponden a los 11 casos de uso de DocSecureVault. Las acciones de interfaz se expresan como comportamiento esperado del cliente JavaFX. Las excepciones comunes al transporte producen cierre temprano, respuesta autenticada de error o tiempo agotado. El cliente muestra el error sin cambiar localmente el estado de MySQL.

## DS-01 Iniciar sesión

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Ingresar usuario y contraseña
    J->>P: LOGIN cifrado
    P->>C: LOGIN autenticado
    C->>D: Verificar cuenta, derivar contraseña
    alt Contraseña válida
        C->>D: Crear desafío y registrar evento
        C-->>P: 202 desafío
        P-->>J: Respuesta cifrada
        alt Usuario cancela
            J->>P: CANCEL_CHALLENGE con prueba de posesión
            P->>C: Cancelar desafío
            C->>D: Marcar cancelado
        else Usuario usa teclado virtual
            U->>J: Introducir TOTP
            J->>P: VERIFY_LOGIN_MFA
            P->>C: MFA con desafío y prueba
            C->>D: Bloquear cuenta y desafío
            alt TOTP vigente y nuevo
                C->>D: Registrar periodo, consumir y anotar evento
                C-->>P: JWT firmado y rol
                P-->>J: Sesión y menú
            else Incorrecto, repetido, vencido o agotado
                C->>D: Contabilizar intento o vencer desafío
                C-->>P: 401
                P-->>J: Error y opción de reintento cuando proceda
            end
        end
    else Cuenta inválida o límite de intentos
        C->>D: Registrar intento fallido sin atribución
        C-->>P: 401 genérico
        P-->>J: Autenticación inválida
    end
```
## DS-02 Cerrar sesión

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Confirmar salida
    J->>P: LOGOUT con JWT
    P->>C: LOGOUT autenticado
    Note over P,C: TLS más HMAC. Core valida el JWT cuando corresponde.
    alt Sesión válida
        C->>D: Insertar jti revocado y registrar evento
        C-->>P: 200
        P-->>J: Revocación confirmada
    else Token vencido, revocado o red interrumpida
        C-->>P: Error cuando es posible
        P-->>J: Error o tiempo agotado
        J-->>U: Mostrar que no se confirmó la revocación
    end
    J->>J: Limpiar sesión local y volver al acceso
```
## DS-03 Gestionar llaves criptográficas locales

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Abrir gestión de llaves
    J->>P: GET_PUBLIC_KEY
    P->>C: Consultar llave activa
    C->>D: Consultar vinculación del titular
    alt Hay archivo local consistente
        U->>J: Desbloquear properties
        J->>J: Recuperar par y comparar llave registrada
    else Sin archivo local ni llave registrada
        J->>J: Generar RSA y guardar privada con PBKDF2 y AES-GCM
        J->>P: REGISTER_PUBLIC_KEY más prueba de posesión
        P->>C: Solicitar registro
        C->>D: Registrar llave, huella, HMAC y evento
        C-->>P: Llave vinculada
        P-->>J: Confirmación
    else Cancelación o fallo de llave, protección o registro
        J-->>U: Informar fallo y conservar llave anterior
    end
```
## DS-04 Registrar orden financiera

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Capturar datos y adjuntar documentos
    alt De uno a cinco adjuntos y total permitido
        J->>J: Calcular hashes, asignar UUID y firmar
        J->>P: CREATE_ORDER
        P->>C: Solicitud autenticada
        C->>D: Verificar operador y llave pública
        alt Firma válida y UUID nuevo
            C->>D: Insertar orden cifrada, adjuntos y evento
            C-->>P: 201 PENDIENTE
            P-->>J: Estado confirmado
        else Reintento idéntico
            C-->>P: Estado guardado
            P-->>J: Orden existente
        else Colisión, validación o persistencia fallida
            C-->>P: Rechazar o revertir transacción
            P-->>J: Mostrar error
        end
    else Datos incompletos o adjuntos fuera de límite
        J-->>U: Solicitar corrección o cancelar
    end
```
## DS-05 Consultar órdenes pendientes

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Consultar o actualizar listado
    J->>P: GET_PENDING_ORDERS
    P->>C: Consulta protegida
    C->>D: Recuperar pendientes paginadas
    alt Lista con resultados
        C-->>P: Página y cursor opcional
        P-->>J: Órdenes disponibles
        U->>J: Seleccionar una orden
        J->>P: GET_ORDER_DETAILS
        P->>C: Solicitar detalle
        C->>D: Confirmar PENDIENTE y recuperar datos
        alt La orden sigue pendiente y es legible
            C-->>P: Detalle y verificación por documento
            P-->>J: Mostrar información y firma
        else Estado terminal o error criptográfico
            C-->>P: Conflicto o error de integridad
            P-->>J: Refrescar lista o informar fallo
        end
    else Lista vacía o fallo de consulta
        C-->>P: Lista vacía o error
        P-->>J: Informar resultado
    end
```
## DS-06 Verificar firma e integridad

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Verificar orden seleccionada
    J->>P: VERIFY_ORDER_SIGNATURE
    P->>C: Petición de Supervisor
    C->>D: Leer orden pendiente, firma, documentos y llave histórica
    C->>C: Recalcular hashes y verificar firma
    alt Orden íntegra
        C-->>P: Firma y documentos válidos
        P-->>J: Mostrar verificación individual
    else Firma no coincide o no se descifra el contenido
        C->>D: Registrar fallo
        C-->>P: Resultado inválido o no verificable
        P-->>J: Bloquear autorización
    end
```
## DS-07 Autorizar orden

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Autorizar orden pendiente
    J->>P: INIT_AUTHORIZE_ORDER
    P->>C: Iniciar autorización
    C->>D: Validar orden, firma y segregación
    alt Orden válida
        C->>D: Guardar desafío asociado a sesión y contenido
        C-->>P: Desafío y hash evaluado
        P-->>J: Solicitar MFA
        U->>J: Introducir nuevo TOTP
        J->>P: VERIFY_RESOLUTION_MFA
        P->>C: Verificar código
        alt Desafío válido y MFA correcto
            C->>D: Validar desafío y guardar periodo TOTP
            C-->>P: Desafío validado
            P-->>J: Confirmar verificación
            J->>P: AUTHORIZE_ORDER con firma del supervisor
            P->>C: Autorizar con JWT
            C->>D: Bloquear orden y desafío
            alt Firma, estado y contenido vigente
                C->>D: Insertar resolución, actualizar estado, consumir y anotar evento
                C-->>P: AUTORIZADA
                P-->>J: Mostrar resultado
            else Cambio concurrente o fallo de integridad
                C-->>P: Conflicto o rechazo sin cambio de estado
                P-->>J: Consultar estado o reiniciar
            end
        else MFA inválido, vencido o cancelado
            C-->>P: Denegación
            P-->>J: Reintentar si procede
        end
    else Orden inválida, propia o finalizada
        C-->>P: Rechazo
        P-->>J: Mostrar error
    end
```
## DS-08 Rechazar orden

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Indicar motivo y confirmar rechazo
    J->>P: INIT_REJECT_ORDER con motivo
    P->>C: Iniciar rechazo
    C->>D: Identificar contenido pendiente y guardar desafío
    alt Motivo y contexto válidos
        C-->>P: Desafío y hash evaluado
        P-->>J: Solicitar MFA
        U->>J: Ingresar nuevo TOTP
        J->>P: VERIFY_RESOLUTION_MFA
        P->>C: Verificar código
        alt Desafío validado
            C-->>P: 200
            P-->>J: Firmar motivo, hash y desafío
            J->>P: REJECT_ORDER
            P->>C: Resolver con JWT y firma
            C->>D: Bloquear orden, verificar contenido y guardar resolución y bitácora
            C-->>P: RECHAZADA o conflicto si ya fue resuelta
            P-->>J: Mostrar resultado
        else MFA falla, vence o se cancela
            C-->>P: Denegación
            P-->>J: Mostrar error
        end
    else Orden no identificable, propia o motivo inválido
        C-->>P: Rechazo
        P-->>J: Pedir corrección cuando proceda
    end
```
## DS-09 Registrar un evento

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    opt El Proxy origina un evento de seguridad
        P->>C: REPORT_SECURITY_EVENT autenticado por canal M2M
    end
    C->>D: Adquirir bloqueo de bitácora
    C->>D: Leer cola y comprobar hash y enlace
    alt Cola válida e inserción disponible
        C->>D: Insertar secuencia, hash previo y nuevo hash
        C->>D: Confirmar transacción y liberar el bloqueo
    else Error o ruptura en la cola
        C->>D: Revertir operación crítica y liberar bloqueo
        C->>C: Registrar diagnóstico independiente
        opt Auditor autorizado o revocación
            C->>D: Preservar acceso de lectura o revocación según operación
        end
    end
```
## DS-10 Consultar bitácora

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Consultar eventos con filtros
    J->>P: GET_SECURITY_LOGS con JWT y cursor
    P->>C: Consulta de auditor
    C->>D: Validar rol y seleccionar página
    alt Consulta disponible
        C-->>P: Eventos y cursor opcional
        P-->>J: Mostrar datos de solo lectura
        opt Otra página o filtro
            J->>P: Solicitar página correspondiente
        end
    else Sesión, permiso, filtro o consulta inválidos
        C-->>P: Error
        P-->>J: Informar fallo
    end
```
## DS-11 Ejecutar auditoría criptográfica

```mermaid
sequenceDiagram
    actor U as Usuario
    participant J as Cliente
    participant P as Proxy
    participant C as Core
    participant D as MySQL
    U->>J: Ejecutar auditoría
    J->>P: RUN_CRYPTO_AUDIT
    P->>C: Solicitud de auditor
    C->>D: Leer instantánea consistente de la bitácora
    loop Cada registro disponible
        C->>C: Recalcular hash, revisar secuencia y enlace previo
    end
    alt Cadena completa e íntegra
        C-->>P: Resultado individual y resumen íntegro
    else Alteración detectada
        C-->>P: Alerta y resultados individuales afectados
    else Límite, error o auditoría no disponible
        C-->>P: Resultado incompleto o error
    end
    P-->>J: Mostrar resumen
    loop Páginas restantes
        J->>P: RUN_CRYPTO_AUDIT con snapshot y offset
        P->>C: Verificar propietario y vigencia
        C-->>P: Resultados o aviso de vencimiento
        P-->>J: Mostrar resultados por registro
    end
```
