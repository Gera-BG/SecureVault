[CmdletBinding()]
param(
    [string]$Jdk = 'C:\Program Files\Java\jdk1.8.0_503',
    [string]$Maven = 'C:\Program Files\NetBeans-23\netbeans\java\maven\bin\mvn.cmd',
    [string]$MySqlBin = 'C:\Program Files\MySQL\MySQL Server 8.0\bin',
    [string]$Tshark = 'C:\Program Files\Wireshark\tshark.exe',
    [switch]$Capture,
    [switch]$Tampering
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$java = Join-Path $Jdk 'bin\java.exe'
$mysql = Join-Path $MySqlBin 'mysql.exe'
$mysqld = Join-Path $MySqlBin 'mysqld.exe'
$schema = Join-Path $repo 'docs\12-base-de-datos'
$lab = Join-Path ([IO.Path]::GetTempPath()) ('securevault-lab-' + [guid]::NewGuid().ToString('N'))
$data = Join-Path $lab 'mysql'
$errorLog = Join-Path $lab 'server.log'
$dbPort = 13316
$proxyPort = 15000
$corePort = 15001
$package = 'com.securevault.securevault.core'
$mysqlProcess = $null
$proxyProcess = $null
$coreProcess = $null
$captureProcess = $null
$flow = $null
$rootPassword = $null
$previousEnvironment = @{}
$mysqlOptions = @('--no-defaults', '--protocol=TCP', '--host=127.0.0.1',
    "--port=$dbPort", '--user=root', '--connect-expired-password', '--ssl-mode=REQUIRED', '--batch', '--skip-column-names')

function Set-LabEnvironment([string]$Name, [string]$Value) {
    if (!$previousEnvironment.ContainsKey($Name)) { $previousEnvironment[$Name] = [Environment]::GetEnvironmentVariable($Name) }
    [Environment]::SetEnvironmentVariable($Name, $Value)
}

function New-LabSecret {
    $bytes = [byte[]]::new(32)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
        [Convert]::ToBase64String($bytes)
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        $rng.Dispose()
    }
}

function Run-MySql([string]$Sql) {
    $output = $Sql | & $mysql @mysqlOptions 2> (Join-Path $lab 'mysql-client.log')
    if ($LASTEXITCODE -ne 0) { throw "Fallo del cliente MySQL de laboratorio ($LASTEXITCODE)." }
    $output
}

function Quote-Arg([string]$Value) { '"' + $Value + '"' }

function Start-Java([string]$Classpath, [string]$Type, [string]$Name) {
    $processOptions = @{
        FilePath = $java
        ArgumentList = @('-Xmx512m', '-Dfile.encoding=UTF-8', '-cp', (Quote-Arg $Classpath), $Type)
        WindowStyle = 'Hidden'
        PassThru = $true
        RedirectStandardOutput = (Join-Path $lab "$Name-out.log")
        RedirectStandardError = (Join-Path $lab "$Name-err.log")
    }
    $started = Start-Process @processOptions
    $null = $started.Handle  # sin esto, ExitCode puede salir vacio en Windows PowerShell 5.1
    $started
}

function Wait-Ready($Process, [string]$File, [string]$Pattern) {
    for ($n = 0; $n -lt 150; $n++) {
        $Process.Refresh()
        if ($Process.HasExited) { throw "Proceso de laboratorio terminó al iniciar ($($Process.ExitCode))." }
        if ((Test-Path -LiteralPath $File) -and (Select-String -Quiet -LiteralPath $File -SimpleMatch $Pattern)) { return }
        Start-Sleep -Milliseconds 200
    }
    throw 'Tiempo agotado al iniciar proceso de laboratorio'
}

foreach ($port in $dbPort, $proxyPort, $corePort) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "Puerto de laboratorio ocupado: $port" }
}
New-Item -ItemType Directory -Path $lab | Out-Null
Write-Output "Laboratorio temporal: $lab"

try {
    Set-LabEnvironment JAVA_HOME $Jdk
    Set-LabEnvironment MYSQL_TEST_LOGIN_FILE (Join-Path $lab 'sin-configuracion.cnf')
    foreach ($project in 'SecureVault-Core', 'SecureVault-Consola') {
        & $Maven -B -f (Join-Path $repo "$project\pom.xml") package
        if ($LASTEXITCODE -ne 0) { throw "Falló la compilación de $project" }
    }
    $m2 = Join-Path $env:USERPROFILE '.m2\repository'
    $json = @(
        'com\fasterxml\jackson\core\jackson-databind\2.20.1\jackson-databind-2.20.1.jar',
        'com\fasterxml\jackson\core\jackson-annotations\2.20\jackson-annotations-2.20.jar',
        'com\fasterxml\jackson\core\jackson-core\2.20.1\jackson-core-2.20.1.jar'
    ) | ForEach-Object { Join-Path $m2 $_ }
    $jdbc = Join-Path $m2 'com\mysql\mysql-connector-j\9.7.0\mysql-connector-j-9.7.0.jar'
    $coreClasspath = (@((Join-Path $repo 'SecureVault-Core\target\classes'),
            (Join-Path $repo 'SecureVault-Core\target\test-classes'), $jdbc) + $json) -join ';'
    $proxyClasspath = (@((Join-Path $repo 'SecureVault-Consola\target\classes')) + $json) -join ';'

    Set-LabEnvironment SECUREVAULT_DB_URL "jdbc:mysql://127.0.0.1:$dbPort/securevault_db"
    Set-LabEnvironment SECUREVAULT_DB_USER 'securevault_app'
    Set-LabEnvironment SECUREVAULT_PROXY_BIND '127.0.0.1'
    Set-LabEnvironment SECUREVAULT_CORE_BIND '127.0.0.1'
    Set-LabEnvironment SECUREVAULT_CORE_HOST '127.0.0.1'
    Set-LabEnvironment SECUREVAULT_PROXY_PORT "$proxyPort"
    Set-LabEnvironment SECUREVAULT_CORE_PORT "$corePort"
    Set-LabEnvironment SECUREVAULT_ACCESS_KEY_ID 'backend-laboratorio'
    foreach ($name in 'DB_PASSWORD','PSK','MFA_KEY_B64','STORAGE_KEY_B64','BINDING_KEY_B64',
            'JWT_KEY_PASSWORD','PROXY_KEY_PASSWORD','TLS_PASSWORD') {
        Set-LabEnvironment "SECUREVAULT_$name" (New-LabSecret)
    }
    Set-LabEnvironment SECUREVAULT_JWT_KEYS (Join-Path $lab 'jwt.properties')
    Set-LabEnvironment SECUREVAULT_PROXY_KEYS (Join-Path $lab 'proxy.properties')
    Set-LabEnvironment SECUREVAULT_PROXY_PUBLIC (Join-Path $lab 'proxy-public.der')
    Set-LabEnvironment SECUREVAULT_CORE_CERT (Join-Path $lab 'core.cer')
    Set-LabEnvironment SECUREVAULT_TLS_STORE (Join-Path $lab 'core.p12')
    $identities = Join-Path $lab 'credentials'
    Set-LabEnvironment SECUREVAULT_FLOW_CREDENTIALS (Join-Path $identities 'credenciales-privadas.txt')

    $keytool = Join-Path $Jdk 'bin\keytool.exe'
    $keyOptions = @('-alias', 'core', '-storetype', 'PKCS12', '-keystore', $env:SECUREVAULT_TLS_STORE,
        '-storepass:env', 'SECUREVAULT_TLS_PASSWORD')
    & $keytool -genkeypair @keyOptions -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -validity 7 -dname 'CN=localhost' -ext 'SAN=ip:127.0.0.1,dns:localhost'
    if ($LASTEXITCODE -ne 0) { throw 'Falló la generación del certificado de laboratorio' }
    & $keytool -exportcert @keyOptions -file $env:SECUREVAULT_CORE_CERT
    if ($LASTEXITCODE -ne 0) { throw 'Falló la exportación del certificado de laboratorio' }
    Set-LabEnvironment SECUREVAULT_KEYFILE_PASSWORD $env:SECUREVAULT_JWT_KEY_PASSWORD
    & $java -cp $coreClasspath "$package.KeyFileTool" $env:SECUREVAULT_JWT_KEYS
    if ($LASTEXITCODE -ne 0) { throw 'Falló la generación de la firma JWT' }
    Set-LabEnvironment SECUREVAULT_KEYFILE_PASSWORD $env:SECUREVAULT_PROXY_KEY_PASSWORD
    $fingerprint = & $java -cp $coreClasspath "$package.KeyFileTool" $env:SECUREVAULT_PROXY_KEYS $env:SECUREVAULT_PROXY_PUBLIC
    if ($LASTEXITCODE -ne 0) { throw 'Falló la generación de la llave del Proxy' }
    Set-LabEnvironment SECUREVAULT_PROXY_FINGERPRINT $fingerprint
    Set-LabEnvironment SECUREVAULT_KEYFILE_PASSWORD ''

    & (Join-Path $Jdk 'bin\javac.exe') -encoding UTF-8 -d $lab (Join-Path $schema 'InicializarUsuarios.java')
    if ($LASTEXITCODE -ne 0) { throw 'Falló la compilación del generador de usuarios' }
    & $java -cp $lab InicializarUsuarios $identities
    if ($LASTEXITCODE -ne 0) { throw 'Falló el generador de usuarios de laboratorio' }

    $defaults = @('--no-defaults', (Quote-Arg "--basedir=$(Split-Path -Parent $MySqlBin)"),
        (Quote-Arg "--datadir=$data"), (Quote-Arg "--log-error=$errorLog"))
    $initialize = Start-Process -FilePath $mysqld -ArgumentList ($defaults + '--initialize') -WindowStyle Hidden -PassThru -Wait
    if ($initialize.ExitCode -ne 0) { throw 'Falló la inicialización de MySQL de laboratorio' }
    $temporary = [regex]::Match((Get-Content -LiteralPath $errorLog -Raw), 'temporary password is generated for root@localhost:\s+(\S+)')
    if (-not $temporary.Success) { throw 'No se encontró la credencial temporal de laboratorio' }
    $mysqlProcess = Start-Process -FilePath $mysqld -ArgumentList ($defaults + @("--port=$dbPort", '--bind-address=127.0.0.1', '--mysqlx=OFF', '--skip-log-bin')) -WindowStyle Hidden -PassThru
    Wait-Ready $mysqlProcess $errorLog 'ready for connections'
    Set-LabEnvironment MYSQL_PWD $temporary.Groups[1].Value
    $rootPassword = New-LabSecret
    Run-MySql "ALTER USER 'root'@'localhost' IDENTIFIED BY '$rootPassword';" | Out-Null
    Set-LabEnvironment MYSQL_PWD $rootPassword
    Run-MySql (Get-Content -LiteralPath (Join-Path $schema '01_securevault_schema.sql') -Raw)
    $grants = (Get-Content -LiteralPath (Join-Path $schema '02_securevault_jdbc.sql') | Where-Object { $_ -match '^GRANT ' }) -join [Environment]::NewLine
    Run-MySql ("CREATE USER 'securevault_app'@'localhost' IDENTIFIED BY '$env:SECUREVAULT_DB_PASSWORD' REQUIRE SSL;" + [Environment]::NewLine + $grants)
    Run-MySql (Get-Content -LiteralPath (Join-Path $identities '03_securevault_usuarios.sql') -Raw)
    & $java '-Dfile.encoding=UTF-8' -cp $coreClasspath "$package.SecureVaultCore" --check-db
    if ($LASTEXITCODE -ne 0) { throw 'Falló la comprobación JDBC del laboratorio' }
    Set-LabEnvironment MYSQL_PWD ''
    $coreProcess = Start-Java $coreClasspath "$package.SecureVaultCore" 'core'
    Wait-Ready $coreProcess (Join-Path $lab 'core-out.log') 'SecureVault Core listo'
    $proxyProcess = Start-Java $proxyClasspath 'com.securevault.securevault.consola.SecureVaultConsola' 'proxy'
    Wait-Ready $proxyProcess (Join-Path $lab 'proxy-out.log') 'SecureVault Proxy listo'

    if ($Capture) {
        $adapter = & $Tshark -D | Where-Object { $_ -match 'NPF_Loopback' } | Select-Object -First 1
        if ($adapter -notmatch '^(\d+)\.') { throw 'No se encontró el adaptador de loopback de Npcap' }
        $pcap = Join-Path $lab 'backend.pcapng'
        $captureArgs = @('-i', $Matches[1], '-f', (Quote-Arg "tcp port $proxyPort or tcp port $corePort"),
            '-a', 'duration:42', '-w', (Quote-Arg $pcap))
        $captureProcess = Start-Process -FilePath $Tshark -ArgumentList $captureArgs -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $lab 'capture.log')
        Start-Sleep -Seconds 2
    }

    if ($Tampering) { Set-LabEnvironment SECUREVAULT_FLOW_SYNC $lab }
    $flow = Start-Java $coreClasspath "$package.NetworkFlow" 'flow'
    if ($Tampering) {
        for ($n = 0; $n -lt 500 -and -not (Test-Path -LiteralPath (Join-Path $lab 'audit-ready')); $n++) {
            if ($flow.HasExited) { break }
            Start-Sleep -Milliseconds 100
        }
        if (Test-Path -LiteralPath (Join-Path $lab 'audit-ready')) {
            Set-LabEnvironment MYSQL_PWD $rootPassword
            $changed = Run-MySql "USE securevault_db; UPDATE bitacora_seguridad SET descripcion='Fixture de integridad desechable' WHERE secuencia=2; SELECT ROW_COUNT();"
            if ($changed -ne '1') { throw 'No se aplicó el fixture de auditoría del laboratorio' }
            New-Item -ItemType File -Path (Join-Path $lab 'fixture-applied') | Out-Null
        }
    }
    if (-not $flow.WaitForExit(50000)) { throw 'Tiempo agotado en la prueba por sockets' }
    Get-Content -LiteralPath (Join-Path $lab 'flow-out.log') -Encoding UTF8
    if ($flow.ExitCode -ne 0) {
        Get-Content -LiteralPath (Join-Path $lab 'flow-err.log') -Encoding UTF8
        Get-Content -LiteralPath (Join-Path $lab 'core-err.log'), (Join-Path $lab 'proxy-err.log')
        throw 'Falló el flujo por sockets'
    }
    Set-LabEnvironment MYSQL_PWD $rootPassword
    $encrypted = Run-MySql ("USE securevault_db; SELECT COUNT(*) FROM " + [char]96 + 'orden' + [char]96 +
        " WHERE LOCATE('SECUREVAULT_LAB_BENEFICIARIO',beneficiario_cifrado)=0 AND LEFT(beneficiario_cifrado,2)=UNHEX('0101');")
    if ($encrypted -ne '2') { throw 'No se comprobó la envoltura cifrada en las dos órdenes ficticias' }
    Write-Output 'PASS persistencia: beneficiario cifrado en ambas órdenes ficticias.'

    if ($Capture) {
        if (-not $captureProcess.WaitForExit(45000) -or $captureProcess.ExitCode -ne 0) { throw 'Falló la captura delimitada' }
        foreach ($port in $proxyPort, $corePort) {
            $frames = @(& $Tshark -r $pcap -Y "tcp.port == $port && tcp.len > 0" -T fields -e frame.number)
            if ($LASTEXITCODE -ne 0 -or $frames.Count -eq 0) { throw "Sin tráfico útil capturado en $port" }
            $filter = 'tcp.port == {0} && (tcp contains "SECUREVAULT_LAB_BENEFICIARIO" || tcp contains "VERIFY_LOGIN_MFA" || tcp contains "Sv!" || tcp contains "eyJhbGciOiJSUzI1Ni")' -f $port
            $clear = @(& $Tshark -r $pcap -Y $filter -T fields -e frame.number)
            if ($LASTEXITCODE -ne 0 -or $clear.Count -gt 0) { throw "Marcador en claro o error de lectura en el puerto $port" }
            Write-Output "PASS captura puerto $port : $($frames.Count) segmentos con datos, sin marcadores en claro."
        }
        Write-Output "Captura: $pcap"
    }
} finally {
    foreach ($process in $flow, $captureProcess, $proxyProcess, $coreProcess) {
        if ($null -ne $process -and -not $process.HasExited) { Stop-Process -InputObject $process }
    }
    if ($null -ne $mysqlProcess -and -not $mysqlProcess.HasExited) {
        try {
            if ($rootPassword) {
                Set-LabEnvironment MYSQL_PWD $rootPassword
                & (Join-Path $MySqlBin 'mysqladmin.exe') --no-defaults --host=127.0.0.1 --protocol=TCP "--port=$dbPort" --user=root shutdown 2>$null
            }
        } finally {
            if (-not $mysqlProcess.WaitForExit(5000)) { Stop-Process -InputObject $mysqlProcess }
        }
    }
    foreach ($name in $previousEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name])
    }
}
