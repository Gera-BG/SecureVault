[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preparar', 'Verificar', 'Core', 'Proxy')]
    [string]$Modo,
    [string]$Privado = (Join-Path $env:USERPROFILE 'SecureVault-local'),
    [string]$Jdk = 'C:\Program Files\Java\jdk1.8.0_503',
    [string]$Maven = 'C:\Program Files\NetBeans-23\netbeans\java\maven\bin\mvn.cmd'
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path
$Privado = [IO.Path]::GetFullPath($Privado)
if ($Privado.Equals($repo, [StringComparison]::OrdinalIgnoreCase) -or
    $Privado.StartsWith(($repo + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'La configuración privada debe quedar fuera del repositorio.'
}
$core = Join-Path $repo 'SecureVault-Core'
$proxy = Join-Path $repo 'SecureVault-Consola'
$backend = Join-Path $Privado 'backend'
$previousEnvironment = @{}

function Set-SvEnv([string]$Name, [string]$Value) {
    if (!$previousEnvironment.ContainsKey($Name)) { $previousEnvironment[$Name] = [Environment]::GetEnvironmentVariable($Name) }
    [Environment]::SetEnvironmentVariable($Name, $Value)
}

function New-SvSecret {
    $bytes = [byte[]]::new(32)
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $random.GetBytes($bytes)
        [Convert]::ToBase64String($bytes)
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        $random.Dispose()
    }
}

function Set-DbCredential {
    $credentialFile = Join-Path $Privado 'jdbc.credential.xml'
    if (Test-Path -LiteralPath $credentialFile) {
        $credential = Import-Clixml -LiteralPath $credentialFile
    } else {
        $credential = Get-Credential -UserName securevault_app -Message 'Contraseña vigente de MySQL'
    }
    if ($null -eq $credential -or $credential.UserName -ne 'securevault_app') {
        throw 'Se requiere la cuenta MySQL securevault_app.'
    }
    Set-SvEnv SECUREVAULT_DB_USER $credential.UserName
    Set-SvEnv SECUREVAULT_DB_PASSWORD $credential.GetNetworkCredential().Password
}

function Invoke-SvMaven([string]$Project, [string[]]$MavenArgs) {
    & $Maven -B -f (Join-Path $Project 'pom.xml') @MavenArgs
    if ($LASTEXITCODE -ne 0) { throw "Maven terminó con código $LASTEXITCODE." }
}

function Invoke-SvApplication([string]$Project, [string]$MainClass, [string]$Argument = '') {
    $java = Join-Path $Jdk 'bin\java.exe'
    Invoke-SvMaven $Project @('compile', 'exec:exec', "-Dexec.executable=$java",
        "-Dexec.args=-Xmx512m -cp %classpath $MainClass $Argument")
}

function Set-SavedSecret([string]$Name, $Secrets) {
    $password = [pscredential]::new('local', $Secrets[$Name]).GetNetworkCredential().Password
    Set-SvEnv "SECUREVAULT_$Name" $password
}

try {
    Set-SvEnv JAVA_HOME $Jdk
    if ($Modo -eq 'Verificar') {
        Set-DbCredential
        Invoke-SvApplication $core 'com.securevault.securevault.core.SecureVaultCore' '--check-db'
        return
    }
    if ($Modo -eq 'Preparar') {
        if (Test-Path -LiteralPath $backend) {
            Write-Output "Ya existe la configuración privada: $backend"
            return
        }
        if (!(Test-Path -LiteralPath $Privado -PathType Container)) {
            New-Item -ItemType Directory -Path $Privado | Out-Null
        }
        Invoke-SvMaven $core @('test-compile')
        $staging = Join-Path $Privado ('backend-preparacion-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $staging | Out-Null
        $secrets = @{}
        foreach ($name in 'PSK','STORAGE_KEY_B64','BINDING_KEY_B64','JWT_KEY_PASSWORD','PROXY_KEY_PASSWORD','TLS_PASSWORD') {
            $secrets[$name] = ConvertTo-SecureString (New-SvSecret) -AsPlainText -Force
            Set-SavedSecret $name $secrets
        }
        $keytool = Join-Path $Jdk 'bin\keytool.exe'
        $options = @('-alias','core','-storetype','PKCS12','-keystore',(Join-Path $staging 'core.p12'),
            '-storepass:env','SECUREVAULT_TLS_PASSWORD')
        & $keytool -genkeypair @options -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -validity 365 -dname 'CN=localhost' -ext 'SAN=ip:127.0.0.1,dns:localhost'
        if ($LASTEXITCODE -ne 0) { throw 'Falló la creación de TLS.' }
        & $keytool -exportcert @options -file (Join-Path $staging 'core.cer')
        if ($LASTEXITCODE -ne 0) { throw 'Falló la exportación del certificado público.' }
        $java = Join-Path $Jdk 'bin\java.exe'
        $classpath = (Join-Path $core 'target\classes') + ';' + (Join-Path $core 'target\test-classes')
        $tool = 'com.securevault.securevault.core.KeyFileTool'
        Set-SvEnv SECUREVAULT_KEYFILE_PASSWORD $env:SECUREVAULT_JWT_KEY_PASSWORD
        & $java -cp $classpath $tool (Join-Path $staging 'jwt.properties')
        if ($LASTEXITCODE -ne 0) { throw 'Falló la generación de llaves de firma JWT.' }
        Set-SvEnv SECUREVAULT_KEYFILE_PASSWORD $env:SECUREVAULT_PROXY_KEY_PASSWORD
        $fingerprint = & $java -cp $classpath $tool (Join-Path $staging 'proxy.properties') (Join-Path $staging 'proxy-public.der')
        if ($LASTEXITCODE -ne 0) { throw 'Falló la generación de las llaves Proxy.' }
        $fingerprint | Set-Content -LiteralPath (Join-Path $staging 'proxy-fingerprint.txt') -Encoding ASCII
        $secrets | Export-Clixml -LiteralPath (Join-Path $staging 'secretos.clixml')
        Rename-Item -LiteralPath $staging -NewName 'backend'
        Write-Output "Configuración creada en $backend."
        return
    }
    $saved = Import-Clixml -LiteralPath (Join-Path $backend 'secretos.clixml')
    Set-SavedSecret 'PSK' $saved
    Set-SvEnv SECUREVAULT_ACCESS_KEY_ID 'securevault-local'
    if ($Modo -eq 'Core') {
        Set-DbCredential
        $mfa = [regex]::Match((Get-Content -Raw -LiteralPath (Join-Path $Privado 'credenciales-privadas.txt')),
            '(?m)^SECUREVAULT_MFA_KEY_B64=([A-Za-z0-9+/=]+)\r?$')
        if (!$mfa.Success) { throw 'No está disponible la llave MFA utilizada al cargar las cuentas.' }
        Set-SvEnv SECUREVAULT_MFA_KEY_B64 $mfa.Groups[1].Value
        foreach ($name in 'STORAGE_KEY_B64','BINDING_KEY_B64','JWT_KEY_PASSWORD','TLS_PASSWORD') {
            Set-SavedSecret $name $saved
        }
        Set-SvEnv SECUREVAULT_JWT_KEYS (Join-Path $backend 'jwt.properties')
        Set-SvEnv SECUREVAULT_TLS_STORE (Join-Path $backend 'core.p12')
        Invoke-SvApplication $core 'com.securevault.securevault.core.SecureVaultCore'
    } else {
        Set-SavedSecret 'PROXY_KEY_PASSWORD' $saved
        Set-SvEnv SECUREVAULT_PROXY_KEYS (Join-Path $backend 'proxy.properties')
        Set-SvEnv SECUREVAULT_CORE_CERT (Join-Path $backend 'core.cer')
        Invoke-SvApplication $proxy 'com.securevault.securevault.consola.SecureVaultConsola'
    }
} finally {
    foreach ($name in $previousEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name])
    }
}
