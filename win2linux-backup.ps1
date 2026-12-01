<#
.SYNOPSIS
    Realiza una copia de seguridad de una carpeta de Windows hacia un servidor Linux remoto
    a través de un túnel WireGuard bajo demanda.

.DESCRIPTION
    Flujo de ejecución:
    1. Inicia el túnel WireGuard usando el archivo .conf configurado.
    2. Comprueba conectividad mediante ping a la IP del túnel WireGuard del servidor (por ejemplo, 10.0.0.2).
    3. Copia la carpeta local por SCP a /mnt/backups en el servidor.
    4. Ejecuta remotamente por SSH en el servidor:
       - Detección de la carpeta recién copiada.
       - Compresión en zip con nombre COPIA-$NombreCarpeta-$DIAMESAÑO-$HORA.zip.
       - Verificación de integridad del zip (unzip -t o zip -T).
       - Borrado de la carpeta sin comprimir solo si la verificación es correcta.
       - Generación del fichero .txt con el hash SHA-256 del archivo comprimido.
    5. Cierra y desinstala el servicio del túnel WireGuard al finalizar (incluso si hay error).

.PARAMETER DryRun
    Activa el modo de prueba (dry-run). Si la configuración real y permisos de Administrador
    están listos, prueba el túnel WireGuard, el ping y el acceso SSH de escritura sin copiar
    ni modificar archivos; si faltan datos o permisos, simula todos los pasos mostrando los comandos.

.PARAMETER SimularTodoEnDryRun
    Fuerza que el modo DryRun simule también la apertura/cierre de WireGuard, ping y SSH sin
    realizar conexiones reales (útil para probar antes de configurar rutas o sin privilegios de Admin).

.EXAMPLE
    .\win2linux-backup.ps1 -DryRun

.EXAMPLE
    .\win2linux-backup.ps1 -DryRun -SimularTodoEnDryRun

.EXAMPLE
    .\win2linux-backup.ps1
#>

[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SimularTodoEnDryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$global:LASTEXITCODE = 0

# ==============================================================================
# === CONFIGURACIÓN (Rellenar en el PC Windows) ===
# ==============================================================================

# Cambiar a $true si quieres que el modo dry-run esté activo por defecto
$ModoDryRun = $false

# Ruta local en Windows de la carpeta que quieres respaldar
$RutaCarpetaOrigen = "C:\Datos"

# Ruta local en Windows al archivo de configuración .conf de WireGuard
$RutaWireGuardConf = "C:\WireGuard\backup-tunnel.conf"

# Ruta al ejecutable de WireGuard en Windows
$RutaWireGuardExe = "C:\Program Files\WireGuard\wireguard.exe"

# Datos del servidor Linux de destino (IP del túnel WireGuard)
$ServidorIPWireGuard = "10.0.0.2"
$UsuarioSSH = "backup_user"
$PuertoSSH = 22

# Opcional: ruta a clave privada SSH para automatizar sin pedir contraseña
# Ejemplo: "C:\Users\usuario\.ssh\id_ed25519_backup" (dejar "" para usar agente SSH o contraseña)
$RutaClaveSSH = "C:\Users\usuario\.ssh\id_ed25519_backup"

# Clave SSH dedicada cuando el script corre bajo NT AUTHORITY\SYSTEM (Tarea Programada)
$RutaClaveSSHSystem = "C:\ProgramData\win2linux-backup\id_ed25519_backup"

# Archivo de log integrado (registra consola y errores automáticamente)
$RutaArchivoLog = "C:\Logs\win2linux-backup.log"

# Carpeta de destino en el servidor Linux
$RutaDestinoServidor = "/mnt/backups"

# Patrones de archivos a excluir de la copia (por ejemplo ejecutables .exe)
$ExtensionesExcluidas = @("*.exe")

# Nivel de compresión ZIP en el servidor (1 = muy rápido, 6 = estándar, 9 = máximo/lento)
$NivelCompresionZip = 1

# Tiempos y reintentos para estabilizar el túnel WireGuard
$SegundosEsperaTunel = 5
$ReintentosPing = 5

# ==============================================================================
# === FUNCIONES AUXILIARES ===
# ==============================================================================

function Write-Log {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Mensaje,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "DRY-RUN")]
        [string]$Nivel = "INFO"
    )
    $MarcaTiempo = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $Linea = "[$MarcaTiempo] [$Nivel] $Mensaje"
    switch ($Nivel) {
        "ERROR"   { Write-Host $Linea -ForegroundColor Red }
        "WARN"    { Write-Host $Linea -ForegroundColor Yellow }
        "OK"      { Write-Host $Linea -ForegroundColor Green }
        "DRY-RUN" { Write-Host $Linea -ForegroundColor Cyan }
        default   { Write-Host $Linea }
    }
    if (-not [string]::IsNullOrWhiteSpace($RutaArchivoLog)) {
        try {
            $DirLog = Split-Path -Path $RutaArchivoLog -Parent
            if (-not [string]::IsNullOrWhiteSpace($DirLog) -and -not (Test-Path -LiteralPath $DirLog)) {
                [void][System.IO.Directory]::CreateDirectory($DirLog)
            }
            [System.IO.File]::AppendAllText($RutaArchivoLog, "$Linea`r`n", [System.Text.Encoding]::UTF8)
        }
        catch {
            # No interrumpir el backup si no se puede escribir en el archivo de log
        }
    }
}

function Test-EsAdministrador {
    $Identidad = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object Security.Principal.WindowsPrincipal($Identidad)
    return $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-BashLiteral {
    param([Parameter(Mandatory = $true)][string]$Valor)
    return "'" + ($Valor -replace "'", "'\''") + "'"
}

function Get-ArgumentosBaseSSH {
    param([switch]$ParaSCP)

    $Argumentos = @()
    if ($ParaSCP) {
        # -O usa protocolo SCP clásico y evita errores 'remote setstat: Permission denied' en discos exFAT/NTFS
        $Argumentos += "-O"
        $Argumentos += "-P"
        $Argumentos += "$PuertoSSH"
    } else {
        $Argumentos += "-p"
        $Argumentos += "$PuertoSSH"
    }

    $Argumentos += "-o"
    $Argumentos += "ConnectTimeout=10"

    if (-not [string]::IsNullOrWhiteSpace($RutaClaveSSH)) {
        $Argumentos += "-i"
        $Argumentos += $RutaClaveSSH
    }

    return $Argumentos
}

function Invoke-SSHBase64 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ScriptBash
    )

    $ScriptLF = $ScriptBash -replace "`r", ""
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes($ScriptLF)
    $Base64 = [Convert]::ToBase64String($Bytes)
    $ComandoRemoto = "echo $Base64 | base64 -d | bash"

    $ArgsSSH = Get-ArgumentosBaseSSH
    $DestinoSSH = "${UsuarioSSH}@${ServidorIPWireGuard}"

    $PrefAnterior = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $SalidaSSH = & ssh @ArgsSSH $DestinoSSH $ComandoRemoto 2>&1
        $CodigoSSH = [int]$LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PrefAnterior
    }

    foreach ($Linea in $SalidaSSH) {
        $Texto = "$Linea"
        if (-not [string]::IsNullOrWhiteSpace($Texto)) {
            Write-Log $Texto "INFO"
        }
    }

    return $CodigoSSH
}

function Start-TunelWireGuard {
    param(
        [string]$ExeWG,
        [string]$RutaConf,
        [string]$NombreServicio,
        [int]$SegundosEspera
    )

    $Servicio = Get-Service -Name $NombreServicio -ErrorAction SilentlyContinue
    if ($null -ne $Servicio -and $Servicio.Status -eq "Running") {
        Write-Log "El túnel WireGuard ($NombreServicio) ya estaba activo. Se reutilizará y se cerrará al finalizar." "WARN"
        Start-Sleep -Seconds 2
        return $false
    }

    Write-Log "Iniciando túnel WireGuard desde: $RutaConf" "INFO"
    $ProcesoWG = Start-Process -FilePath $ExeWG -ArgumentList @("/installtunnelservice", "`"$RutaConf`"") -Wait -PassThru -NoNewWindow
    if ($ProcesoWG.ExitCode -ne 0) {
        throw "Error al iniciar el servicio de WireGuard (código de salida: $($ProcesoWG.ExitCode))."
    }

    $MaxIntentosServicio = 15
    $ServicioActivo = $false
    for ($i = 1; $i -le $MaxIntentosServicio; $i++) {
        Start-Sleep -Seconds 1
        $Servicio = Get-Service -Name $NombreServicio -ErrorAction SilentlyContinue
        if ($null -ne $Servicio -and $Servicio.Status -eq "Running") {
            $ServicioActivo = $true
            break
        }
    }

    if (-not $ServicioActivo) {
        throw "El servicio '$NombreServicio' no alcanzó el estado Running tras $MaxIntentosServicio segundos."
    }

    Write-Log "Túnel WireGuard iniciado. Esperando $SegundosEspera s para estabilizar rutas..." "INFO"
    Start-Sleep -Seconds $SegundosEspera
    return $true
}

function Stop-TunelWireGuard {
    param(
        [string]$ExeWG,
        [string]$NombreTunel,
        [string]$NombreServicio
    )

    $Servicio = Get-Service -Name $NombreServicio -ErrorAction SilentlyContinue
    if ($null -eq $Servicio) {
        Write-Log "El servicio WireGuard ($NombreServicio) ya no está instalado." "INFO"
        return
    }

    Write-Log "Cerrando túnel WireGuard ($NombreTunel)..." "INFO"
    $ProcesoWG = Start-Process -FilePath $ExeWG -ArgumentList @("/uninstalltunnelservice", "`"$NombreTunel`"") -Wait -PassThru -NoNewWindow
    if ($ProcesoWG.ExitCode -ne 0) {
        Write-Log "WireGuard devolvió código $($ProcesoWG.ExitCode) al desinstalar el túnel '$NombreTunel'." "WARN"
    }

    for ($i = 1; $i -le 10; $i++) {
        Start-Sleep -Seconds 1
        $Comprobacion = Get-Service -Name $NombreServicio -ErrorAction SilentlyContinue
        if ($null -eq $Comprobacion) {
            Write-Log "Túnel WireGuard cerrado correctamente." "OK"
            return
        }
    }

    Write-Log "El servicio '$NombreServicio' sigue deteniéndose en segundo plano." "WARN"
}

function Test-PingServidor {
    param(
        [string]$IpDestino,
        [int]$Reintentos
    )

    Write-Log "Comprobando conectividad (ping) hacia $IpDestino por el túnel WireGuard..." "INFO"
    for ($Intento = 1; $Intento -le $Reintentos; $Intento++) {
        if (Test-Connection -ComputerName $IpDestino -Count 2 -Quiet) {
            Write-Log "Host $IpDestino accesible por el túnel WireGuard (intento $Intento/$Reintentos)." "OK"
            return
        }
        Write-Log "Sin respuesta de ping desde $IpDestino (intento $Intento/$Reintentos)..." "WARN"
        Start-Sleep -Seconds 2
    }

    throw "No se pudo contactar con $IpDestino mediante ping a través del túnel WireGuard."
}

function New-CarpetaStagingFiltrada {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Origen,
        [Parameter(Mandatory = $true)]
        [string]$NombreCarpeta,
        [string[]]$PatronesExcluidos
    )

    $UnidadOrigen = [System.IO.Path]::GetPathRoot($Origen)
    $RaizStaging = Join-Path $UnidadOrigen "_bck_staging_$([Guid]::NewGuid().ToString('N').Substring(0,8))"
    $DestinoCarpeta = Join-Path $RaizStaging $NombreCarpeta
    [void][System.IO.Directory]::CreateDirectory($DestinoCarpeta)

    if (-not ("Win32HardLink" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Win32HardLink {
    [DllImport("Kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CreateHardLink(string lpFileName, string lpExistingFileName, IntPtr lpSecurityAttributes);
}
"@
    }

    $LongitudBase = $Origen.Length
    $Incluidos = 0
    $Excluidos = 0

    foreach ($Dir in [System.IO.Directory]::EnumerateDirectories($Origen, "*", [System.IO.SearchOption]::AllDirectories)) {
        $Relativo = $Dir.Substring($LongitudBase).TrimStart('\', '/')
        [void][System.IO.Directory]::CreateDirectory((Join-Path $DestinoCarpeta $Relativo))
    }

    foreach ($Archivo in [System.IO.Directory]::EnumerateFiles($Origen, "*", [System.IO.SearchOption]::AllDirectories)) {
        $NombreArchivo = [System.IO.Path]::GetFileName($Archivo)
        $DebeExcluir = $false
        foreach ($Patron in $PatronesExcluidos) {
            if ($NombreArchivo -like $Patron) {
                $DebeExcluir = $true
                break
            }
        }
        if ($DebeExcluir) {
            $Excluidos++
            continue
        }

        $Relativo = $Archivo.Substring($LongitudBase).TrimStart('\', '/')
        $RutaDestArchivo = Join-Path $DestinoCarpeta $Relativo
        if (-not [Win32HardLink]::CreateHardLink($RutaDestArchivo, $Archivo, [IntPtr]::Zero)) {
            [System.IO.File]::Copy($Archivo, $RutaDestArchivo, $true)
        }
        $Incluidos++
    }

    Write-Log "Staging filtrado listo: $Incluidos archivos incluidos, $Excluidos excluidos ($($PatronesExcluidos -join ', '))." "INFO"
    return @{
        RaizStaging   = $RaizStaging
        CarpetaCopia  = $DestinoCarpeta
        Incluidos     = $Incluidos
        Excluidos     = $Excluidos
    }
}

# ==============================================================================
# === CÁLCULO DE VARIABLES DERIVADAS ===
# ==============================================================================

$EsDryRun = [bool]($DryRun -or $ModoDryRun)
$EsAdmin = Test-EsAdministrador

$RutaCarpetaLimpia = $RutaCarpetaOrigen.TrimEnd('\', '/')
$NombreCarpeta = Split-Path -Path $RutaCarpetaLimpia -Leaf
if ([string]::IsNullOrWhiteSpace($NombreCarpeta)) {
    throw "No se pudo obtener el nombre de la carpeta a partir de '$RutaCarpetaOrigen'."
}

$DiaMesAnio = Get-Date -Format "ddMMyyyy"
$Hora = Get-Date -Format "HHmm"
$NombreBaseCopia = "COPIA-$NombreCarpeta-$DiaMesAnio-$Hora"
$NombreArchivoZip = "$NombreBaseCopia.zip"
$NombreArchivoHash = "$NombreBaseCopia.txt"

$NombreTunel = [System.IO.Path]::GetFileNameWithoutExtension($RutaWireGuardConf)
$NombreServicioWG = "WireGuardTunnel`$$NombreTunel"

$RutaRemotaCarpeta = "$($RutaDestinoServidor.TrimEnd('/'))/$NombreCarpeta"
$RutaRemotaZip = "$($RutaDestinoServidor.TrimEnd('/'))/$NombreArchivoZip"
$RutaRemotaHash = "$($RutaDestinoServidor.TrimEnd('/'))/$NombreArchivoHash"

# Script Bash remoto que se ejecutará en el servidor Linux de destino
$LitDirDestino = ConvertTo-BashLiteral $RutaDestinoServidor.TrimEnd('/')
$LitNombreCarpeta = ConvertTo-BashLiteral $NombreCarpeta
$LitRutaCarpeta = ConvertTo-BashLiteral $RutaRemotaCarpeta
$LitNombreZip = ConvertTo-BashLiteral $NombreArchivoZip
$LitRutaZip = ConvertTo-BashLiteral $RutaRemotaZip
$LitNombreHash = ConvertTo-BashLiteral $NombreArchivoHash
$LitRutaHash = ConvertTo-BashLiteral $RutaRemotaHash

$ScriptRemotoBash = @"
set -euo pipefail

DEST_DIR=$LitDirDestino
FOLDER_NAME=$LitNombreCarpeta
FOLDER_PATH=$LitRutaCarpeta
ZIP_NAME=$LitNombreZip
ZIP_PATH=$LitRutaZip
HASH_NAME=$LitNombreHash
HASH_PATH=$LitRutaHash

if ! command -v zip >/dev/null 2>&1; then
    echo "[SERVER] ERROR: El comando 'zip' no está instalado en el servidor. Instálalo con: sudo apt install -y zip unzip" >&2
    exit 3
fi

echo "[SERVER] Comprobando carpeta recibida: `$FOLDER_PATH"
if [ ! -d "`$FOLDER_PATH" ]; then
    echo "[SERVER] ERROR: No se detectó la carpeta `$FOLDER_PATH en el servidor." >&2
    exit 1
fi

echo "[SERVER] Comprimiendo carpeta en `$ZIP_PATH (nivel -$NivelCompresionZip)..."
cd "`$DEST_DIR"
zip -r -$NivelCompresionZip -q "`$ZIP_NAME" "`$FOLDER_NAME"

if [ ! -s "`$ZIP_PATH" ]; then
    echo "[SERVER] ERROR: El archivo comprimido `$ZIP_PATH no existe o está vacío." >&2
    exit 2
fi

echo "[SERVER] Verificando integridad del archivo ZIP..."
if command -v unzip >/dev/null 2>&1; then
    unzip -t -qq "`$ZIP_PATH"
else
    zip -T -q "`$ZIP_PATH"
fi

echo "[SERVER] Verificación correcta. Borrando carpeta sin comprimir: `$FOLDER_PATH"
rm -rf -- "`$FOLDER_PATH"

echo "[SERVER] Generando archivo de hash SHA-256: `$HASH_PATH"
sha256sum "`$ZIP_NAME" > "`$HASH_NAME"
echo "[SERVER] Hash generado:"
cat "`$HASH_PATH"
"@

# ==============================================================================
# === VALIDACIONES PREVIAS ===
# ==============================================================================

$EsSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq "S-1-5-18")
if ($EsSystem -and -not [string]::IsNullOrWhiteSpace($RutaClaveSSHSystem) -and (Test-Path -LiteralPath $RutaClaveSSHSystem -PathType Leaf)) {
    $RutaClaveSSH = $RutaClaveSSHSystem
}

Write-Log "=== Win2Linux Backup -> $ServidorIPWireGuard ===" "INFO"
Write-Log "Carpeta origen : $RutaCarpetaOrigen" "INFO"
Write-Log "Archivo WG     : $RutaWireGuardConf (túnel: $NombreTunel)" "INFO"
Write-Log "Destino remoto : ${UsuarioSSH}@${ServidorIPWireGuard}:$RutaDestinoServidor" "INFO"
Write-Log "Exclusiones    : $($ExtensionesExcluidas -join ', ')" "INFO"
Write-Log "Paquete final  : $NombreArchivoZip + $NombreArchivoHash" "INFO"

$ErroresValidacion = @()

if (-not (Test-Path -LiteralPath $RutaCarpetaOrigen -PathType Container)) {
    $ErroresValidacion += "No existe la carpeta de origen: $RutaCarpetaOrigen"
}
if (-not (Test-Path -LiteralPath $RutaWireGuardConf -PathType Leaf)) {
    $ErroresValidacion += "No existe el archivo .conf de WireGuard: $RutaWireGuardConf"
}
if (-not (Test-Path -LiteralPath $RutaWireGuardExe -PathType Leaf)) {
    $ErroresValidacion += "No se encontró wireguard.exe en: $RutaWireGuardExe"
}
if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    $ErroresValidacion += "No se encontró el comando 'ssh' en el PATH de Windows (OpenSSH Client)."
}
if (-not (Get-Command scp -ErrorAction SilentlyContinue)) {
    $ErroresValidacion += "No se encontró el comando 'scp' en el PATH de Windows (OpenSSH Client)."
}
if (-not [string]::IsNullOrWhiteSpace($RutaClaveSSH) -and -not (Test-Path -LiteralPath $RutaClaveSSH -PathType Leaf)) {
    $ErroresValidacion += "No existe la clave privada SSH especificada: $RutaClaveSSH"
}
if ($UsuarioSSH -eq "tu_usuario" -or [string]::IsNullOrWhiteSpace($UsuarioSSH)) {
    $ErroresValidacion += "Debes configurar `$UsuarioSSH con el usuario real del servidor."
}
if (-not $EsAdmin) {
    $ErroresValidacion += "Se requieren permisos de Administrador para iniciar/detener el túnel WireGuard."
}

$EjecutarSoloSimulacion = $false
if ($EsDryRun) {
    Write-Log "MODO DRY-RUN ACTIVADO: No se copiarán, comprimirán ni borrarán archivos." "DRY-RUN"

    if ($SimularTodoEnDryRun -or $ErroresValidacion.Count -gt 0) {
        $EjecutarSoloSimulacion = $true
        if ($ErroresValidacion.Count -gt 0) {
            Write-Log "Validaciones pendientes antes de ejecutar en producción:" "WARN"
            foreach ($Err in $ErroresValidacion) {
                Write-Log "  - $Err" "WARN"
            }
            Write-Log "Continuando en modo simulación pura para mostrar el flujo completo..." "DRY-RUN"
        } else {
            Write-Log "Simulación pura solicitada (-SimularTodoEnDryRun)." "DRY-RUN"
        }
    } else {
        Write-Log "Validaciones locales correctas. Se probará túnel real, ping y verificación SSH de solo lectura." "DRY-RUN"
    }
} elseif ($ErroresValidacion.Count -gt 0) {
    foreach ($Err in $ErroresValidacion) {
        Write-Log $Err "ERROR"
    }
    throw "Validación previa fallida. Corrige los errores anteriores antes de ejecutar el backup."
}

# ==============================================================================
# === EJECUCIÓN PRINCIPAL (CON CIERRE GARANTIZADO DEL TÚNEL EN FINALLY) ===
# ==============================================================================

$TunelIniciadoPorScript = $false
$TunelAbiertoEnEstaEjecucion = $false
$RutaRaizStaging = $null

try {
    if ($EjecutarSoloSimulacion) {
        # --- Simulación completa (sin conexiones reales) ---
        Write-Log "[1/5] Se iniciaría el túnel WireGuard: `"$RutaWireGuardExe`" /installtunnelservice `"$RutaWireGuardConf`"" "DRY-RUN"
        Write-Log "[2/5] Se haría ping a $ServidorIPWireGuard (hasta $ReintentosPing intentos)." "DRY-RUN"
        Write-Log "[3/5] Se prepararía el destino remoto '$RutaDestinoServidor' y se ejecutaría SCP:" "DRY-RUN"
        $ArgsSCPPreview = (Get-ArgumentosBaseSSH -ParaSCP) -join " "
        Write-Log "      scp -r $ArgsSCPPreview `"$RutaCarpetaLimpia`" `"${UsuarioSSH}@${ServidorIPWireGuard}:$($RutaDestinoServidor.TrimEnd('/'))/`"" "DRY-RUN"
        Write-Log "[4/5] Se ejecutaría en el servidor por SSH el siguiente script Bash:" "DRY-RUN"
        Write-Host ($ScriptRemotoBash -replace "`r", "") -ForegroundColor DarkCyan
        Write-Log "[5/5] Se cerraría el túnel WireGuard: `"$RutaWireGuardExe`" /uninstalltunnelservice `"$NombreTunel`"" "DRY-RUN"
        Write-Log "Dry-Run completado correctamente." "OK"
        return
    }

    # Paso 1: Iniciar túnel WireGuard
    $TunelIniciadoPorScript = Start-TunelWireGuard `
        -ExeWG $RutaWireGuardExe `
        -RutaConf $RutaWireGuardConf `
        -NombreServicio $NombreServicioWG `
        -SegundosEspera $SegundosEsperaTunel
    $TunelAbiertoEnEstaEjecucion = $true

    # Paso 2: Comprobar conectividad con ping por el túnel WireGuard
    Test-PingServidor -IpDestino $ServidorIPWireGuard -Reintentos $ReintentosPing

    if ($EsDryRun) {
        # Dry-Run conectado: verifica acceso SSH y permisos de escritura en destino sin modificar nada
        Write-Log "Verificando por SSH acceso y permisos en '$RutaDestinoServidor'..." "DRY-RUN"
        $ScriptCheckDryRun = @"
set -euo pipefail
DEST_DIR=$LitDirDestino
if [ ! -d "`$DEST_DIR" ]; then
    echo "[SERVER] AVISO: El directorio `$DEST_DIR aún no existe (se creará en ejecución real si hay permisos)."
    PARENT_DIR="`$(dirname "`$DEST_DIR")"
    test -w "`$PARENT_DIR"
else
    test -w "`$DEST_DIR"
    echo "[SERVER] Directorio `$DEST_DIR existente y con permisos de escritura."
fi
"@
        $ExitDrySSH = Invoke-SSHBase64 -ScriptBash $ScriptCheckDryRun
        if ($ExitDrySSH -ne 0) {
            throw "La verificación SSH en el servidor falló (código de salida: $ExitDrySSH)."
        }

        $ArgsSCPPreview = (Get-ArgumentosBaseSSH -ParaSCP) -join " "
        Write-Log "[DRY-RUN] Comando SCP que se ejecutaría:" "DRY-RUN"
        Write-Log "  scp -r $ArgsSCPPreview `"$RutaCarpetaLimpia`" `"${UsuarioSSH}@${ServidorIPWireGuard}:$($RutaDestinoServidor.TrimEnd('/'))/`"" "DRY-RUN"
        Write-Log "[DRY-RUN] Script Bash que se ejecutaría en ${ServidorIPWireGuard}:" "DRY-RUN"
        Write-Host ($ScriptRemotoBash -replace "`r", "") -ForegroundColor DarkCyan
        Write-Log "Dry-Run real completado con éxito. El túnel se cerrará ahora." "OK"
        return
    }

    # Paso 3: Preparar directorio remoto y copiar carpeta por SCP
    Write-Log "Preparando directorio destino en el servidor ($RutaDestinoServidor)..." "INFO"
    $ScriptPrep = @"
set -euo pipefail
DEST_DIR=$LitDirDestino
FOLDER_PATH=$LitRutaCarpeta
mkdir -p "`$DEST_DIR"
if [ -e "`$FOLDER_PATH" ]; then
    echo "[SERVER] Eliminando carpeta residual previa: `$FOLDER_PATH"
    rm -rf -- "`$FOLDER_PATH"
fi
"@
    $ExitPrep = Invoke-SSHBase64 -ScriptBash $ScriptPrep
    if ($ExitPrep -ne 0) {
        throw "Error al preparar el directorio remoto en $ServidorIPWireGuard (código: $ExitPrep)."
    }

    $OrigenParaSCP = $RutaCarpetaLimpia
    if ($null -ne $ExtensionesExcluidas -and $ExtensionesExcluidas.Count -gt 0) {
        Write-Log "Preparando árbol temporal (hardlinks) excluyendo: $($ExtensionesExcluidas -join ', ')..." "INFO"
        $InfoStaging = New-CarpetaStagingFiltrada `
            -Origen $RutaCarpetaLimpia `
            -NombreCarpeta $NombreCarpeta `
            -PatronesExcluidos $ExtensionesExcluidas
        $RutaRaizStaging = $InfoStaging.RaizStaging
        $OrigenParaSCP = $InfoStaging.CarpetaCopia
    }

    Write-Log "Copiando '$OrigenParaSCP' hacia ${UsuarioSSH}@${ServidorIPWireGuard}:$RutaDestinoServidor por SCP..." "INFO"
    $ArgsSCP = Get-ArgumentosBaseSSH -ParaSCP
    $DestinoSCP = "${UsuarioSSH}@${ServidorIPWireGuard}:$($RutaDestinoServidor.TrimEnd('/'))/"
    $PrefAnteriorSCP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & scp -r @ArgsSCP "$OrigenParaSCP" "$DestinoSCP" 2>&1 | ForEach-Object {
            $Texto = "$_"
            if (-not [string]::IsNullOrWhiteSpace($Texto)) {
                Write-Log $Texto "INFO"
            }
        }
        $CodigoSCP = [int]$LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PrefAnteriorSCP
    }
    if ($CodigoSCP -ne 0) {
        throw "La copia por SCP falló (código de salida: $CodigoSCP)."
    }
    Write-Log "Copia SCP finalizada correctamente." "OK"

    # Paso 4: Comprimir, verificar integridad, borrar carpeta sin comprimir y generar hash en servidor
    Write-Log "Ejecutando compresión, verificación, limpieza y generación de hash en $ServidorIPWireGuard..." "INFO"
    $ExitPost = Invoke-SSHBase64 -ScriptBash $ScriptRemotoBash
    if ($ExitPost -ne 0) {
        throw "Falló el proceso remoto de compresión/verificación/hash (código: $ExitPost)."
    }

    Write-Log "Backup completado con éxito: $RutaRemotaZip y $RutaRemotaHash" "OK"
}
catch {
    Write-Log "ERROR FATAL: $($_.Exception.Message)" "ERROR"
    throw
}
finally {
    if (-not [string]::IsNullOrWhiteSpace($RutaRaizStaging) -and (Test-Path -LiteralPath $RutaRaizStaging)) {
        Write-Log "Limpiando carpeta temporal de staging ($RutaRaizStaging)..." "INFO"
        Remove-Item -LiteralPath $RutaRaizStaging -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($TunelAbiertoEnEstaEjecucion -or $TunelIniciadoPorScript) {
        Stop-TunelWireGuard `
            -ExeWG $RutaWireGuardExe `
            -NombreTunel $NombreTunel `
            -NombreServicio $NombreServicioWG
    }
}
