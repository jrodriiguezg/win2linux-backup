# win2linux-backup

[English](#english) | [Español](#español)

---

## English

PowerShell script for automated, simple, and secure backups from a Windows machine to a remote Linux server over an on-demand WireGuard tunnel.

Full guide and architecture explanation on the blog: [Pending post link](https://blog.jrodriiguezg.link)

### How it works

1. **Pre-flight checks and identity resolution**: verifies required paths, `wireguard.exe`, `ssh`, `scp`, and Administrator privileges. Automatically picks the `NT AUTHORITY\SYSTEM` SSH key when executed from Task Scheduler, or the user SSH key when launched manually.
2. **On-demand WireGuard tunnel**: installs and starts the WireGuard tunnel service only while the backup runs, then waits a few seconds for routes to stabilize.
3. **Connectivity check**: pings the remote server over the WireGuard IP before transferring anything.
4. **Zero-space staging with NTFS HardLinks**: creates a temporary folder excluding configured patterns (such as `*.exe`) without duplicating disk space (`0` extra bytes) and without touching source files.
5. **Classic SCP transfer (`-O`)**: transfers the filtered staging tree using classic SCP (`scp -O`) to avoid `remote setstat: Permission denied` errors on exFAT/NTFS external drives mounted with fixed ownership on Linux.
6. **Remote compression, verification, and SHA-256 hash**: sends a Base64-encoded Bash script over SSH that creates a fast `.zip` archive (`-1`), verifies integrity (`unzip -t` or `zip -T`), removes the uncompressed remote folder only if verification passes, and generates a `.txt` file with its `SHA-256` checksum.
7. **Guaranteed cleanup (`finally`)**: whether the backup succeeds or fails, the `finally` block always deletes the local staging folder, tears down the WireGuard tunnel service, and writes the full trace to the log file.

### Requirements

- **Windows (source)**:
  - PowerShell 5.1+
  - WireGuard for Windows (`wireguard.exe`)
  - OpenSSH Client (`ssh` and `scp` in `PATH`)
  - Administrator privileges (or `NT AUTHORITY\SYSTEM` for unattended scheduled backups)
- **Linux (destination)**:
  - OpenSSH Server with public-key authentication (Ed25519 recommended)
  - `zip` and `unzip` installed (`sudo apt install -y zip unzip`)
  - `sha256sum` (included in `coreutils`)

### Configuration

Edit the variables at the top of [`win2linux-backup.ps1`](./win2linux-backup.ps1):

```powershell
# Set to $true to run in dry-run mode by default (no files copied or deleted)
$ModoDryRun = $false

# Local Windows folder you want to back up
$RutaCarpetaOrigen = "C:\Datos"
# Path to your WireGuard tunnel .conf file
$RutaWireGuardConf = "C:\WireGuard\backup-tunnel.conf"
# Path to the WireGuard executable on Windows
$RutaWireGuardExe = "C:\Program Files\WireGuard\wireguard.exe"

# Remote Linux server IP inside the WireGuard tunnel
$ServidorIPWireGuard = "10.0.0.2"
# Dedicated SSH user on the Linux server
$UsuarioSSH = "backup_user"
# SSH port on the Linux server
$PuertoSSH = 22

# Private SSH key path for manual runs (leave "" to use SSH agent or password)
$RutaClaveSSH = "C:\Users\usuario\.ssh\id_ed25519_backup"
# Dedicated private SSH key used when running as NT AUTHORITY\SYSTEM (Task Scheduler)
$RutaClaveSSHSystem = "C:\ProgramData\win2linux-backup\id_ed25519_backup"
# Local log file path for script output and errors
$RutaArchivoLog = "C:\Logs\win2linux-backup.log"

# Destination directory on the remote Linux server
$RutaDestinoServidor = "/mnt/backups"
# File patterns to exclude from the backup (e.g., executables)
$ExtensionesExcluidas = @("*.exe")
# Remote ZIP compression level (1 = fastest, 6 = default, 9 = max/slowest)
$NivelCompresionZip = 1

# Seconds to wait after starting the WireGuard tunnel before pinging
$SegundosEsperaTunel = 5
# Number of ping retries before aborting the backup
$ReintentosPing = 5
```

### Usage and testing

Run from an elevated PowerShell or Command Prompt:

```powershell
# Full local simulation without starting WireGuard or touching files
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1" -DryRun -SimularTodoEnDryRun

# Live connectivity test (starts WireGuard, pings server, checks SSH write access, closes tunnel without copying)
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1" -DryRun

# Full production backup
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1"
```

### Unattended scheduling (Windows Task Scheduler)

If the standard user does not have Administrator rights, run the task under `NT AUTHORITY\SYSTEM` (`HighestAvailable`) so WireGuard can create and remove the tunnel service unattended:

1. Store the dedicated private key in `C:\ProgramData\win2linux-backup\id_ed25519_backup` with ACL restricted to `SYSTEM` and `Administrators`.
2. Copy `known_hosts` to `C:\Windows\System32\config\systemprofile\.ssh\known_hosts`.
3. Register the weekly scheduled task executing `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1"`.

### Verifying backups on Linux

```bash
ls -lh /mnt/backups
cd /mnt/backups && sha256sum -c COPIA-Datos-DDMMAAAA-HHMM.txt
```

### Security recommendation on Linux

When backing up to an external exFAT/NTFS drive mounted with fixed `uid`/`gid`, isolate the SSH backup user at the SSH layer:

- Lock password login and disable `PasswordAuthentication`, `AllowTcpForwarding`, and `X11Forwarding`.
- Enforce key-based login and wrap sessions using `ForceCommand` with `bubblewrap` (`bwrap`) so the backup user sees `/` read-only, `/home`, `/root`, and other `/mnt` paths hidden via `--tmpfs`, and only the target backup directory mounted read-write.

---

## Español

Script en PowerShell para hacer copias de seguridad automáticas, simples y seguras desde Windows hacia un servidor Linux remoto mediante un túnel WireGuard bajo demanda.

Guía completa y explicación de la arquitectura en el blog: [Enlace al artículo próximamente](https://blog.jrodriiguezg.link)

### Cómo funciona

1. **Validaciones previas y resolución de identidad**: comprueba rutas, `wireguard.exe`, `ssh`, `scp` y privilegios de Administrador. Detecta automáticamente si corre bajo `NT AUTHORITY\SYSTEM` (tarea programada) para usar su clave SSH dedicada o bajo un usuario manual.
2. **Túnel WireGuard bajo demanda**: levanta el servicio del túnel únicamente mientras dura la copia y espera unos segundos a que las rutas se estabilicen.
3. **Comprobación de conectividad**: realiza intentos de `ping` hacia la IP WireGuard del servidor antes de transferir nada.
4. **Staging local sin duplicar espacio (HardLinks NTFS)**: crea una carpeta temporal excluyendo los patrones configurados (por ejemplo `*.exe`) mediante HardLinks NTFS, ocupando `0` bytes extra y sin modificar los archivos originales.
5. **Transferencia por SCP clásico (`-O`)**: copia la carpeta filtrada usando `scp -O` para evitar errores `remote setstat: Permission denied` al escribir sobre discos externos exFAT/NTFS montados con propietario fijo en Linux.
6. **Compresión, verificación y hash SHA-256 en remoto**: envía por SSH un script Bash codificado en Base64 que empaqueta en `.zip` rápido (`-1`), comprueba integridad (`unzip -t` o `zip -T`), borra la carpeta sin comprimir solo si la verificación es correcta y genera el archivo `.txt` con el hash `SHA-256`.
7. **Limpieza y cierre garantizado (`finally`)**: haya éxito o error, el bloque `finally` borra siempre la carpeta temporal de staging, desinstala el túnel WireGuard y deja el registro completo en el log.

### Requisitos

- **Windows (origen)**:
  - PowerShell 5.1 o superior
  - WireGuard para Windows (`wireguard.exe`)
  - Cliente OpenSSH (`ssh` y `scp` en el `PATH`)
  - Privilegios de Administrador (o `NT AUTHORITY\SYSTEM` en tarea programada)
- **Linux (destino)**:
  - Servidor OpenSSH con autenticación por clave pública (recomendado Ed25519)
  - `zip` y `unzip` instalados (`sudo apt install -y zip unzip`)
  - `sha256sum` (incluido en `coreutils`)

### Configuración

Edita las variables al inicio de [`win2linux-backup.ps1`](./win2linux-backup.ps1):

```powershell
$ModoDryRun = $false

$RutaCarpetaOrigen = "C:\Datos"
$RutaWireGuardConf = "C:\WireGuard\backup-tunnel.conf"
$RutaWireGuardExe = "C:\Program Files\WireGuard\wireguard.exe"

$ServidorIPWireGuard = "10.0.0.2"
$UsuarioSSH = "backup_user"
$PuertoSSH = 22

$RutaClaveSSH = "C:\Users\usuario\.ssh\id_ed25519_backup"
$RutaClaveSSHSystem = "C:\ProgramData\win2linux-backup\id_ed25519_backup"
$RutaArchivoLog = "C:\Logs\win2linux-backup.log"

$RutaDestinoServidor = "/mnt/backups"
$ExtensionesExcluidas = @("*.exe")
$NivelCompresionZip = 1

$SegundosEsperaTunel = 5
$ReintentosPing = 5
```

### Uso y pruebas

Ejecutar desde una consola de PowerShell o CMD como Administrador:

```powershell
# Simulación completa en local sin abrir WireGuard ni tocar archivos
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1" -DryRun -SimularTodoEnDryRun

# Prueba real de conectividad (abre WireGuard, hace ping, verifica escritura SSH y cierra sin copiar)
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1" -DryRun

# Ejecución real de la copia
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1"
```

### Programación desatendida en Windows

Si la cuenta de uso diario no es administradora, configura la tarea programada bajo `NT AUTHORITY\SYSTEM` (`HighestAvailable`) para que WireGuard pueda crear y eliminar el servicio del túnel automáticamente:

1. Guarda la clave privada dedicada en `C:\ProgramData\win2linux-backup\id_ed25519_backup` con ACL restringida a `SYSTEM` y `Administradores`.
2. Copia `known_hosts` a `C:\Windows\System32\config\systemprofile\.ssh\known_hosts`.
3. Registra la tarea semanal ejecutando `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Scripts\win2linux-backup.ps1"`.

### Verificación de copias en Linux

```bash
ls -lh /mnt/backups
cd /mnt/backups && sha256sum -c COPIA-Datos-DDMMAAAA-HHMM.txt
```

### Recomendación de seguridad en Linux

Si el destino es un disco externo exFAT/NTFS montado con `uid`/`gid` fijo, aísla el usuario de copias en la capa SSH:

- Bloquea la contraseña de la cuenta y desactiva `PasswordAuthentication`, `AllowTcpForwarding` y `X11Forwarding`.
- Exige clave pública y encapsula la sesión mediante `ForceCommand` con `bubblewrap` (`bwrap`), dejando `/` en solo lectura, ocultando `/home`, `/root` y otros montajes con `--tmpfs`, y exponiendo en lectura/escritura únicamente la carpeta de copias.
