# Paso 2: persona, cuentas, permisos, inicios de sesión y entrevista.
param([Parameter(Mandatory)][string]$Carpeta, [int]$Dias = 60, [switch]$NoInteractivo)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 2 'Usuarios'
$int = -not $NoInteractivo
$activo = Intentar 'Usuario con sesión abierta' { Obtener-UsuarioActivo }
$admins = @(Intentar 'Administradores locales' { Obtener-Administradores })
Guardar-Csv 'administradores' $admins

$cuentas = @(Intentar 'Cuentas locales' {
    Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, SID, PasswordRequired, PasswordLastSet, PasswordExpires, LastLogon, PrincipalSource, Description })
Guardar-Csv 'cuentas-locales' $cuentas
foreach ($c in $cuentas | Where-Object Enabled) {
    if (-not $c.PasswordRequired) { Nuevo-Hallazgo Alta 'Cuenta que admite contraseña vacía' $c.Name 'Exigir contraseña en la cuenta o deshabilitarla.' }
    if ("$($c.SID)" -match '-500$') { Nuevo-Hallazgo Media 'Administrador integrado habilitado' $c.Name 'Deshabilitar la cuenta integrada y usar una cuenta administrativa nominal.' }
    if ("$($c.SID)" -match '-501$') { Nuevo-Hallazgo Alta 'Cuenta Invitado habilitada' $c.Name 'Deshabilitar la cuenta Invitado.' }
}
$perfiles = @(Intentar 'Perfiles de usuario' { Obtener-Perfiles })
Guardar-Csv 'perfiles' ($perfiles | Select-Object Usuario, SID, Ruta, UltimoUso, Cargado)

$sidActivo = ($perfiles | Where-Object Usuario -eq $activo | Select-Object -First 1).SID
if ($sidActivo -and ($admins.SID -contains $sidActivo)) {
    Nuevo-Hallazgo Alta 'Uso diario con cuenta administradora' $activo 'Pasar al usuario a cuenta estándar y crear una cuenta administrativa separada.'
}

$logons = @(Intentar 'Inicios de sesión (evento 4624)' {
    $ms = [int64]$Dias * 86400000
    $xp = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= $ms]] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"
    try { $ev = Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { $ev = @() } else { throw } }
    $tipos = @{ '2' = 'Local'; '7' = 'Desbloqueo'; '10' = 'Escritorio remoto'; '11' = 'Credenciales en caché' }
    foreach ($x in $ev) {
        $d = Datos-Evento $x
        if ($d.TargetUserSid -match '^S-1-(5-21|12-1)-') {
            [pscustomobject]@{ Fecha = $x.TimeCreated; Usuario = "$($d.TargetDomainName)\$($d.TargetUserName)"; Tipo = $tipos["$($d.LogonType)"]; Origen = $d.IpAddress }
        }
    }
})
Guardar-Csv 'inicios-de-sesion' $logons
$resumen = @($logons | Group-Object Usuario | ForEach-Object {
    $f = $_.Group | Sort-Object Fecha
    [pscustomobject]@{ Usuario = $_.Name; Cantidad = $_.Count; Primero = $f[0].Fecha; Ultimo = $f[-1].Fecha; DiasDistintos = @($_.Group | ForEach-Object { $_.Fecha.Date } | Sort-Object -Unique).Count } })
Guardar-Csv 'resumen-inicios' $resumen
if ($resumen.Count -gt 1) { Nuevo-Hallazgo Info 'Varias cuentas iniciaron sesión en el equipo' ($resumen.Usuario -join ', ') 'Confirmar con la entrevista a quién pertenece cada cuenta.' }

Intentar 'Unión a dominio o Entra ID' { dsregcmd.exe /status | Out-File (Join-Path $script:Dir 'union-dominio.txt') -Encoding UTF8 }
Intentar 'Política de contraseñas' { net.exe accounts | Out-File (Join-Path $script:Dir 'politica-contrasenas.txt') -Encoding UTF8 }

if ($int) { Write-Host '  Entrevista (Enter = sin responder). No pida ni anote contraseñas.' -ForegroundColor Yellow }
$ent = [pscustomobject]@{
    Puesto = Preguntar 'Puesto / área' $int
    Cuenta = $activo
    FormaAcceso = Preguntar 'Cómo ingresa al equipo (contraseña, PIN, huella, otro)' $int
    CuentaCompartida = Preguntar '¿Otra persona usa esta cuenta o conoce la clave? (s/n)' $int
    OtrasPersonas = Preguntar '¿Quién más usa el equipo?' $int
    MfaCorreo = Preguntar '¿El correo pide segundo factor (MFA)? (s/n)' $int
    ClavesNavegador = Preguntar '¿Guarda claves en el navegador? (s/n)' $int
    ReutilizaClaves = Preguntar '¿Usa la misma clave en varios sitios? (s/n)' $int
    GestorClaves = Preguntar '¿Usa un gestor de contraseñas? (s/n)' $int
    PidieronPegar = Preguntar '¿Alguna página le pidió pegar un comando (Win+R) o "verificar que es humano" así? (s/n)' $int
    SoporteRemoto = Preguntar '¿Alguien se conecta a distancia? ¿Quién y con qué programa?' $int
    UsoPersonal = Preguntar '¿Usa el equipo para fines personales o lo usan familiares? (s/n)' $int
    CopiasSeguridad = Preguntar '¿Hay copia de seguridad de los archivos? (s/n)' $int
}
New-Item -ItemType Directory (Join-Path $Carpeta '_datos') -Force | Out-Null
Guardar-Json (Join-Path $Carpeta '_datos\entrevista.json') $ent
Guardar-Csv 'entrevista' $ent
if (Es-Si $ent.CuentaCompartida) { Nuevo-Hallazgo Alta 'Cuenta compartida' "$activo; $($ent.OtrasPersonas)" 'Crear una cuenta por persona y cambiar la contraseña compartida.' }
Terminar-Paso
