# Paso 9: hábitos inseguros, cada uno con su mejora.
param([Parameter(Mandatory)][string]$Carpeta)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 9 'Habitos'
$lista = New-Object System.Collections.ArrayList
function Habito($Sev, $Practica, $Evidencia, $Mejora, [switch]$YaInformado) {
    [void]$lista.Add([pscustomobject]@{ Practica = $Practica; Evidencia = $Evidencia; Mejora = $Mejora })
    if (-not $YaInformado) { Nuevo-Hallazgo $Sev $Practica $Evidencia $Mejora }
}
# Lo ya detectado en pasos anteriores se lista como hábito sin duplicar el hallazgo.
foreach ($f in Get-ChildItem (Join-Path $Carpeta '_datos') -Filter 'paso0[2-8].json') {
    foreach ($h in (Leer-Json $f.FullName).Hallazgos) {
        if ($h.Titulo -match 'pirata|administradora|compartida|sin MFA|archivos con contraseñas|P2P|desactualizados|pendientes|Acceso remoto no') { Habito $h.Severidad $h.Titulo $h.Detalle $h.Accion -YaInformado }
    }
}
# No se pueden comprobar desde el equipo: hay que consultarlo con la persona.
[void]$script:NoVerificado.Add([pscustomobject]@{ Paso = 9; Control = 'Hábitos que dependen de la persona'; Motivo = 'Consultar MFA, claves en el navegador, reutilización de claves, uso compartido y copias de seguridad' })

Intentar 'Claves en el navegador' {
    Guardar-Csv 'almacenes-navegador' @(foreach ($p in Obtener-Perfiles) {
        # Solo se comprueba que exista el archivo; no se abre. En Chrome y Edge existe aunque no haya claves.
        Get-ChildItem "$($p.Ruta)\AppData\Local\Google\Chrome\User Data\*\Login Data", "$($p.Ruta)\AppData\Local\Microsoft\Edge\User Data\*\Login Data", "$($p.Ruta)\AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json" -Force -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Usuario = $p.Usuario; Archivo = $_.FullName; TamanoKB = [math]::Round($_.Length / 1KB) } } })
}
Intentar 'Inicio de sesión automático' {
    $w = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
    if ("$($w.GetValue('AutoAdminLogon'))" -eq '1') { Habito Alta 'Inicio de sesión automático' "$($w.GetValue('DefaultUserName'))" 'Desactivarlo para que siempre se pida la clave.' }
    if ($w.GetValueNames() -contains 'DefaultPassword') { Habito Critica 'Contraseña en texto plano en el Registro' 'Winlogon\DefaultPassword (no se copió)' 'Borrar el valor y cambiar la contraseña.' }
}
Intentar 'Control de cuentas (UAC)' {
    $u = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
    if ($u.EnableLUA -eq 0) { Habito Critica 'UAC desactivado' 'EnableLUA=0' 'Activar UAC y reiniciar.' }
    elseif ($u.ConsentPromptBehaviorAdmin -eq 0) { Habito Alta 'UAC no pide confirmación' 'ConsentPromptBehaviorAdmin=0' 'Restaurar el aviso de UAC.' }
}
Intentar 'Bloqueo de pantalla' {
    $m = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').InactivityTimeoutSecs
    foreach ($p in Obtener-Perfiles | Where-Object Cargado) {
        $d = Get-ItemProperty "$($p.Registro)\Control Panel\Desktop" -ErrorAction SilentlyContinue
        $prot = ($d.ScreenSaveActive -eq '1' -and $d.ScreenSaverIsSecure -eq '1' -and [int]$d.ScreenSaveTimeOut -le 900)
        if (-not $prot -and -not ($m -gt 0 -and $m -le 900)) { Habito Baja 'Sin bloqueo automático configurado' $p.Usuario 'Bloquear la pantalla tras 10 a 15 minutos y usar Win+L al levantarse.' }
    }
}
Intentar 'Licencias de Windows y Office' {
    Avance 'Consultando licencias (puede tardar un minuto)'
    $lic = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL' -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{ Producto = $_.Name; Tipo = $_.Description; Activado = ($_.LicenseStatus -eq 1); Servidor = "$($_.KeyManagementServiceMachine) $($_.DiscoveredKeyManagementServiceMachineName)".Trim(); EsWindows = ($_.ApplicationID -eq '55c92734-d682-4d71-983e-d6ec3f16059f') } })
    $gen = "$((Get-CimInstance SoftwareLicensingService -ErrorAction Stop).KeyManagementServiceMachine)"
    Guardar-Csv 'licencias' $lic
    if (-not ($lic | Where-Object { $_.EsWindows -and $_.Activado })) { Habito Media 'Windows sin activar' $env:COMPUTERNAME 'Regularizar la licencia.' }
    foreach ($l in $lic | Where-Object { $_.Tipo -match 'KMSCLIENT' -and ($_.Activado -or $_.Servidor) }) {
        $k = "$($l.Servidor) $gen".Trim(); $n = if ($l.EsWindows) { 'Windows' } else { 'Office' }
        if ($k -match '(^|\s)(127\.|0\.0\.0\.0|localhost)') { Habito Alta "$n activado con un activador" "$($l.Producto): servidor $k" 'El servidor es la propia PC, señal de activación pirata. Comprar la licencia y analizar el equipo.' }
        else { Habito Media "$n activado con servidor KMS" "$($l.Producto): $(if ($k) { $k } else { 'servidor no informado' })" 'Confirmar que el servidor sea de la empresa; si no, es una activación pirata.' }
    }
}
Intentar 'Rastros de activadores' {
    $r = @(Get-Item "$env:SystemRoot\AutoKMS", "$env:SystemRoot\KMSAuto*", "$env:ProgramData\KMSAuto*", "$env:ProgramFiles\KMSpico*", "${env:ProgramFiles(x86)}\KMSpico*" -Force -ErrorAction SilentlyContinue | ForEach-Object FullName)
    $r += Leer-Csv '04-Procesos\servicios.csv' | Where-Object { "$($_.Nombre) $($_.Descripcion) $($_.Archivo)" -match $PatronPirateria } | ForEach-Object { "servicio $($_.Nombre)" }
    $r += Leer-Csv '08-Infostealers\persistencia.csv' | Where-Object { "$($_.Nombre) $($_.Comando)" -match $PatronPirateria } | ForEach-Object { "inicio automático $($_.Nombre)" }
    if ($r) { Habito Alta 'Rastros de un activador pirata' (Resumir $r) 'Quitarlo, analizar el equipo y comprar la licencia.' }
}
$usb = @(Intentar 'Memorias y discos USB conectados' {
    foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*' -ErrorAction SilentlyContinue) {
        $id = $k.Name -replace '^.*?\\Enum\\', ''
        [pscustomobject]@{ Dispositivo = $k.GetValue('FriendlyName'); PrimeraVez = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_FirstInstallDate' -ErrorAction SilentlyContinue).Data; UltimaVez = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_LastArrivalDate' -ErrorAction SilentlyContinue).Data; Id = $id }
    }
})
Guardar-Csv 'usb' $usb
if ($usb) { Habito Info 'Se usaron memorias o discos USB' "$($usb.Count): $(Resumir $usb.Dispositivo)" 'Confirmar de quién son; no conectar memorias ajenas.' }
Intentar 'SMB versión 1' { if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { Habito Alta 'SMBv1 habilitado' $env:COMPUTERNAME 'Desactivar SMBv1.' } }
Guardar-Csv 'habitos' $lista

# Resultado de un paso anterior: si el paso o el control no se completó, no se afirma nada.
function Segun([int]$Num, [string]$Titulo, [string[]]$Depende) {
    $j = Leer-Json (Join-Path $Carpeta ('_datos\paso{0:00}.json' -f $Num))
    if (-not $j -or ($j.NoVerificado | Where-Object Control -in $Depende)) { return 'No se pudo verificar' }
    $x = @($j.Hallazgos | Where-Object Titulo -match $Titulo)
    if ($x) { "Sí: $(Resumir $x.Detalle '' 3)" } else { 'No se detectó' }
}
function EnLista([string]$Titulo) { $x = @($lista | Where-Object Practica -match $Titulo); if ($x) { "Sí: $(Resumir $x.Evidencia '' 5)" } else { 'No se detectó' } }
$arch = Segun 5 'pirata|activador' 'Archivos riesgosos (puede tardar)'
$corte = [bool]((Leer-Json (Join-Path $Carpeta '_datos\paso05.json')).NoVerificado | Where-Object Control -eq 'Búsqueda de archivos incompleta')
$claves = Segun 5 'archivos con contraseñas' 'Archivos riesgosos (puede tardar)'
Dato 'Software pirata o activadores' "Programas y archivos: $arch$(if ($corte) { ' (búsqueda incompleta)' }). Licencias y rastros: $(EnLista 'activador|servidor KMS|sin activar')" 'Licencias de Windows y Office', 'Rastros de activadores'
Dato 'Trabajo diario como administrador' (Segun 2 'cuenta administradora' 'Administradores locales')
Dato 'Cuentas importantes sin MFA' 'Completar a mano'
Dato 'Claves guardadas en el navegador' 'Completar a mano'
Dato 'Claves en archivos, notas o papeles' "En archivos: $claves$(if ($corte) { ' (búsqueda incompleta)' }). Notas y papeles: completar a mano"
Dato 'Contraseñas repetidas' 'Completar a mano'
Dato 'Equipo sin bloqueo automático' (EnLista 'Sin bloqueo automático') 'Bloqueo de pantalla'
Dato 'Actualizaciones postergadas' (Segun 5 'Actualizaciones de Windows pendientes|sin actualizaciones recientes' 'Actualizaciones de Windows pendientes', 'Programas y Windows desactualizados')
Dato 'Uso personal o prestado del equipo' 'Completar a mano'
Dato 'Memorias USB ajenas' "$($usb.Count) conectadas alguna vez (ver usb.csv). Confirmar de quién son" 'Memorias y discos USB conectados'
Terminar-Paso
