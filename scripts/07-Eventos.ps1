# Paso 7: copia eventos y claves del Registro, y resume lo importante.
param([Parameter(Mandatory)][string]$Carpeta, [int]$Dias = 60)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 7 'Eventos'
$desde = (Get-Date).AddDays(-$Dias); $ms = [int64]$Dias * 86400000
$crudo = Join-Path $script:Dir 'registros'; New-Item -ItemType Directory $crudo -Force | Out-Null

$logs = 'Security', 'System', 'Application', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TaskScheduler/Operational',
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 'Microsoft-Windows-TerminalServices-RDPClient/Operational', 'Microsoft-Windows-WMI-Activity/Operational',
    'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall', 'Microsoft-Windows-Bits-Client/Operational'
$script:Total += $logs.Count + 1 # un control por registro y tres grupos de eventos
$cob = @(foreach ($l in $logs) {
    Intentar "Copia de $l" {
        $i = Get-WinEvent -ListLog $l -ErrorAction Stop
        $f = Join-Path $crudo (($l -replace '[\\/ ]', '_') + '.evtx')
        $sal = wevtutil.exe epl $l $f "/q:*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]" /ow:true 2>&1
        if ($LASTEXITCODE) { throw "wevtutil: $sal" }
        $v = $null; if ($i.RecordCount) { $v = (Get-WinEvent -LogName $l -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue).TimeCreated }
        [pscustomobject]@{ Registro = $l; Habilitado = $i.IsEnabled; EventoMasAntiguo = $v; CubrePeriodo = [bool]($v -and $v -le $desde); TamanoMaxMB = [math]::Round($i.MaximumSizeInBytes / 1MB, 1) }
    }
})
Guardar-Csv 'cobertura' $cob
$s = $cob | Where-Object Registro -eq 'Security'
if ($s -and -not $s.CubrePeriodo) { Nuevo-Hallazgo Media "El registro de seguridad no cubre $Dias días" "Evento más antiguo: $(Fecha $s.EventoMasAntiguo)" 'Aumentar el tamaño del registro Security (por ejemplo, a 1 GB).' }

# Con la auditoría apagada, "0 eventos" no significa que no haya pasado nada.
$apagada = @{}
Intentar 'Qué eventos registra Windows' {
    $f = Join-Path $crudo 'politica-de-auditoria.csv'
    if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f }
    $sal = auditpol.exe /backup "/file:$f" 2>&1
    if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $f)) { throw "auditpol: $sal" }
    # Por GUID y valor numérico, que no cambian con el idioma: 1 = éxitos, 2 = fallos, 3 = ambos.
    $val = @{}; foreach ($l in Get-Content -LiteralPath $f) { if ($l -match '\{([0-9A-Fa-f-]{36})\}.*,(\d+)\s*$') { $val[$Matches[1].ToUpper()] = [int]$Matches[2] } }
    if (-not $val.Count) { throw 'No se pudo interpretar la política de auditoría' }
    $q = @(foreach ($x in @(
        @('0CCE9215-69AE-11D9-BED3-505054503030', 'Inicios de sesión correctos', 1, @(4624)), @('0CCE9215-69AE-11D9-BED3-505054503030', 'Inicios de sesión fallidos', 2, @(4625)),
        @('0CCE9235-69AE-11D9-BED3-505054503030', 'Cambios en cuentas', 1, @(4720, 4724, 4726, 4740)), @('0CCE9237-69AE-11D9-BED3-505054503030', 'Cambios en grupos', 1, @(4732)),
        @('0CCE9227-69AE-11D9-BED3-505054503030', 'Tareas programadas creadas', 1, @(4698)))) {
        $on = [bool]([int]$val[$x[0]] -band $x[2])
        if (-not $on) { foreach ($e in $x[3]) { $apagada[[int]$e] = $true } }
        [pscustomobject]@{ Suceso = $x[1]; Registra = $(if ($on) { 'Sí' } else { 'No' }); Eventos = $x[3] -join ', ' }
    })
    Guardar-Csv 'que-registra-windows' $q
    $no = @($q | Where-Object Registra -eq 'No')
    if ($no) {
        Sin-Verificar 'Eventos que Windows no registra' "Auditoría desactivada: $($no.Suceso -join ', ')"
        Nuevo-Hallazgo Baja 'Windows no registra algunos eventos de seguridad' ($no.Suceso -join ', ') 'Activar esas categorías en la directiva de auditoría avanzada.'
    }
}
Intentar 'Exportación de claves del Registro' {
    # No se exportan Winlogon, RunMRU, PuTTY ni WinSCP completos porque pueden contener contraseñas.
    $k = [ordered]@{
        'Run' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; 'RunOnce' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; 'Run32' = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        'Politicas' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'; 'PoliticasMS' = 'HKLM\SOFTWARE\Policies\Microsoft'; 'Servicios' = 'HKLM\SYSTEM\CurrentControlSet\Services'
        'Desinstalar' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; 'IFEO' = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'; 'USB' = 'HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR' }
    foreach ($p in Obtener-Perfiles | Where-Object Cargado) { $n = $p.Usuario -replace '[^\w.-]', '_'; $k["Run-$n"] = "HKU\$($p.SID)\Software\Microsoft\Windows\CurrentVersion\Run"; $k["RunOnce-$n"] = "HKU\$($p.SID)\Software\Microsoft\Windows\CurrentVersion\RunOnce" }
    $falla = @()
    foreach ($n in $k.Keys) {
        if (-not (Test-Path "Registry::$($k[$n] -replace '^HKLM', 'HKEY_LOCAL_MACHINE' -replace '^HKU', 'HKEY_USERS')")) { continue }
        $null = reg.exe export $k[$n] (Join-Path $crudo "$n.reg") /y 2>&1
        if ($LASTEXITCODE) { $falla += $n }
    }
    if ($falla) { throw "No se pudieron exportar: $($falla -join ', ')" }
}
Intentar "Claves modificadas en los últimos $Dias días" {
    if (-not ('Auditoria.Reg' -as [type])) {
        Add-Type -Namespace Auditoria -Name Reg -MemberDefinition '[DllImport("advapi32.dll")] public static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle h, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e, IntPtr f, IntPtr g, IntPtr i, IntPtr j, IntPtr k, out long t);' -ErrorAction Stop
    }
    $raices = @('HKLM:\SYSTEM\CurrentControlSet\Services', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR')
    $raices += Obtener-Perfiles | Where-Object Cargado | ForEach-Object { "$($_.Registro)\Software\Microsoft\Windows\CurrentVersion"; "$($_.Registro)\Software\Microsoft\Windows\CurrentVersion\Uninstall" }
    $z = [IntPtr]::Zero
    $mod = foreach ($r in $raices) { Get-ChildItem $r -ErrorAction SilentlyContinue | ForEach-Object {
        [long]$t = 0
        if ([Auditoria.Reg]::RegQueryInfoKey($_.Handle, $z, $z, $z, $z, $z, $z, $z, $z, $z, $z, [ref]$t) -eq 0) { $d = [datetime]::FromFileTime($t); if ($d -ge $desde) { [pscustomobject]@{ Modificada = $d; Clave = $_.Name } } } } }
    Guardar-Csv 'registro-modificado' ($mod | Sort-Object Modificada -Descending)
}

$def = @(
    @('Security', 4625, 'Inicio de sesión fallido'), @('Security', 4740, 'Cuenta bloqueada'), @('Security', 4720, 'Cuenta creada'), @('Security', 4724, 'Restablecimiento de contraseña'), @('Security', 4726, 'Cuenta eliminada'),
    @('Security', 4732, 'Usuario agregado a grupo local'), @('Security', 4698, 'Tarea programada creada'), @('Security', 1102, 'Registro de seguridad borrado'), @('System', 104, 'Registro de eventos borrado'),
    @('System', 7045, 'Servicio instalado'), @('System', 41, 'Apagado inesperado'), @('System', 1001, 'Pantalla azul'),
    @('Microsoft-Windows-Windows Defender/Operational', 1116, 'Malware detectado'), @('Microsoft-Windows-Windows Defender/Operational', 1119, 'Falló la limpieza de malware'), @('Microsoft-Windows-Windows Defender/Operational', 5001, 'Protección en tiempo real desactivada'),
    @('Microsoft-Windows-Windows Defender/Operational', 5007, 'Configuración de Defender modificada'))
$imp = @(foreach ($g in $def | Group-Object { $_[0] }) {
    Intentar "Eventos importantes de $($g.Name)" {
        $nom = @{}; foreach ($x in $g.Group) { $nom[[int]$x[1]] = $x[2] }
        Leer-Eventos @{ LogName = $g.Name; Id = [int[]]@($nom.Keys); StartTime = $desde } | Where-Object { $_.Id -ne 1001 -or $_.ProviderName -match 'WER|BugCheck' } | ForEach-Object {
            $d = Datos-Evento $_
            [pscustomobject]@{ Fecha = $_.TimeCreated; Id = $_.Id; Suceso = $nom[[int]$_.Id]; Usuario = $d.TargetUserName; Origen = $d.IpAddress; TipoIngreso = $d.LogonType; Detalle = Ocultar-Secretos ((("$($_.Message)" -replace '\s+', ' ')).PadRight(400).Substring(0, 400).Trim()) } }
    }
})
Guardar-Csv 'eventos-importantes' $imp
Guardar-Csv 'resumen-eventos' ($imp | Group-Object Id, Suceso | ForEach-Object { [pscustomobject]@{ Id = $_.Group[0].Id; Suceso = $_.Group[0].Suceso; Cantidad = $_.Count; Primero = ($_.Group.Fecha | Measure-Object -Minimum).Minimum; Ultimo = ($_.Group.Fecha | Measure-Object -Maximum).Maximum } } | Sort-Object Cantidad -Descending)
$tipos = @{ '2' = 'Local'; '3' = 'Red'; '4' = 'Tarea'; '5' = 'Servicio'; '7' = 'Desbloqueo'; '8' = 'Red (clave sin cifrar)'; '10' = 'Escritorio remoto' }
$fal = @($imp | Where-Object Id -eq 4625 | Group-Object Usuario, Origen, TipoIngreso | Sort-Object Count -Descending | ForEach-Object {
    [pscustomobject]@{ Usuario = $_.Group[0].Usuario; Origen = $_.Group[0].Origen; Tipo = $(if ($tipos["$($_.Group[0].TipoIngreso)"]) { $tipos["$($_.Group[0].TipoIngreso)"] } else { $_.Group[0].TipoIngreso }); Cantidad = $_.Count; Primero = ($_.Group.Fecha | Sort-Object)[0]; Ultimo = ($_.Group.Fecha | Sort-Object)[-1] } })
Guardar-Csv 'ingresos-fallidos' $fal
$x = @($fal | Where-Object { -not (Es-IpInterna $_.Origen) }); if ($x) { Nuevo-Hallazgo Alta 'Intentos de ingreso desde Internet' (Resumir ($x | ForEach-Object { "$($_.Origen) como $($_.Usuario) ($($_.Cantidad))" })) 'El equipo está expuesto: cerrar el puerto en el router y entrar solo por VPN.' }
$c = @{}; foreach ($x in $imp) { $c[[int]$x.Id] = 1 + [int]$c[[int]$x.Id] }
if ($c[1102] -or $c[104]) { Nuevo-Hallazgo Alta 'Se borraron registros de eventos' "$([int]$c[1102] + [int]$c[104]) veces" 'Averiguar quién y por qué: puede ser un intento de ocultar actividad.' }
if ($c[4625] -ge 20) { Nuevo-Hallazgo Media 'Muchos inicios de sesión fallidos' "$($c[4625]) en $Dias días" 'Revisar origen y cuentas; limitar el acceso remoto.' }
if ($c[4720]) { Nuevo-Hallazgo Media 'Cuentas creadas en el período' "$($c[4720])" 'Confirmar que cada cuenta esté autorizada.' }
if ($c[1119]) { Nuevo-Hallazgo Critica 'El antivirus no pudo eliminar malware' "$($c[1119]) eventos" 'Aislar el equipo y analizarlo sin conexión.' }
if ($c[5001]) { Nuevo-Hallazgo Alta 'Se desactivó la protección en tiempo real' "$($c[5001]) veces" 'Confirmar quién lo hizo y activar la protección contra alteraciones.' }
if ($c[7045]) { Nuevo-Hallazgo Info 'Servicios instalados en el período' "$($c[7045]) (ver eventos-importantes.csv)" 'Revisar los que no se reconozcan.' }
if ($c[41]) { Nuevo-Hallazgo Baja 'Apagados inesperados' "$($c[41])" 'Revisar batería, temperatura y controladores.' }

Intentar 'Archivo único con todos los registros' {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = Join-Path $script:Dir "registros-$env:COMPUTERNAME.zip"
    if (Test-Path $zip) { Remove-Item -LiteralPath $zip }
    [IO.Compression.ZipFile]::CreateFromDirectory($crudo, $zip)
    Remove-Item -LiteralPath $crudo -Recurse
}

Dato 'Eventos exportados' "$(@($cob | Where-Object { $_ }).Count) de $($logs.Count) registros, en registros-$env:COMPUTERNAME.zip" 'Archivo único con todos los registros'
Dato 'Período real cubierto' (@($cob | Where-Object { $_.Registro -in 'Security', 'System' } | ForEach-Object { "$($_.Registro): desde $(Fecha $_.EventoMasAntiguo 'dd/MM/yyyy')" }) -join '; ') 'Copia de Security', 'Copia de System'
Dato 'Claves del Registro exportadas' 'Sí, en el mismo archivo' 'Exportación de claves del Registro', 'Archivo único con todos los registros'
foreach ($x in $def) {
    $n = [int]$c[[int]$x[1]]; $e = @($imp | Where-Object Id -eq $x[1] | Sort-Object Fecha)
    Dato "$($x[2]) ($($x[1]))" $(if ($n) { "$n, el último el $(Fecha $e[-1].Fecha)" } elseif ($apagada[[int]$x[1]]) { 'Windows no lo registra' } else { '0' }) "Eventos importantes de $($x[0])"
}
Terminar-Paso
