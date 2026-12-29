# Paso 8: indicios de infostealers. Resultado: Confirmado, Sospechoso o Sin evidencia.
param([Parameter(Mandatory)][string]$Carpeta, [int]$Dias = 60, [switch]$NoInteractivo)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 8 'Infostealers'
$desde = (Get-Date).AddDays(-$Dias)
$ind = New-Object System.Collections.ArrayList
function Indicio($Nivel, $Tipo, $Detalle) { [void]$ind.Add([pscustomobject]@{ Nivel = $Nivel; Tipo = $Tipo; Detalle = $Detalle }) }
$perfiles = @(Intentar 'Perfiles' { Obtener-Perfiles })

Intentar 'Detecciones de Defender' {
    $am = @{}; Get-MpThreat -ErrorAction Stop | ForEach-Object { $am["$($_.ThreatID)"] = $_ }
    $d = @(Get-MpThreatDetection -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Fecha = $_.InitialDetectionTime; Amenaza = $am["$($_.ThreatID)"].ThreatName; Resuelta = $_.ActionSuccess; Recursos = ($_.Resources -join ', '); Proceso = $_.ProcessName } })
    Guardar-Csv 'detecciones' $d
    foreach ($x in $d) {
        if ($x.Amenaza -match '(?i)stealer|^PWS:|TrojanSpy|Lumma|RedLine|Vidar|Raccoon|StealC|Rhadamanthys|AgentTesla|FormBook|AsyncRAT|Amatera|Acreed') { Indicio 'Confirmado' 'Detección de infostealer' "$($x.Fecha) $($x.Amenaza)" }
        else { Indicio 'Sospechoso' 'Detección de malware' "$($x.Fecha) $($x.Amenaza)" }
    }
}
Intentar 'Comandos pegados (Win+R e historial de PowerShell)' {
    $c = @(foreach ($p in $perfiles) {
        if ($p.Cargado) {
            $k = Get-Item "$($p.Registro)\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" -ErrorAction SilentlyContinue
            if ($k) { foreach ($n in $k.GetValueNames() | Where-Object { $_ -match '^[a-z]$' }) { $v = "$($k.GetValue($n))" -replace '\\1$', ''; if ($v -match $PatronComandoSospechoso) { [pscustomobject]@{ Usuario = $p.Usuario; Origen = 'Win+R'; Comando = Ocultar-Secretos $v } } } }
        }
        $h = "$($p.Ruta)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (Test-Path -LiteralPath $h) { Get-Content -LiteralPath $h | Where-Object { $_ -match $PatronComandoSospechoso } | ForEach-Object { [pscustomobject]@{ Usuario = $p.Usuario; Origen = 'PowerShell'; Comando = Ocultar-Secretos $_ } } }
    })
    Guardar-Csv 'comandos-sospechosos' $c
    foreach ($x in $c) { Indicio 'Sospechoso' "Comando pegado ($($x.Origen))" "$($x.Usuario): $($x.Comando)" }
}

$pers = @(Intentar 'Persistencia: claves de inicio y carpetas Inicio' {
    $r = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    $r += $perfiles | Where-Object Cargado | ForEach-Object { "$($_.Registro)\Software\Microsoft\Windows\CurrentVersion\Run"; "$($_.Registro)\Software\Microsoft\Windows\CurrentVersion\RunOnce" }
    foreach ($k in $r) { $i = Get-Item $k -ErrorAction SilentlyContinue; if ($i) { foreach ($n in $i.GetValueNames()) { [pscustomobject]@{ Lugar = $k; Nombre = $n; Comando = "$($i.GetValue($n))" } } } }
    $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") + @($perfiles | ForEach-Object { "$($_.Ruta)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" })
    $sh = New-Object -ComObject WScript.Shell
    foreach ($d in $dirs) { if (Test-Path -LiteralPath $d) { Get-ChildItem -LiteralPath $d -File -Force | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
        $cmd = "`"$($_.FullName)`""; if ($_.Extension -eq '.lnk') { $l = $sh.CreateShortcut($_.FullName); $cmd = "`"$($l.TargetPath)`" $($l.Arguments)" }
        [pscustomobject]@{ Lugar = $d; Nombre = $_.Name; Comando = $cmd } } } }
})
$pers += @(Intentar 'Persistencia: tareas programadas' {
    foreach ($t in Get-ScheduledTask -ErrorAction Stop | Where-Object { "$($_.State)" -ne 'Disabled' }) { foreach ($a in $t.Actions) { if ($a.Execute) { [pscustomobject]@{ Lugar = "Tarea $($t.TaskPath)"; Nombre = $t.TaskName; Comando = "`"$($a.Execute.Trim('"'))`" $($a.Arguments)" } } } }
})
$pers = @(foreach ($x in $pers) {
    $exe = Obtener-RutaExe $x.Comando; $f = Obtener-Firma $exe; $m = @()
    if ($x.Comando -match $PatronComandoSospechoso) { $m += 'comando sospechoso' }
    if (Firma-Mala $f.Estado) { $m += "firma: $($f.Estado)" }
    if ($exe -match '(?i)\.(vbs|js|hta|bat|cmd|ps1|scr)$' -or $x.Comando -match '(?i)(wscript|cscript|autoit)\S*\s.*\\Users\\') { $m += 'script al inicio' }
    if ($m) { Indicio $(if ($m -match 'comando sospechoso' -or (En-CarpetaEscribible $exe)) { 'Sospechoso' } else { 'Revisar' }) 'Persistencia' "$($x.Lugar) | $($x.Nombre) | $($m -join '; ') | $(Ocultar-Secretos $x.Comando)" }
    [pscustomobject]@{ Revisar = ($m -join '; '); Lugar = $x.Lugar; Nombre = $x.Nombre; Archivo = $exe; Firma = $f.Estado; Firmante = $f.Firmante; Comando = Ocultar-Secretos $x.Comando }
})
Guardar-Csv 'persistencia' $pers
Intentar 'Persistencia: WMI, Winlogon, IFEO y AppInit' {
    $w = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction Stop | Where-Object { $_.Name -ne 'SCM Event Log Consumer' })
    foreach ($x in $w) { Indicio 'Sospechoso' 'Consumidor WMI' "$($x.Name) $(Ocultar-Secretos "$($x.CommandLineTemplate)$($x.ScriptFileName)")" }
    $l = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
    if ($l.Shell -and $l.Shell -notmatch '(?i)^explorer\.exe,?$') { Indicio 'Sospechoso' 'Winlogon Shell' $l.Shell }
    if ($l.Userinit -and $l.Userinit -notmatch '(?i)^("?[a-z]:\\windows\\system32\\)?userinit\.exe"?,?\s*$') { Indicio 'Sospechoso' 'Winlogon Userinit' $l.Userinit }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object { $v = $_.GetValue('Debugger'); if ($v) { Indicio 'Sospechoso' 'IFEO Debugger' "$($_.PSChildName) -> $v" } }
    $a = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows').AppInit_DLLs; if ($a) { Indicio 'Sospechoso' 'AppInit_DLLs' $a }
}
Intentar 'Ejecutables sin firma recientes' {
    $f = Join-Path $Carpeta '05-Programas\archivos-para-revisar.csv'
    if (-not (Test-Path $f)) { throw 'Falta el resultado del paso 5' }
    $e = @(Import-Csv $f -Delimiter ';' -Encoding UTF8 | Where-Object { $_.Motivo -match 'ejecutable, firma: (NotSigned|HashMismatch|NotTrusted|UnknownError)' -and $_.Ruta -match '(?i)\\AppData\\|\\ProgramData\\|\\Temp\\|\\Public\\' } | Where-Object { (Get-Item -LiteralPath $_.Ruta -Force -ErrorAction SilentlyContinue).CreationTime -ge $desde })
    Guardar-Csv 'ejecutables-sin-firma-recientes' $e
    foreach ($x in $e) { Indicio 'Revisar' 'Ejecutable reciente sin firma' $x.Ruta }
}
Intentar 'Proxy y archivo hosts' {
    foreach ($p in $perfiles | Where-Object Cargado) { $x = Get-ItemProperty "$($p.Registro)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue; if ($x.ProxyEnable -eq 1 -or $x.AutoConfigURL) { Indicio 'Revisar' 'Proxy configurado' "$($p.Usuario): $($x.ProxyServer) $($x.AutoConfigURL)" } }
    $h = @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction Stop | Where-Object { $_ -match '^\s*[\d:]' -and $_ -notmatch '(?i)localhost|docker\.internal' })
    if ($h) { Indicio 'Revisar' 'Archivo hosts modificado' "$($h.Count) entradas: $(($h | Select-Object -First 10) -join ' | ')" }
}
Intentar 'Extensiones de navegador' {
    $nav = @{ Chrome = 'Google\Chrome'; Edge = 'Microsoft\Edge'; Brave = 'BraveSoftware\Brave-Browser' }
    $x = @(foreach ($p in $perfiles) { foreach ($n in $nav.Keys) {
        Get-ChildItem "$($p.Ruta)\AppData\Local\$($nav[$n])\User Data\*\Extensions\*\*\manifest.json" -ErrorAction SilentlyContinue | ForEach-Object {
            $j = $null; try { $j = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
            $perm = (@($j.permissions) + @($j.host_permissions) | Where-Object { $_ -is [string] }) -join ', '
            [pscustomobject]@{ Usuario = $p.Usuario; Navegador = $n; Id = $_.Directory.Parent.Name; Nombre = $j.name; Version = $j.version; AccesoAmplio = ($perm -match '<all_urls>|\*://\*/|cookies|webRequest|debugger'); Permisos = $perm } } } })
    Guardar-Csv 'extensiones' $x
    $a = @($x | Where-Object AccesoAmplio); if ($a) { Nuevo-Hallazgo Baja 'Extensiones de navegador con acceso amplio' "$($a.Count) (ver extensiones.csv)" 'Quitar las que no se necesiten.' }
}
$ent = Leer-Json (Join-Path $Carpeta '_datos\entrevista.json')
if (Es-Si $ent.PidieronPegar) { Indicio 'Sospechoso' 'Entrevista' 'La persona recuerda una página que pidió pegar un comando' }
# Consultar filtraciones implica enviar el correo a un tercero: se hace a mano y se anota el resultado.
$fil = Preguntar '¿Se encontraron credenciales filtradas (Have I Been Pwned u otro servicio, consulta manual)? (s/n)' (-not $NoInteractivo)
if (Es-Si $fil) { Indicio 'Sospechoso' 'Credenciales filtradas' 'Consulta manual positiva' }
elseif (-not (Es-No $fil)) { [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = 8; Control = 'Credenciales filtradas'; Motivo = 'Consulta manual pendiente' }) }

Guardar-Csv 'indicios' $ind
$res = if ($ind.Nivel -contains 'Confirmado') { 'Confirmado' } elseif ($ind.Nivel -contains 'Sospechoso') { 'Sospechoso' } else { 'Sin evidencia' }
$nota = ''; if ($res -eq 'Sin evidencia' -and $script:NoVerificado.Count) { $nota = "con $($script:NoVerificado.Count) controles sin verificar" }
Guardar-Json (Join-Path $Carpeta '_datos\infostealer.json') ([pscustomobject]@{ Resultado = $res; Nota = $nota; Indicios = $ind.Count })
if ($res -eq 'Confirmado') { Nuevo-Hallazgo Critica 'Infostealer confirmado' (($ind | Where-Object Nivel -eq 'Confirmado').Detalle -join ' | ') 'Aislar el equipo, cambiar todas las claves desde otro equipo, cerrar sesiones abiertas y reinstalar Windows.' }
if ($res -eq 'Sospechoso') { Nuevo-Hallazgo Alta 'Indicios de infostealer' "$(@($ind | Where-Object Nivel -eq 'Sospechoso').Count) indicios (ver indicios.csv)" 'Revisar cada indicio. Si uno se confirma: aislar, cambiar claves desde otro equipo y cerrar sesiones.' }
Write-Host "  Resultado preliminar: $res $nota" -ForegroundColor Yellow
Terminar-Paso
