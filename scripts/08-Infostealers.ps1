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
        if ($x.Amenaza -match '(?i)stealer|^PWS:|TrojanSpy|Lumma|RedLine|Vidar|Raccoon|StealC|Rhadamanthys|AgentTesla|FormBook|AsyncRAT|Amatera|Acreed') { Indicio 'Confirmado' 'Detección de infostealer' "$(Fecha $x.Fecha) $($x.Amenaza)" }
        else { Indicio 'Sospechoso' 'Detección de malware' "$(Fecha $x.Fecha) $($x.Amenaza)" }
    }
}
Intentar 'Comandos pegados (Win+R e historial de PowerShell)' {
    $c = @(foreach ($p in $perfiles) {
        if ($p.Cargado) {
            $k = Get-Item "$($p.Registro)\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" -ErrorAction SilentlyContinue
            if ($k) { foreach ($n in $k.GetValueNames() | Where-Object { $_ -match '^[a-z]$' }) { $v = "$($k.GetValue($n))" -replace '\\1$', ''; if ($v -match $PatronComandoSospechoso) { [pscustomobject]@{ Usuario = $p.Usuario; Origen = 'Win+R'; Comando = Ocultar-Secretos $v } } } }
        }
        if ($p.Cargado) {
            # Barra de direcciones del Explorador: solo lo sospechoso, no las carpetas visitadas.
            $k = Get-Item "$($p.Registro)\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths" -ErrorAction SilentlyContinue
            if ($k) { foreach ($n in $k.GetValueNames()) { $v = "$($k.GetValue($n))"; if ($v -match $PatronComandoSospechoso) { [pscustomobject]@{ Usuario = $p.Usuario; Origen = 'Barra del Explorador'; Comando = Ocultar-Secretos $v } } } }
        }
        $h = "$($p.Ruta)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        if (Test-Path -LiteralPath $h) { Get-Content -LiteralPath $h | Where-Object { $_ -match $PatronComandoSospechoso } | ForEach-Object { [pscustomobject]@{ Usuario = $p.Usuario; Origen = 'PowerShell'; Comando = Ocultar-Secretos $_ } } }
    })
    Guardar-Csv 'comandos-sospechosos' $c
    foreach ($x in $c) { Indicio 'Sospechoso' "Comando pegado ($($x.Origen))" "$($x.Usuario): $($x.Comando)" }
}

Intentar 'Scripts de PowerShell ejecutados (evento 4104)' {
    # Se excluyen esta auditoría (por nombre de script y por hora de inicio) y los módulos instalados con Windows y los programas.
    $hasta = [datetime]::ParseExact((Leer-Json (Join-Path $Carpeta 'revision.json')).Fecha, 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    $vistos = @{}
    $e = @(Leer-Eventos @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $desde; EndTime = $hasta } | ForEach-Object {
        $t = Prop-Evento $_ 2; $r = Prop-Evento $_ 4
        if ($t -match $PatronPowerShell -and $r -notmatch '(?i)^[a-z]:\\(Windows|Program Files( \(x86\))?)\\|\\(Ejecutar-Auditoria|Auditoria-PC|Comun|\d\d-\w+)\.ps1$') {
            $corto = ($t -replace '\s+', ' ').Trim(); if ($corto.Length -gt 500) { $corto = $corto.Substring(0, 500) }
            if (-not $vistos["$r|$corto"]) {
                $vistos["$r|$corto"] = $true
                [pscustomobject]@{ Nivel = $(if ($t -match $PatronPowerShellFuerte) { 'Sospechoso' } else { 'Revisar' }); Fecha = $_.TimeCreated; Script = $r; Texto = Ocultar-Secretos $corto }
            }
        }
    })
    Guardar-Csv 'powershell-ejecutado' $e
    foreach ($x in $e | Where-Object Nivel -eq 'Sospechoso') { Indicio 'Sospechoso' 'PowerShell que descarga o esconde código' "$(Fecha $x.Fecha) $($x.Script) $($x.Texto)" }
    $n = @($e | Where-Object Nivel -eq 'Revisar').Count
    if ($n) { Indicio 'Revisar' 'Scripts de PowerShell para mirar' "$n (ver powershell-ejecutado.csv)" }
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
$i = 0
$pers = @(foreach ($x in $pers) {
    $i++; Avance "Elemento de inicio $i de $($pers.Count)" $x.Nombre (100 * $i / $pers.Count)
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
Intentar 'Servidores DNS' {
    $conocidos = '8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15'
    $d = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' -ErrorAction Stop | ForEach-Object {
        foreach ($t in @('NameServer', 'Fijado a mano'), @('DhcpNameServer', 'Asignado por la red')) { foreach ($ip in "$($_.GetValue($t[0]))" -split '[,\s]+' | Where-Object { $_ }) { [pscustomobject]@{ Servidor = $ip; Origen = $t[1]; Adaptador = $_.PSChildName } } } } | Sort-Object Servidor, Origen -Unique)
    Guardar-Csv 'dns' $d
    foreach ($x in $d | Where-Object { $_.Origen -eq 'Fijado a mano' -and -not (Es-IpInterna $_.Servidor) -and $_.Servidor -notin $conocidos }) { Indicio 'Revisar' 'DNS poco común fijado a mano' $x.Servidor }
}
Intentar 'Certificados raíz agregados' {
    # Un certificado raíz ajeno permite interceptar páginas seguras. Los de AuthRoot los distribuye Microsoft.
    $raiz = 'SOFTWARE\Microsoft\SystemCertificates\Root\Certificates'
    $propios = @(Get-ChildItem "HKLM:\$raiz" -ErrorAction Stop | ForEach-Object PSChildName)
    $todos = @{}; Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop | ForEach-Object { $todos[$_.Thumbprint] = $_ }
    $c = @(foreach ($h in $propios) { $x = $todos[$h]; if ($x -and $x.Subject -notmatch '(?i)microsoft|verisign|thawte|symantec') { [pscustomobject]@{ Lugar = 'Equipo'; Nombre = $x.Subject; Vence = $x.NotAfter; ClavePrivada = $x.HasPrivateKey; Huella = $h } } })
    $c += @(foreach ($p in $perfiles | Where-Object Cargado) {
        foreach ($k in Get-ChildItem "$($p.Registro)\$raiz" -ErrorAction SilentlyContinue | Where-Object { -not $todos[$_.PSChildName] }) {
            $nom = ''; $vence = ''
            try {
                # El valor Blob es una lista de propiedades (tipo, reservado, largo, datos); la 32 es el certificado.
                [byte[]]$b = $k.GetValue('Blob'); $i = 0
                while ($i + 12 -le $b.Length) {
                    $tipo = [BitConverter]::ToInt32($b, $i); $largo = [BitConverter]::ToInt32($b, $i + 8); $i += 12
                    if ($tipo -eq 32) { [byte[]]$dat = $b[$i..($i + $largo - 1)]; $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, $dat); $nom = $x.Subject; $vence = $x.NotAfter; break }
                    $i += $largo
                }
            } catch { }
            [pscustomobject]@{ Lugar = $p.Usuario; Nombre = $nom; Vence = $vence; ClavePrivada = ''; Huella = $k.PSChildName }
        }
    })
    Guardar-Csv 'certificados-raiz' $c
    foreach ($x in $c) { Indicio 'Revisar' 'Certificado raíz agregado' "$($x.Lugar): $($x.Nombre) $($x.Huella)" }
}
$ext = @(Intentar 'Extensiones de navegador' {
    $nav = @{ Chrome = 'Local\Google\Chrome\User Data\*'; Edge = 'Local\Microsoft\Edge\User Data\*'; Brave = 'Local\BraveSoftware\Brave-Browser\User Data\*'; Vivaldi = 'Local\Vivaldi\User Data\*'; Opera = 'Roaming\Opera Software\Opera*' }
    foreach ($p in $perfiles) {
        foreach ($n in $nav.Keys) {
            $d = "$($p.Ruta)\AppData\$($nav[$n])"
            Get-ChildItem "$d\Extensions\*\*\manifest.json", "$d\Default\Extensions\*\*\manifest.json" -ErrorAction SilentlyContinue | ForEach-Object {
                $j = $null; try { $j = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
                $nom = "$($j.name)"
                if ($nom -match '^__MSG_(.+)__$') { # el nombre está en el archivo del idioma
                    $clave = $Matches[1]
                    try { $t = Get-Content -LiteralPath "$($_.DirectoryName)\_locales\$($j.default_locale)\messages.json" -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json; if ($t.$clave.message) { $nom = $t.$clave.message } } catch { }
                }
                $perm = (@($j.permissions) + @($j.host_permissions) | Where-Object { $_ -is [string] }) -join ', '
                [pscustomobject]@{ Usuario = $p.Usuario; Navegador = $n; Id = $_.Directory.Parent.Name; Nombre = $nom; Version = $j.version; AccesoAmplio = ($perm -match '<all_urls>|\*://\*/|cookies|webRequest|debugger'); Permisos = $perm }
            }
        }
        Get-ChildItem "$($p.Ruta)\AppData\Roaming\Mozilla\Firefox\Profiles\*\extensions.json" -ErrorAction SilentlyContinue | ForEach-Object {
            $j = $null; try { $j = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
            foreach ($a in $j.addons | Where-Object { $_.type -eq 'extension' -and $_.location -eq 'app-profile' }) {
                $perm = (@($a.userPermissions.permissions) + @($a.userPermissions.origins) | Where-Object { $_ }) -join ', '
                [pscustomobject]@{ Usuario = $p.Usuario; Navegador = 'Firefox'; Id = $a.id; Nombre = $a.defaultLocale.name; Version = $a.version; AccesoAmplio = ($perm -match '<all_urls>|\*://\*/|cookies|webRequest|debugger'); Permisos = $perm }
            }
        }
    }
})
Guardar-Csv 'extensiones' $ext
$a = @($ext | Where-Object AccesoAmplio); if ($a) { Nuevo-Hallazgo Baja 'Extensiones de navegador con acceso amplio' "$($a.Count) (ver extensiones.csv)" 'Quitar las que no se necesiten.' }
Intentar 'Billeteras de criptomonedas' {
    # Solo se comprueba que existan: son lo primero que busca un infostealer.
    $ids = 'nkbihfbeogaeaoehlefnkodbefgpgknn', 'ejbalbakoplchlghecdalmeeeajnimhm', 'bfnaelmomeimhlpmgjnjophhpkkoljpa', 'hnfanknocfeofbddgcijnmhnfnkdnaad', 'egjidjbpglichdcondbcbdnbeeppgdph', 'fhbohimaelbohpjbbldcngcnapndodjp'
    $b = @($ext | Where-Object { $_.Id -in $ids -or $_.Nombre -match '(?i)metamask|phantom|\bwallet\b|tronlink|keplr|\brabby\b' } | ForEach-Object { [pscustomobject]@{ Usuario = $_.Usuario; Billetera = "$($_.Nombre) ($($_.Navegador))" } })
    foreach ($p in $perfiles) { foreach ($n in 'Exodus', 'Electrum', 'atomic', 'Ledger Live', 'Bitcoin', 'Ethereum', 'Guarda', '@trezor') { if (Test-Path -LiteralPath "$($p.Ruta)\AppData\Roaming\$n") { $b += [pscustomobject]@{ Usuario = $p.Usuario; Billetera = "$n (programa)" } } } }
    Guardar-Csv 'billeteras' $b
    if ($b) { Nuevo-Hallazgo Media 'Billetera de criptomonedas en el equipo' (Resumir ($b | ForEach-Object { "$($_.Usuario): $($_.Billetera)" })) 'Sacarla del equipo de trabajo. Si hay indicios de infostealer, mover los fondos a una billetera nueva.' }
}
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

$det = @(Leer-Csv '08-Infostealers\detecciones.csv'); $cmd = @(Leer-Csv '08-Infostealers\comandos-sospechosos.csv'); $sf = @(Leer-Csv '08-Infostealers\ejecutables-sin-firma-recientes.csv')
$otros = @($cmd | Where-Object Origen -eq 'PowerShell').Count
Dato 'Detecciones previas del antivirus' "$($det.Count): $(Resumir $det.Amenaza)" 'Detecciones de Defender'
Dato 'Comandos pegados en Ejecutar (Win + R)' "$($cmd.Count - $otros) sospechosos" 'Comandos pegados (Win+R e historial de PowerShell)'
Dato 'Comandos pegados en PowerShell' "$otros sospechosos" 'Comandos pegados (Win+R e historial de PowerShell)'
Dato 'Persistencia' "$($pers.Count) elementos de inicio, $(@($pers | Where-Object Revisar).Count) para revisar" 'Persistencia: claves de inicio y carpetas Inicio', 'Persistencia: tareas programadas'
Dato 'Ejecutables sin firma' "$($sf.Count) recientes" 'Ejecutables sin firma recientes'
Dato 'Extensiones del navegador' "$($ext.Count), $($a.Count) con acceso amplio" 'Extensiones de navegador'
Dato 'Credenciales filtradas' $(if (Es-Si $fil) { 'Sí' } elseif (Es-No $fil) { 'No' } else { 'Completar a mano' })
Dato 'Resultado' ("$res $nota".Trim())
Terminar-Paso
