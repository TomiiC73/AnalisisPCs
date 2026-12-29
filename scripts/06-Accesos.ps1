# Paso 6: quién puede entrar, a dónde sale y a qué sistemas accede.
param([Parameter(Mandatory)][string]$Carpeta, [int]$Dias = 60, [switch]$NoInteractivo)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 6 'Accesos'
$cfg = Get-Config; $int = -not $NoInteractivo; $desde = (Get-Date).AddDays(-$Dias)
$perfiles = @(Intentar 'Perfiles' { Obtener-Perfiles })
$script:Total += $perfiles.Count + @($perfiles | Where-Object Cargado).Count - 2 # dos controles por perfil
$noCargados = @($perfiles | Where-Object { -not $_.Cargado })
if ($noCargados) { [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = 6; Control = 'Registro de otros usuarios (RDP, PuTTY, Win+R, inicio)'; Motivo = "Sin sesión iniciada: $($noCargados.Usuario -join ', ')" }) }

Intentar 'Configuración de Escritorio remoto' {
    $b = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $t = Get-ItemProperty $b -ErrorAction Stop; $w = Get-ItemProperty "$b\WinStations\RDP-Tcp" -ErrorAction Stop
    $pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue
    $deny = if ($null -ne $pol.fDenyTSConnections) { $pol.fDenyTSConnections } else { $t.fDenyTSConnections }
    $nla = if ($null -ne $pol.UserAuthentication) { $pol.UserAuthentication } else { $w.UserAuthentication }
    $g = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-555').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $m = @(Obtener-MiembrosGrupo $g)
    Guardar-Csv 'rdp' ([pscustomobject]@{ Habilitado = ($deny -eq 0); NLA = ($nla -eq 1); Puerto = $w.PortNumber; UsuariosPermitidos = ($m.Miembro -join ', '); AsistenciaRemota = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -ErrorAction SilentlyContinue).fAllowToGetHelp })
    if ($deny -eq 0) {
        Nuevo-Hallazgo Media 'Escritorio remoto habilitado' "Puerto $($w.PortNumber); permitidos: administradores y $($m.Miembro -join ', ')" 'Desactivarlo si no se usa; si se usa, permitirlo solo por VPN.'
        if ($nla -ne 1) { Nuevo-Hallazgo Alta 'Escritorio remoto sin autenticación de red (NLA)' $env:COMPUTERNAME 'Exigir NLA.' }
    }
}
$tools = @(Intentar 'Herramientas de acceso remoto' {
    Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { "$($_.Name) $($_.ExecutablePath)" -match $PatronRemoto } | ForEach-Object { [pscustomobject]@{ Herramienta = $_.Name; Visto = 'Proceso activo'; Detalle = $_.ExecutablePath } }
    Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $PatronRemoto } | ForEach-Object { [pscustomobject]@{ Herramienta = $_.DisplayName; Visto = "Servicio $($_.State)/$($_.StartMode)"; Detalle = Ocultar-Secretos $_.PathName } }
    Obtener-Programas | Where-Object { $_.Nombre -match $PatronRemoto } | ForEach-Object { [pscustomobject]@{ Herramienta = $_.Nombre; Visto = 'Instalado'; Detalle = $_.Version } }
})
$aut = @($cfg.HerramientasRemotasAutorizadas | Where-Object { $_ })
foreach ($t in $tools) {
    $ok = $false; foreach ($a in $aut) { if ("$($t.Herramienta) $($t.Detalle)" -match [regex]::Escape($a)) { $ok = $true } }
    $t | Add-Member Autorizada $ok
}
Guardar-Csv 'herramientas-remotas' $tools
$n = @($tools | Where-Object { -not $_.Autorizada })
if ($n) { Nuevo-Hallazgo Alta 'Acceso remoto no autorizado o sin confirmar' (($n.Herramienta | Sort-Object -Unique) -join ', ') 'Confirmar quién lo instaló; desinstalar lo no autorizado y cambiar las claves.' }

Intentar 'Conexiones entrantes de AnyDesk y TeamViewer' {
    $r = @()
    $rutas = @("$env:ProgramData\AnyDesk\connection_trace.txt") + @($perfiles | ForEach-Object { "$($_.Ruta)\AppData\Roaming\AnyDesk\connection_trace.txt" })
    $rutas += "$env:ProgramFiles\TeamViewer\Connections_incoming.txt", "${env:ProgramFiles(x86)}\TeamViewer\Connections_incoming.txt"
    foreach ($f in $rutas) { if (Test-Path -LiteralPath $f) { $r += Get-Content -LiteralPath $f | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Archivo = $f; Registro = ($_ -replace '\s+', ' ') } } } }
    Guardar-Csv 'conexiones-entrantes-herramientas' $r
    if ($r) { Nuevo-Hallazgo Media 'Hubo conexiones remotas entrantes' "$($r.Count) registros" 'Validar con el usuario cada identificador y fecha.' }
}
Intentar 'Conexiones RDP entrantes' {
    $e = @(Leer-Eventos @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 25; StartTime = $desde } | ForEach-Object {
        $x = ([xml]$_.ToXml()).Event.UserData.EventXML
        [pscustomobject]@{ Fecha = $_.TimeCreated; Evento = $_.Id; Usuario = $x.User; Origen = $x.Address } } | Where-Object { $_.Origen -and $_.Origen -notmatch '^(LOCAL|::1|127\.)' })
    Guardar-Csv 'rdp-entrantes' $e
    if ($e) { Nuevo-Hallazgo Alta 'Sesiones de Escritorio remoto entrantes' (($e | ForEach-Object { "$($_.Usuario) desde $($_.Origen)" } | Sort-Object -Unique) -join ', ') 'Confirmar que cada origen esté autorizado.' }
}

$sal = @(Intentar 'Destinos de salida (RDP, SSH, VPN, unidades de red)' {
    foreach ($p in $perfiles) {
        $n = $p.Usuario
        if ($p.Cargado) {
            Get-ChildItem "$($p.Registro)\Software\Microsoft\Terminal Server Client\Servers" -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Usuario = $n; Tipo = 'RDP'; Destino = $_.PSChildName; Cuenta = $_.GetValue('UsernameHint') } }
            Get-ChildItem "$($p.Registro)\Software\SimonTatham\PuTTY\Sessions" -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Usuario = $n; Tipo = 'SSH (PuTTY)'; Destino = $_.GetValue('HostName'); Cuenta = $_.GetValue('UserName') } }
            Get-ChildItem "$($p.Registro)\Software\Martin Prikryl\WinSCP 2\Sessions" -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Usuario = $n; Tipo = 'WinSCP'; Destino = $_.GetValue('HostName'); Cuenta = $_.GetValue('UserName') }
                if ($_.GetValue('Password')) { Nuevo-Hallazgo Alta 'Contraseña guardada en WinSCP' "$n -> $($_.GetValue('HostName'))" 'Quitar la clave guardada, cambiarla y usar llaves SSH con frase.' } }
            Get-ChildItem "$($p.Registro)\Network" -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Usuario = $n; Tipo = 'Unidad de red'; Destino = $_.GetValue('RemotePath'); Cuenta = $_.GetValue('UserName') } }
        }
        $ssh = "$($p.Ruta)\.ssh"
        if (Test-Path -LiteralPath "$ssh\known_hosts") { Get-Content -LiteralPath "$ssh\known_hosts" | Where-Object { $_ -and $_ -notmatch '^#' } | ForEach-Object { ($_ -split '\s')[0] } | Sort-Object -Unique | ForEach-Object { [pscustomobject]@{ Usuario = $n; Tipo = 'SSH (known_hosts)'; Destino = $_; Cuenta = '' } } }
        if (Test-Path -LiteralPath $ssh) { Get-ChildItem -LiteralPath $ssh -File -Filter 'id_*' -ErrorAction SilentlyContinue | Where-Object Extension -ne '.pub' | ForEach-Object { [pscustomobject]@{ Usuario = $n; Tipo = 'Llave SSH privada (solo nombre)'; Destino = $_.Name; Cuenta = '' } } }
        $pbk = "$($p.Ruta)\AppData\Roaming\Microsoft\Network\Connections\Pbk\rasphone.pbk"
        if (Test-Path -LiteralPath $pbk) { $s = ''; Get-Content -LiteralPath $pbk | ForEach-Object { if ($_ -match '^\[(.+)\]') { $s = $Matches[1] } elseif ($_ -match '^PhoneNumber=(.+)') { [pscustomobject]@{ Usuario = $n; Tipo = "VPN Windows ($s)"; Destino = $Matches[1]; Cuenta = '' } } } }
    }
    Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Usuario = 'Todos'; Tipo = "VPN Windows ($($_.Name))"; Destino = $_.ServerAddress; Cuenta = '' } }
    Obtener-Programas | Where-Object { $_.Nombre -match '(?i)vpn|wireguard|zerotier|tailscale|anyconnect|cisco secure client|globalprotect|forticlient|hamachi' } | ForEach-Object { [pscustomobject]@{ Usuario = ''; Tipo = 'Cliente VPN instalado'; Destino = "$($_.Nombre) $($_.Version)"; Cuenta = '' } }
})
Guardar-Csv 'destinos-salida' $sal
if ($sal) { Nuevo-Hallazgo Info 'Destinos remotos configurados' "$($sal.Count) (ver destinos-salida.csv)" 'Validar con el usuario cuáles corresponden a su trabajo.' }

Intentar 'Servidor SSH y carpetas compartidas' {
    $s = Get-Service sshd -ErrorAction SilentlyContinue
    if ($s -and "$($s.Status)" -eq 'Running') { Nuevo-Hallazgo Alta 'Servidor SSH activo' 'sshd' 'Detenerlo si no está justificado.' }
    $c = @(Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special } | ForEach-Object { $n = $_; Get-SmbShareAccess $n.Name | ForEach-Object { [pscustomobject]@{ Recurso = $n.Name; Ruta = $n.Path; Cuenta = $_.AccountName; Permiso = $_.AccessRight } } })
    Guardar-Csv 'carpetas-compartidas' $c
    if ($c) { Nuevo-Hallazgo Media 'Carpetas compartidas desde el equipo' (($c.Recurso | Sort-Object -Unique) -join ', ') 'Quitar las que no se usen y limitar los permisos.' }
}

# Sistemas detectados: se lee el nombre de la cuenta configurada, nunca claves, correos ni historial.
$det = New-Object System.Collections.ArrayList
function Sistema($Tipo, $Nombre, $Cuenta, $Usuario) { if ($Nombre) { [void]$det.Add([pscustomobject]@{ Tipo = $Tipo; Sistema = "$Nombre"; Cuenta = "$Cuenta"; Usuario = $Usuario }) } }
foreach ($p in $perfiles) {
    $u = $p.Usuario
    if ($p.Cargado) {
        Intentar "Cuentas de Outlook, Office y OneDrive de $u" {
            $of = "$($p.Registro)\Software\Microsoft\Office\16.0"
            foreach ($k in Get-ChildItem "$of\Outlook\Profiles\*\9375CFF0413111d3B88A00104B2A6676" -ErrorAction SilentlyContinue) {
                $v = $k.GetValue('Account Name'); if ($v -and $v -isnot [string]) { $v = [Text.Encoding]::Unicode.GetString([byte[]]$v).Trim([char]0) }
                if ($v -match '@') { Sistema 'Correo' 'Correo (Outlook)' $v $u }
            }
            foreach ($k in Get-ChildItem "$of\Common\Identity\Identities" -ErrorAction SilentlyContinue) { $v = $k.GetValue('EmailAddress'); if ($v) { Sistema 'Nube' 'Microsoft 365 / Office' $v $u } }
            foreach ($k in Get-ChildItem "$($p.Registro)\Software\Microsoft\OneDrive\Accounts" -ErrorAction SilentlyContinue) { $v = $k.GetValue('UserEmail'); if ($v) { Sistema 'Nube' "OneDrive ($($k.PSChildName))" $v $u } }
        }
    }
    Intentar "Cuentas de navegador de $u" {
        $nav = @{ Chrome = 'Google\Chrome'; Edge = 'Microsoft\Edge'; Brave = 'BraveSoftware\Brave-Browser' }
        foreach ($n in $nav.Keys) {
            $f = "$($p.Ruta)\AppData\Local\$($nav[$n])\User Data\Local State"
            if (Test-Path -LiteralPath $f) { foreach ($m in [regex]::Matches((Get-Content -LiteralPath $f -Raw -Encoding UTF8 -ErrorAction Stop), '"user_name"\s*:\s*"([^"]+@[^"]+)"')) { Sistema 'Nube' "Cuenta sincronizada en $n" $m.Groups[1].Value $u } }
        }
    }
}
Intentar 'Bases de datos (ODBC) y programas de gestión' {
    $dsn = @([pscustomobject]@{ U = 'Todos'; R = 'HKLM:\SOFTWARE\ODBC\ODBC.INI' }, [pscustomobject]@{ U = 'Todos'; R = 'HKLM:\SOFTWARE\WOW6432Node\ODBC\ODBC.INI' })
    $dsn += $perfiles | Where-Object Cargado | ForEach-Object { [pscustomobject]@{ U = $_.Usuario; R = "$($_.Registro)\Software\ODBC\ODBC.INI" } }
    foreach ($d in $dsn) { foreach ($k in Get-ChildItem $d.R -ErrorAction SilentlyContinue) { $srv = $k.GetValue('Server'); if ($srv) { Sistema 'Base de datos' "$($k.PSChildName) en $srv" $k.GetValue('LastUser') $d.U } } }
    foreach ($g in Obtener-Programas | Where-Object { $_.Nombre -match '(?i)\bSAP\b|tango|bejerman|odoo|dynamics|\bERP\b|\bCRM\b|softland|contpaq|sql server management|dbeaver|slack|\bteams\b|zoom|dropbox|google drive|filezilla' }) { Sistema 'Programa' $g.Nombre '' '' }
}
foreach ($x in $sal | Where-Object { $_.Tipo -match '^(RDP|SSH \(PuTTY\)|WinSCP|Unidad de red|VPN)' }) { Sistema $(if ($x.Tipo -like 'VPN*') { 'VPN' } else { 'Remoto' }) "$($x.Tipo): $($x.Destino)" $x.Cuenta $x.Usuario }
$det = @($det | Sort-Object Sistema, Cuenta, Usuario -Unique)
Guardar-Csv 'sistemas-detectados' $det

$persona = (Leer-Json (Join-Path $Carpeta 'revision.json')).Persona
if ($int) {
    Write-Host "  Sistemas detectados: $($det.Count). Lo que se usa solo por web no se detecta. Nunca anote contraseñas." -ForegroundColor Yellow
    $det | Format-Table Tipo, Sistema, Cuenta -AutoSize | Out-Host
}
$manual = @($cfg.SistemasEmpresa)
if ($int) { $manual += (Read-Host '  Sistemas web u otros que falten, separados por coma (Enter = ninguno)') -split ',' }
$filas = @($det) + @($manual | Where-Object { "$_".Trim() } | ForEach-Object { [pscustomobject]@{ Tipo = 'Manual'; Sistema = "$_".Trim(); Cuenta = ''; Usuario = '' } })
$matriz = @(foreach ($f in $filas) {
    $cta = $f.Cuenta
    if ($f.Tipo -eq 'Manual') { $cta = Preguntar "$($f.Sistema) - cuenta que usa (NO si no accede)" $int; if (Es-No $cta) { continue } }
    $mfa = 'Sin responder'; $adm = 'Sin responder'
    if ($f.Tipo -in 'Manual', 'Correo', 'Nube', 'VPN') {
        $mfa = Preguntar "$($f.Sistema) $cta - ¿tiene MFA? (s/n, Enter = no sabe)" $int
        if (Es-No $mfa) { $adm = Preguntar "$($f.Sistema) - ¿es administrador ahí? (s/n)" $int }
    }
    [pscustomobject]@{ Persona = $persona; Usuario = $f.Usuario; Sistema = $f.Sistema; Cuenta = $cta; MFA = $mfa; Administrador = $adm; Origen = $(if ($f.Tipo -eq 'Manual') { 'Informado' } else { 'Detectado' }); Validado = 'Pendiente' }
    if (Es-No $mfa) { Nuevo-Hallazgo $(if (Es-Si $adm) { 'Critica' } else { 'Alta' }) 'Cuenta o sistema sin MFA' "$($f.Sistema) ($cta)" 'Activar MFA, empezando por correo, VPN y cuentas administradoras.' }
})
$sinMfa = @($matriz | Where-Object { $_.MFA -eq 'Sin responder' })
if ($sinMfa) { [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = 6; Control = 'MFA de los sistemas'; Motivo = "Sin confirmar en $($sinMfa.Count) sistemas (ver matriz-accesos.csv)" }) }
Guardar-Csv 'matriz-accesos' $matriz
Terminar-Paso
