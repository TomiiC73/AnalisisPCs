# Funciones compartidas. Compatible con Windows PowerShell 5.1.
Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$script:Hallazgos = New-Object System.Collections.ArrayList
$script:NoVerificado = New-Object System.Collections.ArrayList
$script:Datos = New-Object System.Collections.ArrayList
$script:CacheFirma = @{}
$script:RaizProyecto = Split-Path $PSScriptRoot -Parent

$PatronComandoSospechoso = '(?i)\bmshta\b|(powershell|pwsh|cmd|msiexec|curl|bitsadmin|certutil|wscript|cscript|rundll32|regsvr32)(\.exe)?\b.*(https?:|\\\\\d|\s-e(nc|ncodedcommand|c)?\s|\bhidden\b|frombase64|downloadstring|invoke-expression|\biex\b)|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b.*\|\s*(iex|invoke-expression)'
# La descarga de este programa queda en el historial y no es sospechosa. El resto de la línea se revisa igual.
function Es-ComandoSospechoso([string]$Linea) { ($Linea -replace '(?i)https://github\.com/TomiiC73/AnalisisPCs/archive/refs/heads/main\.zip(?=[\s"'']|$)') -match $PatronComandoSospechoso }
$PatronPirateria = '(?i)(^|[^a-z])(crack(ed)?|keygen|kmspico|kmsauto|kms[ _-]?tools?|activador|re-?loader|autokms|aact|hwidgen)([^a-z]|$)'
$PatronRemoto = '(?i)anydesk|teamviewer|rustdesk|ultraviewer|screenconnect|connectwise|logmein|gotoassist|gotomypc|splashtop|ammyy|supremo|remoteutilities|remote utilities|radmin|tightvnc|ultravnc|realvnc|vncserver|winvnc|dwagent|dwservice|chrome ?remote ?desktop|remoting_host|chromoting|\batera|meshagent|mesh agent|netsupport|aeroadmin|parsec|zohoassist|zoho assist|hoptodesk|ngrok|cloudflared|action1|simplehelp|litemanager|anyviewer|iperius ?remote|rutserv|tailscale|zerotier'

# Texto de scripts que conviene mirar.
$PatronPowerShell = '(?i)-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}|frombase64string|downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|\biex\b|invoke-expression|net\.webclient|start-bitstransfer|\bmshta\b|bitsadmin|certutil.+(-urlcache|-decode)|regsvr32.+(/i:|http)|rundll32.+(javascript|http)|(add|set)-mppreference|-w(indowstyle)?\s+h(idden)?\b'
# Combinaciones que rara vez usa un programa legítimo: descargar y ejecutar, o código oculto.
$PatronPowerShellFuerte = '(?i)-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}|\bmshta(\.exe)?\s+["'']?https?:|(\biex\b|invoke-expression).*(downloadstring|frombase64string|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod|net\.webclient)|(downloadstring|frombase64string|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod|net\.webclient).*(\biex\b|invoke-expression)'

# config.json es opcional: lo que falte usa estos valores.
function Get-Config {
    $c = [ordered]@{ Empresa = ''; Pendrive = 'PS3'; DiasEventos = 60; DiasRetencionEvidencia = 30; HerramientasRemotasAutorizadas = @(); SistemasEmpresa = @() }
    $f = Join-Path $script:RaizProyecto 'config.json'
    if (Test-Path -LiteralPath $f) {
        $j = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($k in @($c.Keys)) { if ($j.$k) { $c[$k] = $j.$k } }
    }
    [pscustomobject]$c
}

# Unidad conectada cuyo nombre (etiqueta) es el pedido. Prefiere las extraíbles.
function Buscar-Pendrive([string]$Nombre) {
    if (-not $Nombre) { return }
    Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3' -ErrorAction SilentlyContinue | Where-Object { $_.VolumeName -eq $Nombre } | Sort-Object DriveType | Select-Object -First 1
}

# Los resultados van al pendrive; si no está conectado, a la carpeta del programa.
function Obtener-CarpetaResultados {
    $u = Buscar-Pendrive (Get-Config).Pendrive
    if ($u) { "$($u.DeviceID)\Resultados" } else { Join-Path $script:RaizProyecto 'Resultados' }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Iniciar-Paso([string]$Carpeta, [int]$Numero, [string]$Nombre) {
    if (-not (Test-Path (Join-Path $Carpeta 'revision.json'))) { throw "'$Carpeta' no es una revisión iniciada con Ejecutar-Auditoria.ps1." }
    $script:Carpeta = $Carpeta
    $script:Paso = $Numero
    $script:Dir = Join-Path $Carpeta ('{0:00}-{1}' -f $Numero, $Nombre)
    New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    # Total de controles del paso, para la barra. Los pasos con controles en bucle lo ajustan.
    $script:Hechos = 0
    $script:Total = @(Select-String -LiteralPath $MyInvocation.ScriptName -Pattern "(Intentar|Mostrar-Control) ['`"]" -AllMatches | ForEach-Object { $_.Matches }).Count
    $script:NombrePaso = $Nombre
    Write-Host ("`n=== Paso {0}: {1} ===" -f $Numero, $Nombre) -ForegroundColor Cyan
}

# Barra del paso: qué control se está haciendo.
function Mostrar-Control([string]$Control) {
    $script:Hechos++
    if ($script:Hechos -gt $script:Total) { $script:Total = $script:Hechos }
    $script:RelojControl = [Diagnostics.Stopwatch]::StartNew(); $script:UltimoAvance = -1000; $script:Leidos = 0
    Write-Progress -Id 2 -ParentId 1 -Activity 'Detalle' -Completed
    Write-Progress -Id 1 -ParentId 0 -Activity "Paso $($script:Paso): $($script:NombrePaso)" -Status "Control $($script:Hechos) de $($script:Total): $Control" -PercentComplete ([int](100 * ($script:Hechos - 1) / $script:Total))
}

# Barra de detalle, como mucho cuatro veces por segundo para no frenar el escaneo.
function Avance([string]$Estado, [string]$Actual = ' ', [double]$Porcentaje = -1) {
    if (-not $script:RelojControl) { return }
    $ms = $script:RelojControl.ElapsedMilliseconds
    if ($ms - $script:UltimoAvance -lt 250) { return }
    $script:UltimoAvance = $ms
    Write-Progress -Id 2 -ParentId 1 -Activity ('Trabajando hace {0:mm\:ss}' -f $script:RelojControl.Elapsed) -Status $Estado -CurrentOperation $Actual -PercentComplete ([int][math]::Min(100, $Porcentaje))
}

# Corre una consulta que puede demorar sin dar señales y muestra el tiempo transcurrido.
function Esperar-Trabajo([string]$Texto, [scriptblock]$Bloque, [int]$MaxSegundos = 600) {
    $j = Start-Job -ScriptBlock $Bloque
    try {
        while ("$($j.State)" -in 'NotStarted', 'Running') {
            if ($script:RelojControl.Elapsed.TotalSeconds -gt $MaxSegundos) { throw "Sin respuesta en $([int]($MaxSegundos / 60)) minutos" }
            Avance $Texto
            Start-Sleep -Milliseconds 300
        }
        Receive-Job $j -ErrorAction Stop
    } finally { Remove-Job $j -Force }
}

function Terminar-Paso {
    Write-Progress -Id 2 -ParentId 1 -Activity 'Detalle' -Completed
    Write-Progress -Id 1 -ParentId 0 -Activity 'Paso' -Completed
    $d = Join-Path $script:Carpeta '_datos'
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    $o = [pscustomobject]@{ Paso = $script:Paso; Hallazgos = @($script:Hallazgos); NoVerificado = @($script:NoVerificado); Datos = @($script:Datos) }
    ConvertTo-Json -InputObject $o -Depth 5 | Out-File (Join-Path $d ('paso{0:00}.json' -f $script:Paso)) -Encoding UTF8
    Write-Host ("Paso {0} listo: {1} hallazgos, {2} controles sin verificar." -f $script:Paso, $script:Hallazgos.Count, $script:NoVerificado.Count) -ForegroundColor Green
}

function Nuevo-Hallazgo {
    param([ValidateSet('Critica','Alta','Media','Baja','Info')][string]$Severidad, [string]$Titulo, [string]$Detalle, [string]$Accion)
    [void]$script:Hallazgos.Add([pscustomobject]@{ Paso = $script:Paso; Severidad = $Severidad; Titulo = $Titulo; Detalle = $Detalle; Accion = $Accion })
}

function Sin-Verificar([string]$Control, [string]$Motivo) { [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = $script:Paso; Control = $Control; Motivo = $Motivo }) }

# Dato para copiar a la planilla. Si falló alguno de los controles de los que depende, no se informa un valor engañoso.
function Dato([string]$Control, $Valor, [string[]]$Depende = @()) {
    if (@($script:NoVerificado | Where-Object { $_.Control -in $Depende }).Count) { $Valor = 'No se pudo verificar' }
    elseif ("$Valor".Trim() -eq '') { $Valor = 'Sin datos' }
    [void]$script:Datos.Add([pscustomobject]@{ Paso = $script:Paso; Control = $Control; Valor = "$Valor" })
}

# Une una lista sin repetidos y la corta si es larga.
function Resumir($Lista, [string]$Vacio = 'Ninguno', [int]$Max = 15) {
    $x = @($Lista | Where-Object { "$_".Trim() } | ForEach-Object { "$_" } | Sort-Object -Unique)
    if (-not $x.Count) { return $Vacio }
    (($x | Select-Object -First $Max) -join ', ') + $(if ($x.Count -gt $Max) { " y $($x.Count - $Max) más" })
}

# Al insertar una fecha en un texto, PowerShell usa el formato de EE. UU.; acá siempre dd/MM/yyyy.
function Fecha($d, [string]$Formato = 'dd/MM/yyyy HH:mm') { if ($d -is [datetime]) { $d.ToString($Formato, [Globalization.CultureInfo]::InvariantCulture) } else { "$d" } }

function Es-IpInterna([string]$Ip) { $Ip -match '^(-?$|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0$|::$|::1$|fe80:|f[cd][0-9a-f]{2}:|::ffff:(127|10|192\.168)\.)' }

# Lee un CSV de un paso anterior. Sin archivo o sin registros, no devuelve nada.
function Leer-Csv([string]$Relativo) {
    $f = Join-Path $script:Carpeta $Relativo
    if (Test-Path -LiteralPath $f) { Import-Csv -LiteralPath $f -Delimiter ';' -Encoding UTF8 }
}

# Ejecuta un control. Si falla queda como "no verificado": un error nunca se informa como "sin problemas".
function Intentar([string]$Control, [scriptblock]$Bloque) {
    Mostrar-Control $Control
    Write-Host "  [$($script:Hechos)/$($script:Total)] $Control... " -NoNewline
    try { & $Bloque; Write-Host ('listo ({0:0} s)' -f $script:RelojControl.Elapsed.TotalSeconds) -ForegroundColor DarkGray }
    catch {
        Write-Host 'sin verificar' -ForegroundColor Yellow
        [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = $script:Paso; Control = $Control; Motivo = $_.Exception.Message })
        Write-Warning "$Control : $($_.Exception.Message)"
    }
}

function Guardar-Csv([string]$Nombre, $Datos) {
    $f = Join-Path $script:Dir "$Nombre.csv"
    $filas = @($Datos | Where-Object { $null -ne $_ })
    if ($filas.Count) {
        $filas | ForEach-Object { $o = [ordered]@{}; foreach ($p in $_.PSObject.Properties) { $o[$p.Name] = $(if ($p.Value -is [datetime]) { Fecha $p.Value 'dd/MM/yyyy HH:mm:ss' } else { $p.Value }) }; [pscustomobject]$o } | Export-Csv $f -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    }
    else { 'Sin registros' | Out-File $f -Encoding UTF8 }
}

function Guardar-Json([string]$Ruta, $Datos) { ConvertTo-Json -InputObject $Datos -Depth 6 | Out-File $Ruta -Encoding UTF8 }

function Leer-Json([string]$Ruta) {
    if (Test-Path $Ruta) { Get-Content $Ruta -Raw -Encoding UTF8 | ConvertFrom-Json }
}

function Preguntar([string]$Texto, [bool]$Interactivo = $true) {
    if (-not $Interactivo) { return 'Sin responder' }
    $r = Read-Host "  $Texto"
    if ([string]::IsNullOrWhiteSpace($r)) { 'Sin responder' } else { $r.Trim() }
}

function Es-Si([string]$t) { $t -match '^(?i)s[ií]?$' }
function Es-No([string]$t) { $t -match '^(?i)no?$' }

# Oculta contraseñas y tokens antes de guardar una línea de comandos.
function Ocultar-Secretos([string]$t) {
    if (-not $t) { return $t }
    $t = $t -replace '(?i)((?:password|passwd|pwd|(?<!by)pass|clave|contrase.a|token|secret|api[_-]?key|private[_-]?key|mnemonic|seed)["'']?\s*[=: ]\s*)("[^"]*"|''[^'']*''|\S+)', '$1***'
    $t = $t -replace '(?i)(\s/(?:p|pass|rp):)\S+', '$1***'
    $t = $t -replace '(?i)(://[^/\s:@]+:)[^@\s]+@', '$1***@'
    $t = $t -replace '(?i)\b(0x)?[0-9a-f]{64}\b', '***'
    $t = $t -replace '(?i)(bearer\s+)\S+', '$1***'
    $t = $t -replace '(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)(?!/)\S+', '$1***'
    $t = $t -replace '(?i)(/user:\S+\s+)(?!/)\S+', '$1***'
    $t
}

function Obtener-RutaExe([string]$Cmd) {
    if (-not $Cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd.Trim())
    if ($c -match '^"([^"]+)"') { $r = $Matches[1] }
    elseif ($c -match '(?i)^(.+?\.(exe|dll|sys|com|scr|bat|cmd|vbs|js|ps1|hta))(\s|,|$)') { $r = $Matches[1] }
    else { $r = ($c -split '\s')[0] }
    $r = $r -replace '^\\\?\?\\', ''
    $r = $r -replace '(?i)^\\SystemRoot\\', "$env:SystemRoot\"
    $r = $r -replace '(?i)^system32\\', "$env:SystemRoot\System32\"
    if ($r -and $r -notmatch '[\\/]') { $g = Get-Command $r -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($g) { $r = $g.Path } }
    $r
}

# Archivos solo en la nube (OneDrive): leerlos forzaría su descarga.
function Es-SoloNube($Item) { (([int]$Item.Attributes) -band 0x401000) -ne 0 }

function Obtener-Firma([string]$Ruta) {
    if (-not $Ruta) { return [pscustomobject]@{ Estado = 'SinRuta'; Firmante = '' } }
    if ($script:CacheFirma.ContainsKey($Ruta)) { return $script:CacheFirma[$Ruta] }
    $r = [pscustomobject]@{ Estado = 'NoVerificable'; Firmante = '' }
    try {
        $i = Get-Item -LiteralPath $Ruta -Force -ErrorAction Stop
        if (Es-SoloNube $i) { $r.Estado = 'SoloEnNube' }
        else {
            $s = Get-AuthenticodeSignature -LiteralPath $Ruta -ErrorAction Stop
            $r.Estado = [string]$s.Status
            if ($s.SignerCertificate) { $r.Firmante = ($s.SignerCertificate.Subject -replace '^CN="?([^",]+).*$', '$1') }
        }
    } catch [System.Management.Automation.ItemNotFoundException] { $r.Estado = 'ArchivoInexistente' } catch { }
    $script:CacheFirma[$Ruta] = $r
    $r
}

function Firma-Mala([string]$Estado) { $Estado -in 'NotSigned', 'HashMismatch', 'NotTrusted', 'UnknownError' }
function En-CarpetaEscribible([string]$Ruta) { $Ruta -match '(?i)\\Users\\|\\ProgramData\\|\\Temp\\|\\Recycle|\\PerfLogs\\' }

function Obtener-Hash([string]$Ruta) {
    try {
        if (Es-SoloNube (Get-Item -LiteralPath $Ruta -Force -ErrorAction Stop)) { return 'SoloEnNube' }
        (Get-FileHash -LiteralPath $Ruta -Algorithm SHA256 -ErrorAction Stop).Hash
    } catch { '' }
}

# Perfiles reales. Se recorren todos porque, al elevar con otra cuenta, HKCU es la del técnico y no la del usuario.
function Obtener-Perfiles {
    foreach ($p in Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.SID -match '^S-1-(5-21|12-1)-' }) {
        $n = $p.SID
        try { $n = (New-Object Security.Principal.SecurityIdentifier $p.SID).Translate([Security.Principal.NTAccount]).Value } catch { }
        [pscustomobject]@{
            Usuario = $n; SID = $p.SID; Ruta = $p.LocalPath; UltimoUso = $p.LastUseTime; Cargado = [bool]$p.Loaded
            Registro = "Registry::HKEY_USERS\$($p.SID)"
        }
    }
}

function Obtener-UsuarioActivo {
    $u = (Get-CimInstance Win32_ComputerSystem).UserName
    if (-not $u) {
        $e = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Select-Object -First 1
        if ($e) { $o = Invoke-CimMethod -InputObject $e -MethodName GetOwner; $u = "$($o.Domain)\$($o.User)" }
    }
    $u
}

function Obtener-Administradores {
    # ADSI evita el error de Get-LocalGroupMember cuando hay cuentas huérfanas o de Entra ID.
    $nombre = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    Obtener-MiembrosGrupo $nombre
}

function Obtener-MiembrosGrupo([string]$Nombre) {
    $g = [ADSI]"WinNT://$env:COMPUTERNAME/$Nombre,group"
    foreach ($m in @($g.psbase.Invoke('Members'))) {
        $ruta = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
        $sid = ''
        try { $sid = (New-Object Security.Principal.SecurityIdentifier ($m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)), 0).Value } catch { }
        [pscustomobject]@{ Grupo = $Nombre; Miembro = ($ruta -replace '^WinNT://', '' -replace '/', '\'); SID = $sid }
    }
}

function Contar-Evento { $script:Leidos++; if ($script:Leidos % 20 -eq 0) { Avance "$($script:Leidos) eventos leídos" } }

function Leer-Eventos([hashtable]$Filtro, [int]$Max = 0) {
    $a = @{ FilterHashtable = $Filtro; ErrorAction = 'Stop' }
    if ($Max) { $a.MaxEvents = $Max }
    try { Get-WinEvent @a | ForEach-Object { Contar-Evento; $_ } }
    catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } }
}

function Prop-Evento($Evento, [int]$n) { if ($Evento.Properties.Count -gt $n) { "$($Evento.Properties[$n].Value)" } else { '' } }

function Datos-Evento($Evento) {
    $h = @{}
    $x = [xml]$Evento.ToXml()
    foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = $d.'#text' } }
    $h
}

function Obtener-Programas {
    $claves = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $claves += Obtener-Perfiles | Where-Object Cargado | ForEach-Object { "$($_.Registro)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" }
    foreach ($c in $claves) {
        Get-ItemProperty $c -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 } | ForEach-Object {
            [pscustomobject]@{ Nombre = $_.DisplayName; Version = $_.DisplayVersion; Fabricante = $_.Publisher; Instalado = $_.InstallDate; Ubicacion = $_.InstallLocation; Ambito = $(if ($c -like 'HKLM*') { 'Equipo' } else { 'Usuario' }) }
        }
    }
}
