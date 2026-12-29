# Paso 5: programas, archivos riesgosos, antivirus y actualizaciones.
param([Parameter(Mandatory)][string]$Carpeta, [switch]$SinInternet)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 5 'Programas'

$prog = @(Intentar 'Programas instalados' { Obtener-Programas | Sort-Object Nombre, Version -Unique })
Guardar-Csv 'programas' $prog
foreach ($p in $prog) {
    if ($p.Nombre -match $PatronPirateria) { Nuevo-Hallazgo Critica 'Software pirata o activador' $p.Nombre 'Desinstalar, analizar el equipo y adquirir la licencia.' }
    if ($p.Nombre -match '(?i)adobe flash|java\(tm\) [67]|java [67] |silverlight|internet explorer|python 2\.|microsoft office.*(2007|2010|2013|2016|2019)') { Nuevo-Hallazgo Media 'Programa sin soporte del fabricante' "$($p.Nombre) $($p.Version)" 'Actualizar o desinstalar.' }
    if ($p.Nombre -match '(?i)torrent|popcorn time') { Nuevo-Hallazgo Media 'Programa de intercambio P2P' $p.Nombre 'Desinstalar si no hay una necesidad laboral.' }
}
if ($SinInternet) { [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = 5; Control = 'Programas y Windows desactualizados'; Motivo = 'Se usó -SinInternet' }) }
else {
    Intentar 'Programas desactualizados (winget)' {
        if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw 'winget no está disponible para esta cuenta' }
        $sal = Join-Path $script:Dir 'programas-desactualizados.txt'
        $p = Start-Process winget.exe -ArgumentList 'upgrade --include-unknown --accept-source-agreements --disable-interactivity' -RedirectStandardOutput $sal -NoNewWindow -PassThru
        $null = $p.Handle
        while (-not $p.WaitForExit(300)) {
            Avance 'Consultando versiones nuevas en Internet (hasta 3 minutos)'
            if ($script:RelojControl.Elapsed.TotalSeconds -gt 180) { $p.Kill(); throw 'winget no respondió en 3 minutos' }
        }
        if ($p.ExitCode -ne 0) { throw "winget terminó con código $($p.ExitCode)" }
        # Los identificadores no dependen del idioma: cada fila termina en el origen "winget".
        $n = @(Get-Content $sal -Encoding UTF8 | Where-Object { $_ -match '\swinget\s*$' }).Count
        if ($n) { Nuevo-Hallazgo Media 'Programas desactualizados' "$n programas (ver programas-desactualizados.txt)" 'Actualizar los programas, empezando por navegadores, lectores de PDF y acceso remoto.' }
    }
    Intentar 'Actualizaciones de Windows pendientes' {
        $u = @(Esperar-Trabajo 'Consultando Windows Update (hasta 10 minutos)' {
            $r = (New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0')
            $r.Updates | ForEach-Object { [pscustomobject]@{ Titulo = $_.Title; Gravedad = $_.MsrcSeverity; Publicada = $_.LastDeploymentChangeTime; KB = (@($_.KBArticleIDs) -join ', ') } }
        } | Select-Object Titulo, Gravedad, Publicada, KB)
        Guardar-Csv 'windows-pendientes' $u
        if ($u) { Nuevo-Hallazgo $(if ($u.Gravedad -match 'Critical|Important') { 'Alta' } else { 'Media' }) 'Actualizaciones de Windows pendientes' "$($u.Count) pendientes" 'Instalar las actualizaciones y reiniciar.' }
    }
}
Intentar 'Actualizaciones instaladas' {
    $h = @(Get-HotFix -ErrorAction Stop | Select-Object HotFixID, Description, InstalledOn)
    Guardar-Csv 'windows-instaladas' $h
    $u = $h | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1
    if ($u -and ((Get-Date) - $u.InstalledOn).TotalDays -gt 60) { Nuevo-Hallazgo Alta 'Windows sin actualizaciones recientes' "Última: $($u.HotFixID) $($u.InstalledOn.ToString('yyyy-MM-dd'))" 'Revisar Windows Update e instalar lo pendiente.' }
}

$otro = $false
$av = @(Intentar 'Antivirus registrados' {
    Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
        $e = [int]$_.productState
        [pscustomobject]@{ Nombre = $_.displayName; Activo = (($e -band 0xF000) -eq 0x1000); FirmasAlDia = (($e -band 0xFF) -eq 0); Ruta = $_.pathToSignedProductExe } } })
Guardar-Csv 'antivirus' $av
$otro = [bool]($av | Where-Object { $_.Activo -and $_.Nombre -notmatch 'Defender' })
if ($av -and -not ($av | Where-Object Activo)) { Nuevo-Hallazgo Critica 'Sin antivirus activo' ($av.Nombre -join ', ') 'Activar el antivirus y hacer un análisis completo.' }
foreach ($a in $av | Where-Object { $_.Activo -and -not $_.FirmasAlDia }) { Nuevo-Hallazgo Alta 'Antivirus con firmas vencidas' $a.Nombre 'Actualizar las firmas.' }
Intentar 'Estado de Microsoft Defender' {
    $m = Get-MpComputerStatus -ErrorAction Stop
    Guardar-Csv 'defender' ($m | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime)
    if (-not $otro) {
        if (-not $m.RealTimeProtectionEnabled) { Nuevo-Hallazgo Critica 'Protección en tiempo real desactivada' 'Microsoft Defender' 'Activar la protección y hacer un análisis completo.' }
        if (-not $m.IsTamperProtected) { Nuevo-Hallazgo Media 'Protección contra alteraciones desactivada' 'Microsoft Defender' 'Activarla en Seguridad de Windows.' }
        if ($m.AntivirusSignatureAge -gt 7) { Nuevo-Hallazgo Alta 'Antivirus con firmas vencidas' "Defender: $($m.AntivirusSignatureAge) días" 'Actualizar las firmas.' }
    }
}
Intentar 'Exclusiones de Defender' {
    $p = Get-MpPreference -ErrorAction Stop
    $x = @(foreach ($t in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') { foreach ($v in $p.$t) { if ($v) { [pscustomobject]@{ Tipo = $t; Valor = $v } } } })
    Guardar-Csv 'defender-exclusiones' $x
    if ($x) { Nuevo-Hallazgo $(if ($x.Valor -match '(?i)^[a-z]:\\?$|\\Users|\\Temp|^\.?exe$|ProgramData') { 'Alta' } else { 'Media' }) 'Exclusiones en el antivirus' ($x.Valor -join ', ') 'Quitar las exclusiones que nadie pueda justificar.' }
}
Intentar 'Firewall' {
    $f = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Select-Object Name, Enabled, DefaultInboundAction)
    Guardar-Csv 'firewall' $f
    $n = @($f | Where-Object { "$($_.Enabled)" -ne 'True' })
    if ($n) { Nuevo-Hallazgo Alta 'Firewall de Windows desactivado' ($n.Name -join ', ') 'Activarlo en todos los perfiles, salvo que otro firewall lo reemplace.' }
}

$archivos = @(Intentar 'Archivos riesgosos (puede tardar)' {
    $ejec = '.exe', '.scr', '.com', '.pif', '.hta', '.vbs', '.vbe', '.jse', '.wsf', '.msi'
    $extra = '.js', '.bat', '.cmd', '.ps1', '.jar', '.iso', '.img', '.vhd', '.vhdx', '.docm', '.xlsm', '.xlam', '.pptm', '.reg'
    $lugares = @()
    foreach ($p in Obtener-Perfiles) {
        foreach ($s in 'Desktop', 'Downloads', 'Documents') { $lugares += , @("$($p.Ruta)\$s", $true) }
        Get-ChildItem $p.Ruta -Directory -Filter 'OneDrive*' -Force -ErrorAction SilentlyContinue | ForEach-Object { $lugares += , @($_.FullName, $true) }
        $lugares += , @("$($p.Ruta)\AppData", $false)
    }
    $lugares += , @("$env:PUBLIC", $true); $lugares += , @("$env:ProgramData", $false); $lugares += , @("$env:SystemRoot\Temp", $true)
    # Resto de las unidades fijas, sin Windows ni Archivos de programa (los cubren los pasos 4, 5 y 8).
    foreach ($u in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop) {
        Get-ChildItem -LiteralPath "$($u.DeviceID)\" -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
            $_.Name -notmatch '^(?i)(Windows(\.old)?|Program Files( \(x86\))?|ProgramData|Users|\$.*|System Volume Information|Recovery|MSOCache)$' } | ForEach-Object { $lugares += , @($_.FullName, $true) }
    }
    $i = 0; $script:Vistos = 0; $script:Marcados = 0
    foreach ($l in $lugares) {
        $i++
        if (-not (Test-Path -LiteralPath $l[0])) { continue }
        Get-ChildItem -LiteralPath $l[0] -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\(node_modules|\.git)\\' } | ForEach-Object {
            $x = $_.Extension.ToLower(); $m = @(); $pers = $l[1]
            $script:Vistos++
            if ($script:Vistos % 100 -eq 0 -or $x -in $ejec) { Avance "Carpeta $i de $($lugares.Count) | $($script:Vistos) archivos revisados | $($script:Marcados) para revisar" $_.FullName (100 * ($i - 1) / $lugares.Count) }
            if ($_.Name -match '(?i)\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|zip)\s*\.(exe|scr|com|pif|js|vbs|hta|bat|cmd|lnk)$') { $m += 'doble extensión' }
            if ($_.Name -match $PatronPirateria -and ($pers -or $x -in $ejec)) { $m += 'posible pirata/activador' }
            if ($pers -and $_.Name -match '(?i)contrase.a|passwords?|passwd|(^|[ _-])claves?([ _.-]|$)|credenciales' -and $x -in '.txt', '.doc', '.docx', '.xls', '.xlsx', '.csv', '.pdf', '.rtf', '.odt') { $m += 'posible archivo con claves (no se abrió)' }
            $firma = ''
            if ($x -in $ejec) {
                $firma = (Obtener-Firma $_.FullName).Estado
                if ($firma -ne 'Valid') { $m += "ejecutable, firma: $firma" }
            } elseif ($pers -and $x -in $extra) { $m += "tipo de archivo riesgoso ($x)" }
            if ($m) {
                $script:Marcados++
                $z = ''; $zona = ''
                if (-not (Es-SoloNube $_)) { $z = (Get-Content -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue) -join "`n" }
                if ($z -match 'HostUrl=(\w+://[^/\s?]+)') { $zona = $Matches[1] -replace '//[^@/]+@', '//' } elseif ($z -match 'ZoneId=3') { $zona = 'Internet' }
                [pscustomobject]@{ Motivo = ($m -join '; '); Ruta = $_.FullName; TamanoKB = [math]::Round($_.Length / 1KB, 1); Creado = $_.CreationTime; Modificado = $_.LastWriteTime; Firma = $firma; Origen = $zona
                    SHA256 = $(if ($_.Length -lt 200MB -and $x -in ($ejec + $extra)) { Obtener-Hash $_.FullName }) }
            }
        }
    }
})
Guardar-Csv 'archivos-para-revisar' $archivos
$n = @($archivos | Where-Object Motivo -match 'doble'); if ($n) { Nuevo-Hallazgo Alta 'Archivos con doble extensión' "$($n.Count): $(($n.Ruta | Select-Object -First 5) -join ', ')" 'No abrirlos; analizarlos y eliminarlos.' }
$n = @($archivos | Where-Object Motivo -match 'pirata'); if ($n) { Nuevo-Hallazgo Alta 'Posibles activadores o software pirata' "$($n.Count): $(($n.Ruta | Select-Object -First 5) -join ', ')" 'Eliminar, analizar el equipo y regularizar licencias.' }
$n = @($archivos | Where-Object Motivo -match 'claves'); if ($n) { Nuevo-Hallazgo Alta 'Posibles archivos con contraseñas' "$($n.Count): $(($n.Ruta | Select-Object -First 5) -join ', ')" 'Pasar las claves a un gestor de contraseñas y borrar los archivos.' }
$n = @($archivos | Where-Object Motivo -match 'ejecutable'); if ($n) { Nuevo-Hallazgo Media 'Ejecutables sin firma válida en carpetas de usuario' "$($n.Count) (ver archivos-para-revisar.csv)" 'Identificar cada programa y eliminar los desconocidos.' }
Terminar-Paso
