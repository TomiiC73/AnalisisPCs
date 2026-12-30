# Paso 4: procesos, servicios y conexiones. Ejecutar sin reiniciar y con el usuario presente.
param([Parameter(Mandatory)][string]$Carpeta)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 4 'Procesos'
$deSistema = 'svchost.exe', 'lsass.exe', 'services.exe', 'csrss.exe', 'winlogon.exe', 'smss.exe', 'wininit.exe', 'taskhostw.exe', 'spoolsv.exe', 'dllhost.exe', 'conhost.exe', 'runtimebroker.exe'

# Las conexiones primero: son lo más volátil.
$tcp = @(Intentar 'Conexiones TCP' { Get-NetTCPConnection -ErrorAction Stop })
$udp = @(Intentar 'Puertos UDP' { Get-NetUDPEndpoint -ErrorAction Stop })

$procesos = @(Intentar 'Procesos' {
    $todos = @(Get-CimInstance Win32_Process -ErrorAction Stop); $i = 0
    # El comando que abrió esta auditoría no se marca: tiene que ser antecesor de este proceso y nombrar al programa.
    $padre = @{}; foreach ($p in $todos) { $padre[[int]$p.ProcessId] = [int]$p.ParentProcessId }
    $cadena = @(); $x = $PID; while ($x -and $x -notin $cadena) { $cadena += $x; $x = $padre[$x] }
    foreach ($p in $todos) {
        $i++; Avance "Proceso $i de $($todos.Count)" "$($p.Name) $($p.ExecutablePath)" (100 * $i / $todos.Count)
        $u = ''; try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $u = "$($o.Domain)\$($o.User)" } } catch { }
        $f = Obtener-Firma $p.ExecutablePath
        $m = @()
        if ($p.ExecutablePath) {
            if (Firma-Mala $f.Estado) { $m += "firma: $($f.Estado)" }
            if ((En-CarpetaEscribible $p.ExecutablePath) -and $f.Estado -ne 'Valid') { $m += 'ejecuta desde carpeta escribible' }
            if ($p.Name -in $deSistema -and $p.ExecutablePath -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\') { $m += 'nombre de sistema fuera de System32' }
        }
        if ($p.CommandLine -match $PatronComandoSospechoso -and -not ($p.ProcessId -in $cadena -and $p.CommandLine -match 'EJECUTAR-AUDITORIA')) { $m += 'línea de comandos sospechosa' }
        [pscustomobject]@{ Revisar = ($m -join '; '); PID = $p.ProcessId; PadrePID = $p.ParentProcessId; Nombre = $p.Name; Usuario = $u; Ruta = $p.ExecutablePath; Firma = $f.Estado; Firmante = $f.Firmante; Inicio = $p.CreationDate; Comando = Ocultar-Secretos $p.CommandLine
            SHA256 = $(if ($m) { Obtener-Hash $p.ExecutablePath }) }
    }
})
Guardar-Csv 'procesos' $procesos
foreach ($p in $procesos | Where-Object Revisar | Sort-Object Ruta, Revisar -Unique) {
    $sev = if ($p.Revisar -match 'nombre de sistema|sospechosa') { 'Alta' } elseif ($p.Revisar -match 'escribible') { 'Media' } else { 'Baja' }
    Nuevo-Hallazgo $sev 'Proceso para revisar' "$($p.Nombre) [$($p.Revisar)] $($p.Ruta)" 'Identificar el programa; si nadie lo reconoce, aislar el equipo y analizar el archivo.'
}

$servicios = @(Intentar 'Servicios' {
    $todos = @(Get-CimInstance Win32_Service -ErrorAction Stop); $i = 0
    foreach ($s in $todos) {
        $i++; Avance "Servicio $i de $($todos.Count)" $s.DisplayName (100 * $i / $todos.Count)
        $exe = Obtener-RutaExe $s.PathName
        if ($exe -match '(?i)\\svchost\.exe$') {
            $dll = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters" -ErrorAction SilentlyContinue).ServiceDll
            if ($dll) { $exe = [Environment]::ExpandEnvironmentVariables($dll) }
        }
        $f = Obtener-Firma $exe
        $m = @()
        if (Firma-Mala $f.Estado) { $m += "firma: $($f.Estado)" }
        if ((En-CarpetaEscribible $exe) -and $f.Estado -ne 'Valid') { $m += 'archivo en carpeta escribible' }
        if ($s.PathName -match $PatronComandoSospechoso) { $m += 'línea de comandos sospechosa' }
        $noc = $s.PathName -and $s.PathName -notmatch '^"' -and $s.PathName -match '(?i)^[a-z]:\\[^"]*?\s[^"]*?\.exe'
        [pscustomobject]@{ Revisar = ($m -join '; '); Nombre = $s.Name; Descripcion = $s.DisplayName; Estado = $s.State; Inicio = $s.StartMode; Cuenta = $s.StartName; Archivo = $exe; Firma = $f.Estado; Firmante = $f.Firmante; RutaSinComillas = [bool]$noc; Comando = Ocultar-Secretos $s.PathName }
    }
})
Guardar-Csv 'servicios' $servicios
foreach ($s in $servicios | Where-Object Revisar) {
    $sev = if ($s.Revisar -match 'escribible|sospechosa') { 'Alta' } else { 'Media' }
    Nuevo-Hallazgo $sev 'Servicio para revisar' "$($s.Nombre) [$($s.Revisar)] $($s.Archivo)" 'Confirmar el origen del servicio y quitarlo si no corresponde.'
}
$sc = @($servicios | Where-Object RutaSinComillas)
if ($sc) { Nuevo-Hallazgo Baja 'Servicios con ruta sin comillas' ($sc.Nombre -join ', ') 'Corregir ImagePath agregando comillas o actualizar el programa.' }

$porPid = @{}; foreach ($p in $procesos) { $porPid[[int]$p.PID] = $p }
Guardar-Csv 'conexiones' (@(
    $tcp | ForEach-Object { $q = $porPid[[int]$_.OwningProcess]; [pscustomobject]@{ Protocolo = 'TCP'; Local = "$($_.LocalAddress):$($_.LocalPort)"; Remoto = "$($_.RemoteAddress):$($_.RemotePort)"; Estado = $_.State; PID = $_.OwningProcess; Proceso = $q.Nombre; Usuario = $q.Usuario; Ruta = $q.Ruta; Firma = $q.Firma } }
    $udp | ForEach-Object { $q = $porPid[[int]$_.OwningProcess]; [pscustomobject]@{ Protocolo = 'UDP'; Local = "$($_.LocalAddress):$($_.LocalPort)"; Remoto = ''; Estado = ''; PID = $_.OwningProcess; Proceso = $q.Nombre; Usuario = $q.Usuario; Ruta = $q.Ruta; Firma = $q.Firma } }
))
foreach ($g in $tcp | Where-Object { "$($_.State)" -eq 'Established' -and -not (Es-IpInterna $_.RemoteAddress) } | Group-Object OwningProcess) {
    $q = $porPid[[int]$g.Name]
    if ($q -and (Firma-Mala $q.Firma)) { Nuevo-Hallazgo Alta 'Programa sin firma válida conectado a Internet' "$($q.Nombre) $($q.Ruta) -> $(($g.Group.RemoteAddress | Sort-Object -Unique) -join ', ')" 'Identificar el programa y su destino; bloquearlo si no se reconoce.' }
}
$mal = @($procesos | Where-Object { Firma-Mala $_.Firma }); $temp = @($procesos | Where-Object { $_.Ruta -match '(?i)\\(Temp|AppData|Downloads|Descargas)\\' })
$auto = @($servicios | Where-Object { $_.Inicio -eq 'Auto' -and $_.Firmante -notlike 'Microsoft*' })
$fuera = @($tcp | Where-Object { "$($_.State)" -eq 'Established' -and -not (Es-IpInterna $_.RemoteAddress) })
Dato 'Script ejecutado sin reiniciar' (Fecha (Get-Date))
Dato 'Procesos sin firma válida' "$($mal.Count): $(Resumir $mal.Nombre)" 'Procesos'
Dato 'Procesos en Temp, AppData o Descargas' "$($temp.Count): $(Resumir $temp.Nombre)" 'Procesos'
Dato 'Servicios de terceros con inicio automático' "$($auto.Count): $(Resumir $auto.Nombre)" 'Servicios'
Dato 'Conexiones a direcciones externas' "$($fuera.Count), de: $(Resumir ($fuera | ForEach-Object { $porPid[[int]$_.OwningProcess].Nombre }))" 'Conexiones TCP', 'Procesos'
Dato 'Puertos en escucha' ((@($tcp | Where-Object { "$($_.State)" -eq 'Listen' -and $_.LocalPort -lt 49152 }).LocalPort | Sort-Object -Unique) -join ', ') 'Conexiones TCP'
Terminar-Paso
