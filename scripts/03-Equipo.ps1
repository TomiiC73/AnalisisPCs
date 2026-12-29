# Paso 3: ficha técnica y uso de recursos.
param([Parameter(Mandatory)][string]$Carpeta, [switch]$SinInternet)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 3 'Equipo'
$ficha = [ordered]@{ Equipo = $env:COMPUTERNAME; FechaRevision = (Fecha (Get-Date)) }

Intentar 'Hardware' {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $b = Get-CimInstance Win32_BIOS; $c = Get-CimInstance Win32_Processor | Select-Object -First 1
    $ficha.Fabricante = $cs.Manufacturer; $ficha.Modelo = $cs.Model; $ficha.NumeroSerie = $b.SerialNumber
    $ficha.BIOS = "$($b.SMBIOSBIOSVersion) ($(Fecha $b.ReleaseDate 'dd/MM/yyyy'))"; $ficha.Procesador = $c.Name
    $ficha.Nucleos = $c.NumberOfCores; $ficha.RAM_GB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    $ficha.Dominio = $cs.Domain; $ficha.UnidoADominio = $cs.PartOfDomain
}
Intentar 'Sistema operativo y soporte' {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $r = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$os.BuildNumber
    $ficha.SistemaOperativo = $os.Caption; $ficha.Version = $r.DisplayVersion; $ficha.Build = "$build.$($r.UBR)"; $ficha.Edicion = $r.EditionID
    $ficha.Arquitectura = $os.OSArchitecture; $ficha.InstaladoEl = Fecha $os.InstallDate; $ficha.UltimoInicio = Fecha $os.LastBootUpTime
    # Fin de soporte publicado por Microsoft: Home/Pro y Enterprise/Education. Actualizar con cada versión nueva.
    $fin = @{ 22000 = '2023-10-10', '2024-10-08'; 19045 = '2025-10-14', '2025-10-14'; 22621 = '2024-10-08', '2025-10-14'; 22631 = '2025-11-11', '2026-11-10'; 26100 = '2026-10-13', '2027-10-12'; 26200 = '2027-10-12', '2028-10-10'; 26300 = '2028-10-10', '2029-10-09'; 28000 = '2028-03-14', '2029-03-13' }
    if ($r.EditionID -match 'EnterpriseS|IoT') { $ficha.FinSoporte = 'Edición LTSC/IoT: verificar en Microsoft Lifecycle' }
    elseif ($fin.ContainsKey($build)) {
        $f = $fin[$build][[int]($r.EditionID -match 'Enterprise|Education')]
        $f = [datetime]$f; $vence = $f; $f = Fecha $f 'dd/MM/yyyy'; $ficha.FinSoporte = $f
        if ((Get-Date) -gt $vence) {
            if ($build -lt 22000) { Nuevo-Hallazgo Alta 'Windows 10 fuera de soporte general' "$($os.Caption) $($r.DisplayVersion), fin $f" 'Migrar a Windows 11 o confirmar que el equipo tiene actualizaciones extendidas (ESU) activas.' }
            else { Nuevo-Hallazgo Alta 'Versión de Windows fuera de soporte' "$($os.Caption) $($r.DisplayVersion), fin $f" 'Actualizar a una versión de Windows 11 con soporte.' }
        }
    }
    elseif ($build -lt 22000) { $ficha.FinSoporte = 'Vencido'; Nuevo-Hallazgo Critica 'Versión antigua de Windows sin soporte' "Build $build" 'Actualizar o reemplazar el equipo.' }
    else { $ficha.FinSoporte = 'Build no incluida en la tabla: verificar en Microsoft Lifecycle' }
    if (((Get-Date) - $os.LastBootUpTime).TotalDays -gt 30) { Nuevo-Hallazgo Baja 'Equipo sin reiniciar hace más de 30 días' (Fecha $os.LastBootUpTime) 'Reiniciar al terminar la revisión para aplicar actualizaciones.' }
}
Intentar 'Uso de procesador, RAM y disco (10 s)' {
    # Clases CIM en lugar de Get-Counter, cuyos nombres cambian con el idioma de Windows.
    $m = 1..5 | ForEach-Object {
        Avance "Medición $_ de 5" ' ' (20 * $_)
        $p = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
        $d = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
        $o = Get-CimInstance Win32_OperatingSystem
        [pscustomobject]@{ Hora = Get-Date -Format 'HH:mm:ss'; CPU = [int]$p.PercentProcessorTime; RAM = [math]::Round(100 * (1 - $o.FreePhysicalMemory / $o.TotalVisibleMemorySize), 1); Disco = [int]$d.PercentDiskTime }
        Start-Sleep 2
    }
    Guardar-Csv 'uso-recursos' $m
    foreach ($k in 'CPU', 'RAM', 'Disco') { $ficha["Uso$($k)_Porc"] = [math]::Round(($m | Measure-Object $k -Average).Average, 1) }
    if ($ficha.UsoRAM_Porc -gt 90) { Nuevo-Hallazgo Baja 'Memoria RAM saturada' "$($ficha.UsoRAM_Porc)%" 'Revisar programas de inicio o ampliar la memoria.' }
}
Intentar 'Discos' {
    $v = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop | Select-Object DeviceID, VolumeName, FileSystem,
        @{n = 'TotalGB'; e = { [math]::Round($_.Size / 1GB, 1) } }, @{n = 'LibreGB'; e = { [math]::Round($_.FreeSpace / 1GB, 1) } }, @{n = 'LibrePorc'; e = { if ($_.Size) { [math]::Round(100 * $_.FreeSpace / $_.Size, 1) } } }
    Guardar-Csv 'volumenes' $v
    foreach ($x in $v | Where-Object { $_.LibrePorc -lt 10 }) { Nuevo-Hallazgo Baja 'Poco espacio en disco' "$($x.DeviceID) $($x.LibrePorc)% libre" 'Liberar espacio: Windows lo necesita para actualizarse.' }
    $f = Get-PhysicalDisk -ErrorAction Stop | Select-Object FriendlyName, MediaType, HealthStatus, @{n = 'GB'; e = { [math]::Round($_.Size / 1GB) } }
    Guardar-Csv 'discos-fisicos' $f
    foreach ($x in $f | Where-Object { "$($_.HealthStatus)" -in 'Warning', 'Unhealthy' }) { Nuevo-Hallazgo Alta 'Disco con problemas de salud' "$($x.FriendlyName): $($x.HealthStatus)" 'Respaldar los datos y reemplazar el disco.' }
}
Intentar 'Cifrado de disco (BitLocker)' {
    $b = @(Get-BitLockerVolume -ErrorAction Stop | Select-Object MountPoint, VolumeType, ProtectionStatus, VolumeStatus, EncryptionMethod)
    Guardar-Csv 'bitlocker' $b
    foreach ($x in $b | Where-Object { "$($_.VolumeType)" -eq 'OperatingSystem' -and "$($_.ProtectionStatus)" -ne 'On' }) {
        Nuevo-Hallazgo Alta 'Notebook sin disco cifrado' "$($x.MountPoint) $($x.VolumeStatus)" 'Activar BitLocker y guardar la clave de recuperación fuera del equipo.' }
}
Intentar 'Secure Boot' {
    $s = Confirm-SecureBootUEFI -ErrorAction Stop; $ficha.SecureBoot = $s
    if (-not $s) { Nuevo-Hallazgo Media 'Secure Boot desactivado' $env:COMPUTERNAME 'Activar Secure Boot en el firmware (tener a mano la clave de BitLocker).' }
}
Intentar 'TPM' { $t = Get-Tpm -ErrorAction Stop; $ficha.TPM_Presente = $t.TpmPresent; $ficha.TPM_Listo = $t.TpmReady }
Intentar 'Red' {
    Guardar-Csv 'red' (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop | Select-Object Description, MACAddress,
        @{n = 'IP'; e = { $_.IPAddress -join ', ' } }, @{n = 'Puerta'; e = { $_.DefaultIPGateway -join ', ' } }, @{n = 'DNS'; e = { $_.DNSServerSearchOrder -join ', ' } })
}
$ficha.Hora = Intentar 'Hora y zona horaria' {
    $h = "$(Fecha (Get-Date) 'dd/MM/yyyy HH:mm:ss'), $([TimeZoneInfo]::Local.DisplayName)"
    if ($SinInternet) { "$h. Sin comparar con la hora oficial" }
    elseif ("$(w32tm.exe /stripchart /computer:time.windows.com /samples:1 /dataonly 2>&1)" -match '([+-]\d+[.,]\d+)s') { "$h. Diferencia con la hora oficial: $($Matches[1]) s" }
    else { "$h. No se pudo comparar con la hora oficial" }
}
$disco = @(Leer-Csv '03-Equipo\discos-fisicos.csv' | ForEach-Object { "$($_.MediaType) $($_.FriendlyName) $($_.GB) GB, estado $($_.HealthStatus)" }) + @(Leer-Csv '03-Equipo\volumenes.csv' | ForEach-Object { "$($_.DeviceID) $($_.LibreGB) GB libres de $($_.TotalGB)" })
Dato 'Marca, modelo y número de serie' "$($ficha.Fabricante) $($ficha.Modelo), serie $($ficha.NumeroSerie)" 'Hardware'
Dato 'Procesador y uso' "$($ficha.Procesador), $($ficha.UsoCPU_Porc) %" 'Hardware', 'Uso de procesador, RAM y disco (10 s)'
Dato 'RAM total y uso' "$($ficha.RAM_GB) GB, $($ficha.UsoRAM_Porc) % en uso" 'Hardware', 'Uso de procesador, RAM y disco (10 s)'
Dato 'Disco: capacidad, espacio libre y salud' ($disco -join '; ') 'Discos'
Dato 'Edición, versión y compilación de Windows' "$($ficha.SistemaOperativo) $($ficha.Version), compilación $($ficha.Build)" 'Sistema operativo y soporte'
Dato 'Versión de Windows con soporte' "Fin de soporte: $($ficha.FinSoporte)" 'Sistema operativo y soporte'
Dato 'Último reinicio' $ficha.UltimoInicio 'Sistema operativo y soporte'
Dato 'Hora y zona horaria' $ficha.Hora 'Hora y zona horaria'
Guardar-Csv 'ficha-tecnica' ([pscustomobject]$ficha)
Guardar-Json (Join-Path $Carpeta '_datos\ficha.json') ([pscustomobject](& { $h = [ordered]@{}; foreach ($k in $ficha.Keys) { $h[$k] = "$($ficha[$k])" }; $h }))
Terminar-Paso
