<#
.SYNOPSIS
  Auditoría de seguridad de un equipo Windows 10/11. No modifica la configuración del equipo.
  El paso 1 (consentimiento) no se ejecuta: lo cubre el contrato firmado con la empresa.
.PARAMETER NoInteractivo
  No hace preguntas: la entrevista y el MFA quedan como "sin responder".
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1 -Continuar .\Resultados\PC01_20260101_0900 -Pasos 8,9,10
#>
[CmdletBinding()]
param([string]$Pasos = '2,3,4,5,6,7,8,9,10', [string]$Continuar, [string]$Salida, [switch]$NoInteractivo, [switch]$SinInternet)
. (Join-Path $PSScriptRoot 'lib\Comun.ps1')
if (-not (Test-Admin)) { Write-Error 'Abra PowerShell como administrador y vuelva a ejecutar.'; exit 1 }
$dias = [int](Get-Config).DiasEventos
if ($Continuar) { $carpeta = (Resolve-Path -LiteralPath $Continuar -ErrorAction Stop).Path }
else {
    if (-not $Salida) { $Salida = Join-Path $PSScriptRoot 'Resultados' }
    $carpeta = Join-Path $Salida ("{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmm'))
    New-Item -ItemType Directory $carpeta -Force -ErrorAction Stop | Out-Null
    $carpeta = (Resolve-Path -LiteralPath $carpeta).Path
    # También la cuenta que ejecuta: el navegador abre el informe sin permisos elevados.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $null = icacls.exe $carpeta /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${sid}:(OI)(CI)F" 2>&1
    if ($LASTEXITCODE) { Write-Warning 'No se pudo restringir el acceso a la carpeta (¿USB en FAT/exFAT?). Use una unidad NTFS cifrada.' }
}
$rev = Join-Path $carpeta 'revision.json'
if (-not (Test-Path -LiteralPath $rev)) {
    $cfg = Get-Config
    $persona = ''; try { $persona = Obtener-UsuarioActivo } catch { }
    Guardar-Json $rev ([pscustomobject]@{
        Empresa = $cfg.Empresa; Persona = $persona; Responsable = "$env:USERDOMAIN\$env:USERNAME"; Equipo = $env:COMPUTERNAME; Fecha = (Get-Date -Format 'yyyy-MM-dd HH:mm')
        BorrarDesde = (Get-Date).AddDays([int]$cfg.DiasRetencionEvidencia).ToString('yyyy-MM-dd'); Autorizacion = 'Contrato firmado con la empresa' })
}
$def = [ordered]@{
    '2' = '02-Usuarios.ps1', @{ Dias = $dias; NoInteractivo = $NoInteractivo }
    '3' = '03-Equipo.ps1', @{}; '4' = '04-Procesos.ps1', @{}; '5' = '05-Programas.ps1', @{ SinInternet = $SinInternet }; '6' = '06-Accesos.ps1', @{ Dias = $dias; NoInteractivo = $NoInteractivo }
    '7' = '07-Eventos.ps1', @{ Dias = $dias }; '8' = '08-Infostealers.ps1', @{ Dias = $dias; NoInteractivo = $NoInteractivo }; '9' = '09-Habitos.ps1', @{}; '10' = '10-Cierre.ps1', @{ NoInteractivo = $NoInteractivo } }
foreach ($n in $Pasos -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { [int]$_ } | Sort-Object -Unique) {
    $d = $def["$n"]; if (-not $d) { Write-Warning "Paso inexistente: $n"; continue }
    $a = $d[1]
    try { & (Join-Path $PSScriptRoot "scripts\$($d[0])") -Carpeta $carpeta @a }
    catch { Write-Host "Paso $n interrumpido: $($_.Exception.Message)" -ForegroundColor Red }
}
Write-Host "Resultados en: $carpeta"
