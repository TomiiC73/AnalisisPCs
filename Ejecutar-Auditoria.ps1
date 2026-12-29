<#
.SYNOPSIS
  Auditoría de seguridad de un equipo Windows 10/11. No modifica la configuración del equipo.
  El paso 1 (consentimiento) no se ejecuta: lo cubre el contrato firmado con la empresa.
  Al empezar pide solo el número de ficha, la persona y el auditor.
.PARAMETER ConPreguntas
  Pregunta además por sistemas web, MFA, credenciales filtradas y validación de la matriz.
.PARAMETER NoInteractivo
  Sin efecto: se conserva para que funcionen los comandos anteriores.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1 -Continuar .\Resultados\PC-01_20260101_0900 -Pasos 8,9,10
#>
[CmdletBinding()]
param([string]$Pasos = '2,3,4,5,6,7,8,9,10', [string]$Continuar, [string]$Salida, [string]$Ficha, [string]$Persona, [string]$Auditor, [switch]$ConPreguntas, [switch]$NoInteractivo, [switch]$SinInternet)
. (Join-Path $PSScriptRoot 'lib\Comun.ps1')
if (-not (Test-Admin)) { Write-Error 'Abra PowerShell como administrador y vuelva a ejecutar.'; exit 1 }
$cfg = Get-Config; $dias = [int]$cfg.DiasEventos
function Pedir([string]$Texto, [string]$Valor) { while ([string]::IsNullOrWhiteSpace($Valor)) { $Valor = Read-Host $Texto }; $Valor.Trim() }
Write-Host "`nNombre de la máquina: $env:COMPUTERNAME`n" -ForegroundColor Cyan
if ($Continuar) { $carpeta = (Resolve-Path -LiteralPath $Continuar -ErrorAction Stop).Path }
else {
    $Ficha = Pedir 'Número de ficha (por ejemplo PC-01)' $Ficha
    $Persona = Pedir 'Persona que usa el equipo' $Persona
    $Auditor = Pedir 'Auditor' $Auditor
    if (-not $Salida) { $Salida = Join-Path $PSScriptRoot 'Resultados' }
    $carpeta = Join-Path $Salida ("{0}_{1}" -f ($Ficha -replace '[^\w-]', '_'), (Get-Date -Format 'yyyyMMdd_HHmm'))
    New-Item -ItemType Directory $carpeta -Force -ErrorAction Stop | Out-Null
    $carpeta = (Resolve-Path -LiteralPath $carpeta).Path
    # También la cuenta que ejecuta: el navegador abre el informe sin permisos elevados.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $null = icacls.exe $carpeta /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${sid}:(OI)(CI)F" 2>&1
    if ($LASTEXITCODE) { Write-Warning 'No se pudo restringir el acceso a la carpeta (¿USB en FAT/exFAT?). Use una unidad NTFS cifrada.' }
}
$rev = Join-Path $carpeta 'revision.json'
if (-not (Test-Path -LiteralPath $rev)) {
    $cuenta = ''; try { $cuenta = Obtener-UsuarioActivo } catch { }
    Guardar-Json $rev ([pscustomobject]@{
        Empresa = $cfg.Empresa; Ficha = $Ficha; Persona = $Persona; Cuenta = $cuenta; Auditor = $Auditor; Equipo = $env:COMPUTERNAME; Fecha = (Get-Date -Format 'yyyy-MM-dd HH:mm')
        BorrarDesde = (Get-Date).AddDays([int]$cfg.DiasRetencionEvidencia).ToString('yyyy-MM-dd'); Autorizacion = 'Contrato firmado con la empresa' })
}
$def = [ordered]@{
    '2' = '02-Usuarios.ps1', @{ Dias = $dias }
    '3' = '03-Equipo.ps1', @{}; '4' = '04-Procesos.ps1', @{}; '5' = '05-Programas.ps1', @{ SinInternet = $SinInternet }; '6' = '06-Accesos.ps1', @{ Dias = $dias; NoInteractivo = -not $ConPreguntas }
    '7' = '07-Eventos.ps1', @{ Dias = $dias }; '8' = '08-Infostealers.ps1', @{ Dias = $dias; NoInteractivo = -not $ConPreguntas }; '9' = '09-Habitos.ps1', @{}; '10' = '10-Cierre.ps1', @{ NoInteractivo = -not $ConPreguntas } }
Write-Host "`nNo haga clic dentro de la ventana: Windows la pausa. Si el título dice 'Seleccionar', apriete Esc." -ForegroundColor Yellow
$lista = @($Pasos -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { [int]$_ } | Sort-Object -Unique)
$inicio = Get-Date; $i = 0
foreach ($n in $lista) {
    Write-Progress -Id 0 -Activity "Auditoría de $env:COMPUTERNAME" -Status "Etapa $($i + 1) de $($lista.Count)" -PercentComplete ([int](100 * $i / $lista.Count))
    $i++
    $d = $def["$n"]; if (-not $d) { Write-Warning "Paso inexistente: $n"; continue }
    $a = $d[1]
    try { & (Join-Path $PSScriptRoot "scripts\$($d[0])") -Carpeta $carpeta @a }
    catch { Write-Host "Paso $n interrumpido: $($_.Exception.Message)" -ForegroundColor Red }
    foreach ($id in 2, 1) { Write-Progress -Id $id -Activity 'Fin' -Completed }
}
Write-Progress -Id 0 -Activity 'Fin' -Completed
Write-Host ("`nTerminó en {0:0} minutos." -f ((Get-Date) - $inicio).TotalMinutes) -ForegroundColor Green
Write-Host "Resultados en: $carpeta"
