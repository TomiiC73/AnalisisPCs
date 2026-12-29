# Paso 1: genera el consentimiento y registra que fue firmado. Sin firma, no se avanza.
param([Parameter(Mandatory)][string]$Carpeta, [string]$ArchivoFirmado, [switch]$NoInteractivo)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 1 'Consentimiento'
$cfg = Get-Config
$borrado = (Get-Date).AddDays([int]$cfg.DiasRetencionEvidencia).ToString('yyyy-MM-dd')
$int = -not $NoInteractivo
if (-not $cfg.Empresa) { $cfg.Empresa = Preguntar 'Nombre de la empresa (para el consentimiento)' $int }
$persona = Preguntar 'Nombre y apellido de la persona usuaria' $int
$responsable = Preguntar 'Nombre de quien realiza la revisión' $int
$e = { param($t) [Net.WebUtility]::HtmlEncode($t) }

$html = @"
<!doctype html><html lang="es"><meta charset="utf-8"><title>Consentimiento</title>
<style>body{font:12pt Calibri,sans-serif;max-width:17cm;margin:1.5cm auto}h1{font-size:18pt}.f{margin-top:1.6cm}</style>
<h1>Consentimiento informado: análisis de seguridad del equipo</h1>
<p><b>Empresa:</b> $(& $e $cfg.Empresa)<br><b>Equipo:</b> $env:COMPUTERNAME<br><b>Persona usuaria:</b> $(& $e $persona)<br>
<b>Responsable de la revisión:</b> $(& $e $responsable)<br><b>Fecha:</b> $(Get-Date -Format 'yyyy-MM-dd')</p>
<p><b>Finalidad.</b> Detectar riesgos de seguridad en el equipo de trabajo. No es una evaluación de desempeño.</p>
<p><b>Qué se recolecta.</b> Hardware y sistema operativo; cuentas e inicios de sesión; procesos, servicios y conexiones; programas instalados;
nombres y ubicación de archivos riesgosos; estado del antivirus; accesos remotos (incluidos los destinos guardados); cuentas de correo, nube y navegador configuradas (solo el nombre de la cuenta) y programas de gestión; extensiones del navegador; comandos ejecutados que resulten sospechosos;
eventos de Windows de los últimos $($cfg.DiasEventos) días y claves del Registro; y las respuestas a una entrevista breve.</p>
<p><b>Qué no se recolecta.</b> Contraseñas, claves privadas, contenido de documentos o correos, ni historial de navegación.
Los registros de eventos de Windows se copian completos y podrían contener datos incidentales; solo se usan para esta finalidad.</p>
<p><b>Acceso y conservación.</b> Solo acceden las personas responsables de la revisión. La evidencia se borra a partir del <b>$borrado</b>.</p>
<p><b>Derechos.</b> Puede hacer preguntas, estar presente durante la revisión, pedir ver sus datos y retirar su consentimiento.</p>
<p>Leí y comprendí lo anterior y <b>acepto</b> que se realice la revisión.</p>
<p class="f">Firma: ______________________ &nbsp; Aclaración: ______________________ &nbsp; Fecha: ____________</p></html>
"@
$doc = Join-Path $script:Dir 'consentimiento-para-firmar.html'
$html | Out-File $doc -Encoding UTF8

if ($ArchivoFirmado) {
    if (-not (Test-Path -LiteralPath $ArchivoFirmado -PathType Leaf)) { throw "No existe el consentimiento firmado: $ArchivoFirmado" }
    Copy-Item -LiteralPath $ArchivoFirmado -Destination $script:Dir
} elseif ($NoInteractivo) {
    throw 'En modo no interactivo debe indicar -ArchivoFirmado con el consentimiento escaneado.'
} else {
    Write-Host "  Documento para imprimir y firmar: $doc" -ForegroundColor Yellow
    Start-Process $doc -ErrorAction SilentlyContinue
    if ((Read-Host '  Cuando la persona haya firmado, escriba FIRMADO (otra respuesta cancela)') -cne 'FIRMADO') { throw 'Sin consentimiento firmado. Revisión cancelada; no se recolectó información.' }
}
Guardar-Json (Join-Path $Carpeta 'consentimiento.json') ([pscustomobject]@{
    Persona = $persona; Responsable = $responsable; Equipo = $env:COMPUTERNAME; Fecha = (Get-Date -Format 'yyyy-MM-dd HH:mm'); BorrarDesde = $borrado })
Terminar-Paso
