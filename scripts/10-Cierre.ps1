# Paso 10: clasifica hallazgos, valida la matriz y genera el informe con cinco acciones prioritarias.
param([Parameter(Mandatory)][string]$Carpeta, [switch]$NoInteractivo)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 10 'Cierre'
$orden = @{ Critica = 0; Alta = 1; Media = 2; Baja = 3; Info = 4 }
$h = @(); $nv = @(); $dat = @()
Mostrar-Control 'Clasificando hallazgos'
foreach ($n in 2..9) {
    $j = Leer-Json (Join-Path $Carpeta ('_datos\paso{0:00}.json' -f $n))
    if ($j) { $h += @($j.Hallazgos | Where-Object { $_ }); $nv += @($j.NoVerificado | Where-Object { $_ }); $dat += @($j.Datos | Where-Object { $_ }) }
    else { $nv += [pscustomobject]@{ Paso = $n; Control = 'Paso completo'; Motivo = 'No se ejecutó o se interrumpió' } }
}
$h = @($h | Sort-Object @{e = { $orden[$_.Severidad] } }, Paso, Titulo)
Guardar-Csv 'hallazgos' $h
Guardar-Csv 'no-verificado' $nv
Guardar-Csv 'datos-para-la-ficha' $dat
$acc = @($h | Where-Object { $_.Severidad -ne 'Info' } | Group-Object Titulo | ForEach-Object { [pscustomobject]@{ Orden = ($_.Group | ForEach-Object { $orden[$_.Severidad] } | Measure-Object -Minimum).Minimum; Severidad = $_.Group[0].Severidad; Titulo = $_.Name; Casos = $_.Count; Accion = $_.Group[0].Accion } } | Sort-Object Orden, @{e = 'Casos'; Descending = $true } | Select-Object -First 5)
Guardar-Csv 'acciones-prioritarias' $acc

$fm = Join-Path $Carpeta '06-Accesos\matriz-accesos.csv'; $matriz = @()
if ((Test-Path $fm) -and (Get-Content $fm -TotalCount 1 -Encoding UTF8) -match 'Persona') { $matriz = @(Import-Csv $fm -Delimiter ';' -Encoding UTF8) }
if ($matriz) {
    $matriz | Format-Table Sistema, Cuenta, MFA, Administrador -AutoSize | Out-Host
    if (Es-Si (Preguntar '¿La persona validó esta matriz de accesos? (s/n)' (-not $NoInteractivo))) { foreach ($m in $matriz) { $m.Validado = Fecha (Get-Date) 'dd/MM/yyyy' }; $matriz | Export-Csv $fm -NoTypeInformation -Encoding UTF8 -Delimiter ';' }
}
Mostrar-Control 'Armando el informe'
function E($t) { [Net.WebUtility]::HtmlEncode("$t") }
function Tabla($d, [string[]]$cols) {
    if (-not @($d).Count) { return '<p>Sin registros.</p>' }
    '<table><tr>' + (($cols | ForEach-Object { "<th>$(E $_)</th>" }) -join '') + '</tr>' + ((@($d) | ForEach-Object { $x = $_; "<tr class='$(E $x.Severidad)'>" + (($cols | ForEach-Object { "<td>$(E $x.$_)</td>" }) -join '') + '</tr>' }) -join "`n") + '</table>'
}
$c = Leer-Json (Join-Path $Carpeta 'revision.json'); $fi = Leer-Json (Join-Path $Carpeta '_datos\ficha.json'); $inf = Leer-Json (Join-Path $Carpeta '_datos\infostealer.json')
$ficha = @(if ($fi) { $fi.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Dato = $_.Name; Valor = $_.Value } } })
$cuenta = ($orden.Keys | Sort-Object { $orden[$_] } | ForEach-Object { $s = $_; "$s`: $(@($h | Where-Object Severidad -eq $s).Count)" }) -join ' &middot; '
$borrar = "$($c.BorrarDesde)"; if ($borrar -match '^(\d{4})-(\d\d)-(\d\d)') { $borrar = "$($Matches[3])/$($Matches[2])/$($Matches[1])" }
# Lo que no se puede saber desde el equipo.
$manual = 'Dueño del equipo (empresa o personal)', 'Quién más usa el equipo', 'Cuentas o contraseñas compartidas', 'Sistemas web que usa, con qué cuenta y si tienen MFA', 'Quién autorizó cada acceso remoto', 'Credenciales filtradas (Have I Been Pwned)', 'Guarda claves en el navegador', 'Repite contraseñas', 'Usa el equipo para cosas personales o lo presta', 'De quién son las memorias USB', 'Copias de seguridad: dónde y cada cuánto', 'Matriz de accesos validada por la persona (fecha)'
$ri = if ($inf) { "$($inf.Resultado) $(if ($inf.Nota) { "($($inf.Nota))" })" } else { 'No evaluado' }
@"
<!doctype html><html lang="es"><meta charset="utf-8"><title>Informe $(E $c.Ficha) $env:COMPUTERNAME</title>
<style>body{font:11pt Calibri,sans-serif;max-width:28cm;margin:1cm auto;padding:0 1cm;color:#222}table{border-collapse:collapse;width:100%;margin-bottom:1cm}td,th{border:1px solid #bbb;padding:5px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#eee;white-space:nowrap}
.mano td:first-child{width:45%}.mano td{height:1.4em}
.Critica td:first-child{border-left:7px solid #a00}.Alta td:first-child{border-left:7px solid #e06000}.Media td:first-child{border-left:7px solid #d9a800}.Baja td:first-child{border-left:7px solid #4080c0}</style>
<h1>Informe de seguridad: $(E $c.Ficha)</h1>
<p><b>Máquina:</b> $(E $env:COMPUTERNAME) &middot; <b>Persona:</b> $(E $c.Persona) &middot; <b>Auditor:</b> $(E $c.Auditor) &middot; <b>Fecha:</b> $(Fecha (Get-Date) 'dd/MM/yyyy') &middot; <b>Borrar evidencia desde:</b> $(E $borrar)<br><b>Autorización de la revisión:</b> $(E $c.Autorizacion)</p>
<p><b>Infostealers:</b> $(E $ri)<br><b>Hallazgos:</b> $cuenta</p>
<p>Los resultados automáticos son preliminares: el auditor debe revisarlos antes de entregar el informe.</p>
<h2>Cinco acciones prioritarias</h2>$(Tabla $acc @('Severidad','Titulo','Casos','Accion'))
<h2>Para completar a mano</h2><table class="mano">$(($manual | ForEach-Object { "<tr><td>$(E $_)</td><td></td></tr>" }) -join '')</table>
<h2>Datos para la ficha</h2><p>También en <code>10-Cierre\datos-para-la-ficha.csv</code>, que se abre con Excel.</p>$(Tabla $dat @('Paso','Control','Valor'))
<h2>Controles sin verificar</h2>$(Tabla $nv @('Paso','Control','Motivo'))
<h2>Hallazgos</h2>$(Tabla $h @('Severidad','Paso','Titulo','Detalle','Accion'))
<h2>Matriz de accesos</h2>$(Tabla $matriz @('Persona','Usuario','Sistema','Cuenta','MFA','Administrador','Origen','Validado'))
<h2>Ficha técnica</h2>$(Tabla $ficha @('Dato','Valor'))</html>
"@ | Out-File (Join-Path $Carpeta 'INFORME.html') -Encoding UTF8
Mostrar-Control 'Calculando huellas SHA-256'
$man = Join-Path $Carpeta 'manifiesto-sha256.csv'
Get-ChildItem -LiteralPath $Carpeta -Recurse -File | Where-Object FullName -ne $man | Get-FileHash -Algorithm SHA256 | Select-Object Hash, Path | Export-Csv $man -NoTypeInformation -Encoding UTF8 -Delimiter ';'
Write-Host "`nInforme: $(Join-Path $Carpeta 'INFORME.html')" -ForegroundColor Green
