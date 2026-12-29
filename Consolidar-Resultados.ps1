# Une los hallazgos y las matrices de todos los equipos auditados en dos CSV. Usa el pendrive si está conectado.
param([string]$Origen)
. (Join-Path $PSScriptRoot 'lib\Comun.ps1')
if (-not $Origen) { $Origen = Obtener-CarpetaResultados }
Write-Host "Carpeta: $Origen"
$h = @(); $m = @()
foreach ($d in Get-ChildItem -LiteralPath $Origen -Directory -ErrorAction Stop) {
    $f = Join-Path $d.FullName '10-Cierre\hallazgos.csv'
    if (Test-Path $f) { $h += Import-Csv $f -Delimiter ';' -Encoding UTF8 | Where-Object Titulo | Select-Object @{n = 'Revision'; e = { $d.Name } }, * } else { Write-Warning "Sin cierre: $($d.Name)" }
    $f = Join-Path $d.FullName '06-Accesos\matriz-accesos.csv'
    if (Test-Path $f) { $m += Import-Csv $f -Delimiter ';' -Encoding UTF8 | Where-Object Sistema | Select-Object @{n = 'Revision'; e = { $d.Name } }, * }
}
$h | Export-Csv (Join-Path $Origen 'consolidado-hallazgos.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
$m | Export-Csv (Join-Path $Origen 'consolidado-matriz.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
$h | Group-Object Severidad, Titulo | Sort-Object Count -Descending | Select-Object Count, Name -First 20 | Format-Table -AutoSize
