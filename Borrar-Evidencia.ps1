# Borra las revisiones cuya fecha acordada ya venció. Pide confirmación por cada una y deja constancia.
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([string]$Origen)
. (Join-Path $PSScriptRoot 'lib\Comun.ps1')
if (-not $Origen) { $Origen = Obtener-CarpetaResultados }
Write-Host "Carpeta: $Origen"
foreach ($d in Get-ChildItem -LiteralPath $Origen -Directory -ErrorAction Stop) {
    $f = Join-Path $d.FullName 'revision.json'
    if (-not (Test-Path -LiteralPath $f)) { $f = Join-Path $d.FullName 'consentimiento.json' } # revisiones de versiones anteriores
    if (-not (Test-Path -LiteralPath $f)) { continue }
    $c = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([datetime]$c.BorrarDesde -gt (Get-Date)) { Write-Host "$($d.Name): se conserva hasta $($c.BorrarDesde)"; continue }
    if ($PSCmdlet.ShouldProcess($d.FullName, 'Borrar definitivamente')) {
        Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction Stop
        [pscustomobject]@{ Revision = $d.Name; Acordado = $c.BorrarDesde; Borrado = (Get-Date -Format 'yyyy-MM-dd HH:mm'); Por = $env:USERNAME } | Export-Csv (Join-Path $Origen 'constancia-borrado.csv') -Append -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    }
}
