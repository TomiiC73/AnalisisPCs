# Paso 2: persona, cuentas, permisos e inicios de sesión.
param([Parameter(Mandatory)][string]$Carpeta, [int]$Dias = 60)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 2 'Usuarios'
$activo = Intentar 'Usuario con sesión abierta' { Obtener-UsuarioActivo }
$admins = @(Intentar 'Administradores locales' { Obtener-Administradores })
Guardar-Csv 'administradores' $admins

$cuentas = @(Intentar 'Cuentas locales' {
    Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, SID, PasswordRequired, PasswordLastSet, PasswordExpires, LastLogon, PrincipalSource, Description })
Guardar-Csv 'cuentas-locales' $cuentas
foreach ($c in $cuentas | Where-Object Enabled) {
    if (-not $c.PasswordRequired) { Nuevo-Hallazgo Alta 'Cuenta que admite contraseña vacía' $c.Name 'Exigir contraseña en la cuenta o deshabilitarla.' }
    if ("$($c.SID)" -match '-500$') { Nuevo-Hallazgo Media 'Administrador integrado habilitado' $c.Name 'Deshabilitar la cuenta integrada y usar una cuenta administrativa nominal.' }
    if ("$($c.SID)" -match '-501$') { Nuevo-Hallazgo Alta 'Cuenta Invitado habilitada' $c.Name 'Deshabilitar la cuenta Invitado.' }
}
$perfiles = @(Intentar 'Perfiles de usuario' { Obtener-Perfiles })
Guardar-Csv 'perfiles' ($perfiles | Select-Object Usuario, SID, Ruta, UltimoUso, Cargado)

$sidActivo = ($perfiles | Where-Object Usuario -eq $activo | Select-Object -First 1).SID
if ($sidActivo -and ($admins.SID -contains $sidActivo)) {
    Nuevo-Hallazgo Alta 'Uso diario con cuenta administradora' $activo 'Pasar al usuario a cuenta estándar y crear una cuenta administrativa separada.'
}

$tipos = @{ '2' = 'Local'; '3' = 'Red'; '7' = 'Desbloqueo'; '10' = 'Escritorio remoto'; '11' = 'Credenciales en caché' }
$logons = @(Intentar 'Inicios de sesión (evento 4624)' {
    $ms = [int64]$Dias * 86400000
    $xp = "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= $ms]] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='3' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"
    try {
        Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction Stop | ForEach-Object {
            Contar-Evento
            if ((Prop-Evento $_ 4) -match '^S-1-(5-21|12-1)-') { [pscustomobject]@{ Fecha = $_.TimeCreated; Usuario = "$(Prop-Evento $_ 6)\$(Prop-Evento $_ 5)"; Tipo = $tipos[(Prop-Evento $_ 8)]; Origen = (Prop-Evento $_ 18) } }
        }
    } catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { throw } }
})
Guardar-Csv 'inicios-de-sesion' $logons
$resumen = @($logons | Group-Object Usuario, Tipo, Origen | Sort-Object Count -Descending | ForEach-Object {
    $f = @($_.Group | Sort-Object Fecha)
    [pscustomobject]@{ Usuario = $f[0].Usuario; Tipo = $f[0].Tipo; Origen = $f[0].Origen; Cantidad = $f.Count; Primero = $f[0].Fecha; Ultimo = $f[-1].Fecha; DeMadrugada = @($f | Where-Object { $_.Fecha.Hour -lt 6 }).Count } })
Guardar-Csv 'resumen-inicios' $resumen
$quienes = @($resumen.Usuario | Sort-Object -Unique)
if ($quienes.Count -gt 1) { Nuevo-Hallazgo Info 'Varias cuentas iniciaron sesión en el equipo' ($quienes -join ', ') 'Confirmar a quién pertenece cada cuenta.' }
$ext = @($resumen | Where-Object { $_.Tipo -in 'Red', 'Escritorio remoto' -and -not (Es-IpInterna $_.Origen) })
if ($ext) { Nuevo-Hallazgo Alta 'Ingresos desde direcciones de Internet' (Resumir ($ext | ForEach-Object { "$($_.Usuario) desde $($_.Origen) ($($_.Cantidad))" })) 'Confirmar cada origen; si no se reconoce, cambiar las claves y cerrar el acceso desde Internet.' }
$noche = @($logons | Where-Object { $_.Fecha.Hour -lt 6 })
if ($noche) { Nuevo-Hallazgo Baja 'Ingresos de madrugada' "$($noche.Count) entre las 0 y las 6 (ver resumen-inicios.csv)" 'Confirmar con la persona si trabajó en ese horario.' }

$union = Intentar 'Unión a dominio o Entra ID' {
    $t = @(dsregcmd.exe /status); $t | Out-File (Join-Path $script:Dir 'union-dominio.txt') -Encoding UTF8
    ($t | Where-Object { $_ -match '^\s*(AzureAdJoined|DomainJoined|WorkplaceJoined|DomainName|TenantName)\s*:' } | ForEach-Object { $_.Trim() -replace '\s+', ' ' }) -join '; '
}
Intentar 'Política de contraseñas' { net.exe accounts | Out-File (Join-Path $script:Dir 'politica-contrasenas.txt') -Encoding UTF8 }
$forma = Intentar 'Forma de acceso' {
    $g = "$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI' -ErrorAction Stop).LastLoggedOnProvider)"
    $n = @{ '{60B78E88-EAD8-445C-9CFD-0B87F74EA6CD}' = 'Contraseña'; '{D6886603-9D2F-4EB2-B667-1971041FA96B}' = 'PIN'; '{BEC09223-B018-416D-A0AC-523971B639F5}' = 'Huella'; '{8AF662BF-65A0-4D0A-A540-A338A999D36F}' = 'Rostro'; '{F8A1793B-7873-4046-B2A7-1F318747F427}' = 'Llave de seguridad' }[$g]
    if ($n) { $n } else { "Otro proveedor $g" }
}

$local = $cuentas | Where-Object { "$($_.SID)" -eq $sidActivo } | Select-Object -First 1
$tipo = if (-not $sidActivo) { 'No se pudo determinar' } elseif ($local) { if ("$($local.PrincipalSource)" -eq 'MicrosoftAccount') { 'Microsoft' } else { 'Local' } } elseif ($sidActivo -like 'S-1-12-1-*') { 'Entra ID' } else { 'Dominio' }
Dato 'Cuenta con la que trabaja' $activo 'Usuario con sesión abierta'
Dato 'Tipo de cuenta' "$tipo. $union" 'Cuentas locales', 'Perfiles de usuario'
Dato 'Permisos de administrador' "$(if ($sidActivo -and ($admins.SID -contains $sidActivo)) { 'Sí' } else { 'No figura en forma directa' }). Administradores: $(Resumir $admins.Miembro)" 'Administradores locales'
Dato 'Forma de acceso' $forma 'Forma de acceso'
Dato 'Cuentas compartidas o genéricas' "Cuentas habilitadas: $(Resumir ($cuentas | Where-Object Enabled).Name). Confirmar con la persona" 'Cuentas locales'
Terminar-Paso
