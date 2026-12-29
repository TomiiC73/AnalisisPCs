# Paso 9: hábitos inseguros, cada uno con su mejora.
param([Parameter(Mandatory)][string]$Carpeta)
. (Join-Path $PSScriptRoot '..\lib\Comun.ps1')
Iniciar-Paso $Carpeta 9 'Habitos'
$lista = New-Object System.Collections.ArrayList
function Habito($Sev, $Practica, $Evidencia, $Mejora, [switch]$YaInformado) {
    [void]$lista.Add([pscustomobject]@{ Practica = $Practica; Evidencia = $Evidencia; Mejora = $Mejora })
    if (-not $YaInformado) { Nuevo-Hallazgo $Sev $Practica $Evidencia $Mejora }
}
# Lo ya detectado en pasos anteriores se lista como hábito sin duplicar el hallazgo.
foreach ($f in Get-ChildItem (Join-Path $Carpeta '_datos') -Filter 'paso0[2-8].json') {
    foreach ($h in (Leer-Json $f.FullName).Hallazgos) {
        if ($h.Titulo -match 'pirata|administradora|compartida|sin MFA|archivos con contraseñas|P2P|desactualizados|pendientes|Acceso remoto no') { Habito $h.Severidad $h.Titulo $h.Detalle $h.Accion -YaInformado }
    }
}
$e = Leer-Json (Join-Path $Carpeta '_datos\entrevista.json')
if ($e) {
    if (Es-No $e.MfaCorreo) { Habito Alta 'Correo sin MFA' 'Entrevista' 'Activar el segundo factor en el correo.' }
    if (Es-Si $e.ClavesNavegador) { Habito Alta 'Claves guardadas en el navegador' 'Entrevista' 'Pasarlas a un gestor de contraseñas y borrarlas del navegador.' }
    if (Es-Si $e.ReutilizaClaves) { Habito Alta 'Reutiliza contraseñas' 'Entrevista' 'Usar una clave distinta por sitio con un gestor.' }
    if (Es-No $e.GestorClaves) { Habito Baja 'No usa gestor de contraseñas' 'Entrevista' 'Proveer un gestor de contraseñas.' }
    if (Es-Si $e.UsoPersonal) { Habito Media 'Uso personal o familiar del equipo' 'Entrevista' 'Separar el uso laboral del personal.' }
    if (Es-No $e.CopiasSeguridad) { Habito Alta 'Sin copias de seguridad' 'Entrevista' 'Configurar una copia automática y probar la restauración.' }
    $sr = @($e.PSObject.Properties | Where-Object Value -eq 'Sin responder'); if ($sr) { [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = 9; Control = 'Entrevista'; Motivo = "Sin responder: $($sr.Name -join ', ')" }) }
} else { [void]$script:NoVerificado.Add([pscustomobject]@{ Paso = 9; Control = 'Entrevista'; Motivo = 'Falta el paso 2' }) }

Intentar 'Claves en el navegador' {
    Guardar-Csv 'almacenes-navegador' @(foreach ($p in Obtener-Perfiles) {
        # Solo se comprueba que exista el archivo; no se abre. En Chrome y Edge existe aunque no haya claves.
        Get-ChildItem "$($p.Ruta)\AppData\Local\Google\Chrome\User Data\*\Login Data", "$($p.Ruta)\AppData\Local\Microsoft\Edge\User Data\*\Login Data", "$($p.Ruta)\AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json" -Force -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Usuario = $p.Usuario; Archivo = $_.FullName; TamanoKB = [math]::Round($_.Length / 1KB) } } })
}
Intentar 'Inicio de sesión automático' {
    $w = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
    if ("$($w.GetValue('AutoAdminLogon'))" -eq '1') { Habito Alta 'Inicio de sesión automático' "$($w.GetValue('DefaultUserName'))" 'Desactivarlo para que siempre se pida la clave.' }
    if ($w.GetValueNames() -contains 'DefaultPassword') { Habito Critica 'Contraseña en texto plano en el Registro' 'Winlogon\DefaultPassword (no se copió)' 'Borrar el valor y cambiar la contraseña.' }
}
Intentar 'Control de cuentas (UAC)' {
    $u = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
    if ($u.EnableLUA -eq 0) { Habito Critica 'UAC desactivado' 'EnableLUA=0' 'Activar UAC y reiniciar.' }
    elseif ($u.ConsentPromptBehaviorAdmin -eq 0) { Habito Alta 'UAC no pide confirmación' 'ConsentPromptBehaviorAdmin=0' 'Restaurar el aviso de UAC.' }
}
Intentar 'Bloqueo de pantalla' {
    $m = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').InactivityTimeoutSecs
    foreach ($p in Obtener-Perfiles | Where-Object Cargado) {
        $d = Get-ItemProperty "$($p.Registro)\Control Panel\Desktop" -ErrorAction SilentlyContinue
        $prot = ($d.ScreenSaveActive -eq '1' -and $d.ScreenSaverIsSecure -eq '1' -and [int]$d.ScreenSaveTimeOut -le 900)
        if (-not $prot -and -not ($m -gt 0 -and $m -le 900)) { Habito Baja 'Sin bloqueo automático configurado' $p.Usuario 'Bloquear la pantalla tras 10 a 15 minutos y usar Win+L al levantarse.' }
    }
}
Intentar 'Licencia de Windows' {
    $l = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop | Select-Object -First 1
    if (-not $l -or $l.LicenseStatus -ne 1) { Habito Media 'Windows sin activar' "Estado $($l.LicenseStatus)" 'Regularizar la licencia.' }
    $k = "$($l.KeyManagementServiceMachine) $((Get-CimInstance SoftwareLicensingService).KeyManagementServiceMachine)".Trim()
    if ($k) { Habito Media 'Windows activado con servidor KMS' $k 'Confirmar que el servidor sea de la empresa; si no, es una activación pirata.' }
}
Intentar 'SMB versión 1' { if ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { Habito Alta 'SMBv1 habilitado' $env:COMPUTERNAME 'Desactivar SMBv1.' } }
Guardar-Csv 'habitos' $lista
Terminar-Paso
