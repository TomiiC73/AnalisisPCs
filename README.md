# Análisis de seguridad de PCs Windows 10 y 11

Scripts de PowerShell para los pasos 2 a 10 de la auditoría. Leen información; no cambian la configuración del equipo. Funcionan con el PowerShell 5.1 incluido en Windows.

## Uso

El usuario debe estar presente y el equipo **sin reiniciar**.

### Con un solo comando

1. Descomprima el programa en el pendrive llamado **PS3**, en la carpeta que quiera.
2. Conecte el pendrive a la PC, abra el cmd o PowerShell como administrador y pegue esto. No importa en qué carpeta esté ni la letra del pendrive:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "Set-Variable p ([IO.DriveInfo]::GetDrives() | Where-Object IsReady | Where-Object VolumeLabel -eq PS3 | ForEach-Object Name | Get-ChildItem -Recurse -Depth 3 -Filter EJECUTAR-AUDITORIA.cmd -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1); if (Get-Variable p -ValueOnly) { & (Get-Variable p -ValueOnly).FullName } else { 'No encuentro el programa en el pendrive PS3' }"
```

3. Escriba el número de ficha, la persona que usa el equipo y el auditor.

También puede abrir el pendrive y hacer doble clic en `EJECUTAR-AUDITORIA.cmd`. En el comando, las opciones van después de `.FullName`, por ejemplo `.FullName -BusquedaCompleta`.

La copia del pendrive no se actualiza sola: para tener la última versión, descargue de nuevo el ZIP. Si un equipo da indicios de malware, vuelva a copiar el programa antes de seguir con el próximo, porque el pendrive pudo quedar alterado.

### Sin copiar el programa al pendrive

Este otro comando descarga la última versión en `C:\AnalisisPcs` y la ejecuta, también desde el cmd o PowerShell. Necesita Internet y Windows 11, o Windows 10 versión 1803 o posterior. Las opciones van al final, antes de la última comilla:

```bat
cmd /c "md C:\AnalisisPcs 2>nul & curl -fL -o C:\AnalisisPcs\a.zip https://github.com/TomiiC73/AnalisisPCs/archive/refs/heads/main.zip && tar -xf C:\AnalisisPcs\a.zip -C C:\AnalisisPcs --strip-components=1 && C:\AnalisisPcs\EJECUTAR-AUDITORIA.cmd"
```

El informe se abre solo al terminar. También se puede ejecutar desde PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1
```

El usuario auditado debe tener su sesión iniciada, aunque la elevación use otra cuenta.

Los resultados se guardan en el pendrive, con una carpeta por equipo que lleva el número de ficha:

```
PS3 (E:)\Resultados\PC-01\INFORME.html
PS3 (E:)\Resultados\PC-02\INFORME.html
```

El programa busca el pendrive por su nombre, sin importar la letra. Si no está conectado, avisa y guarda en la carpeta `Resultados` del programa. Si la ficha ya existe, agrega la fecha al nombre para no pisar la revisión anterior. Para usar otro nombre de pendrive, cambie `Pendrive` en `config.json`. Como los resultados tienen datos personales, conviene cifrar el pendrive con BitLocker.

Para retomar una revisión:

```powershell
powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1 -Continuar .\Resultados\PC-01 -Pasos "8,9,10"
```

La búsqueda de archivos riesgosos se corta a los 5 minutos y empieza por lo más expuesto (Escritorio, Descargas, OneDrive, Documentos y Temp). Si se corta, el informe dice "Búsqueda de archivos incompleta" y qué faltó. `-MinutosArchivos 15` cambia el límite y `-BusquedaCompleta` lo quita.

`-ConPreguntas` agrega preguntas sobre sistemas web, MFA, credenciales filtradas y la validación de la matriz; sin esa opción quedan como pendientes. Las barras muestran la etapa, el control en curso y el detalle, con el tiempo transcurrido. `-SinInternet` omite las consultas a winget, Windows Update y la hora oficial (time.windows.com). La consulta a winget acepta los términos de su origen de paquetes.

## Configuración opcional

No hace falta configurar nada: el escaneo detecta las herramientas remotas, las cuentas de correo y nube, las VPN, los destinos remotos, las bases ODBC y los programas de gestión. En `config.json` puede fijar el nombre de la empresa, los días de eventos y de retención, sistemas que quiera preguntar siempre y herramientas remotas autorizadas (por ejemplo `["AnyDesk"]`). Sin esa lista, todo acceso remoto se informa como "sin confirmar".

## El informe

`INFORME.html` incluye las cinco acciones prioritarias, una lista **Para completar a mano** con lo que no se puede saber desde el equipo y **Datos para la ficha**, un resumen por paso para copiar a la planilla. Los detalles están en los `.csv` de cada carpeta.

## Qué cubre cada paso

El paso 4 se ejecuta primero, porque los procesos y las conexiones cambian todo el tiempo.

| Paso | Script | Parte manual |
|---|---|---|
| 1. Consentimiento | No se ejecuta | Cubierto por el contrato firmado con la empresa; conservar una copia |
| 2. Usuarios | `02-Usuarios.ps1` | Lista "Para completar a mano" del informe |
| 3. Equipo | `03-Equipo.ps1` | |
| 4. Procesos y servicios | `04-Procesos.ps1` | Revisar lo marcado |
| 5. Programas, archivos y antivirus | `05-Programas.ps1` | Revisar lo marcado |
| 6. Accesos | `06-Accesos.ps1` | Agregar sistemas web y confirmar MFA (`-ConPreguntas`) |
| 7. Eventos y Registro | `07-Eventos.ps1` | Revisar el resumen |
| 8. Infostealers | `08-Infostealers.ps1` | Consultar credenciales filtradas y confirmar indicios |
| 9. Hábitos | `09-Habitos.ps1` | |
| 10. Cierre | `10-Cierre.ps1` | Validar la matriz, revisar y entregar el informe |

`Consolidar-Resultados.ps1` junta los hallazgos de varios equipos. `Borrar-Evidencia.ps1` borra las revisiones vencidas, con confirmación. Los dos usan el pendrive si está conectado; con `-Origen` se elige otra carpeta.

## Límites

- Un hallazgo es algo para revisar, no una prueba de infección. "Sin evidencia" tampoco garantiza que el equipo esté limpio.
- Lo que no se pudo leer aparece en **Controles sin verificar**, nunca como correcto.
- Windows puede no conservar 60 días de eventos: vea `07-Eventos\cobertura.csv`.
- No se leen contraseñas ni el contenido de documentos. De las llaves SSH se mira solo el encabezado, para saber si tienen frase de contraseña, y de AnyDesk y TeamViewer solo si hay una clave fija configurada; nada de eso se copia. Los comandos se guardan con los secretos ocultos en lo posible; los `.evtx` se copian completos y pueden contener datos sensibles.
- Los sistemas que se usan solo desde el navegador no se detectan, porque no se lee el historial. Tampoco se puede saber desde la PC si una cuenta tiene MFA.

**No suba `Resultados/` al repositorio.** Contiene datos personales y está excluida en `.gitignore`.
