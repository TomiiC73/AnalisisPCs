# Análisis de seguridad de PCs Windows 10 y 11

Scripts de PowerShell para los pasos 2 a 10 de la auditoría. Leen información; no cambian la configuración del equipo. Funcionan con el PowerShell 5.1 incluido en Windows.

## Uso

1. Copie la carpeta al equipo o a una unidad NTFS cifrada.
2. Con el usuario presente y **sin reiniciar**, abra PowerShell como administrador en la carpeta y ejecute:

```powershell
powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1
```

Al empezar muestra el nombre de la máquina y pide solo tres datos: número de ficha, persona que usa el equipo y auditor.

El usuario auditado debe tener su sesión iniciada, aunque la elevación use otra cuenta. El resultado queda en `Resultados\FICHA_FECHA\INFORME.html`.

Para retomar una revisión:

```powershell
powershell -ExecutionPolicy Bypass -File .\Ejecutar-Auditoria.ps1 -Continuar .\Resultados\FICHA_FECHA -Pasos "8,9,10"
```

`-ConPreguntas` agrega preguntas sobre sistemas web, MFA, credenciales filtradas y la validación de la matriz; sin esa opción quedan como pendientes. Las barras muestran la etapa, el control en curso y el detalle, con el tiempo transcurrido. `-SinInternet` omite las consultas a winget y Windows Update. La consulta a winget acepta los términos de su origen de paquetes.

## Configuración opcional

No hace falta configurar nada: el escaneo detecta las herramientas remotas, las cuentas de correo y nube, las VPN, los destinos remotos, las bases ODBC y los programas de gestión. En `config.json` puede fijar el nombre de la empresa, los días de eventos y de retención, sistemas que quiera preguntar siempre y herramientas remotas autorizadas (por ejemplo `["AnyDesk"]`). Sin esa lista, todo acceso remoto se informa como "sin confirmar".

## Qué cubre cada paso

| Paso | Script | Parte manual |
|---|---|---|
| 1. Consentimiento | No se ejecuta | Cubierto por el contrato firmado con la empresa; conservar una copia |
| 2. Usuarios | `02-Usuarios.ps1` | Entrevista, fuera del script |
| 3. Equipo | `03-Equipo.ps1` | |
| 4. Procesos y servicios | `04-Procesos.ps1` | Revisar lo marcado |
| 5. Programas, archivos y antivirus | `05-Programas.ps1` | Revisar lo marcado |
| 6. Accesos | `06-Accesos.ps1` | Agregar sistemas web y confirmar MFA (`-ConPreguntas`) |
| 7. Eventos y Registro | `07-Eventos.ps1` | Revisar el resumen |
| 8. Infostealers | `08-Infostealers.ps1` | Consultar credenciales filtradas y confirmar indicios |
| 9. Hábitos | `09-Habitos.ps1` | |
| 10. Cierre | `10-Cierre.ps1` | Validar la matriz, revisar y entregar el informe |

`Consolidar-Resultados.ps1` junta los hallazgos de varios equipos. `Borrar-Evidencia.ps1` borra las revisiones vencidas, con confirmación.

## Límites

- Un hallazgo es algo para revisar, no una prueba de infección. "Sin evidencia" tampoco garantiza que el equipo esté limpio.
- Lo que no se pudo leer aparece en **Controles sin verificar**, nunca como correcto.
- Windows puede no conservar 60 días de eventos: vea `07-Eventos\cobertura.csv`.
- No se leen contraseñas, llaves privadas ni el contenido de documentos. Los comandos se guardan con los secretos ocultos en lo posible; los `.evtx` se copian completos y pueden contener datos sensibles.
- Los sistemas que se usan solo desde el navegador no se detectan, porque no se lee el historial. Tampoco se puede saber desde la PC si una cuenta tiene MFA.

**No suba `Resultados/` al repositorio.** Contiene datos personales y está excluida en `.gitignore`.
