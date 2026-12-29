@echo off
title Auditoria de seguridad
if not exist "%~dp0Ejecutar-Auditoria.ps1" (
  echo Falta Ejecutar-Auditoria.ps1. Extraiga el ZIP completo y abra este archivo desde esa carpeta.
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Ejecutar-Auditoria.ps1" -Pausa %*
if errorlevel 1 pause
