@echo off
title zond (Windows)
if not exist "%~dp0zond-windows.ps1" (
  echo [zond] zond-windows.ps1 not found next to this file.
  echo Put zond-windows.bat and zond-windows.ps1 in the same folder.
  echo.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0zond-windows.ps1" %*
if %errorlevel%==99 exit /b 0
echo.
pause
