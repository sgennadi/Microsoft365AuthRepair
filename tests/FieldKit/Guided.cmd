@echo off
setlocal EnableExtensions DisableDelayedExpansion
if not exist "%ProgramFiles%\PowerShell\7\pwsh.exe" (
  echo PowerShell 7.2 or later is required. Install it separately.
  pause
  exit /b 2
)
"%ProgramFiles%\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -File "%~dp0Run-TenantFreePilot.ps1" -Guided
set "RESULT=%ERRORLEVEL%"
echo.
echo Exit code: %RESULT%
pause
exit /b %RESULT%
