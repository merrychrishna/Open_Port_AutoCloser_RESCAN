@echo off
setlocal
 title OPEN PORT AUTO-CLOSER - RESCAN EDITION
set "SCRIPT=%~dp0Open_Port_AutoCloser_RESCAN.ps1"
if not exist "%SCRIPT%" (
 echo ERROR: Could not find:
 echo "%SCRIPT%"
 echo Keep this BAT file beside the PS1 file.
 pause
 exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
endlocal
