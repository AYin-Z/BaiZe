@echo off
setlocal EnableExtensions
rem ============================================================
rem  Replace ARTEX\baize.exe with the frontend-embedded build.
rem  Usage: double-click (self-elevates via UAC).
rem ============================================================

net session >nul 2>&1
if errorlevel 1 (
  echo [ELEVATE] Requesting administrator...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

set ROOT=%~dp0
echo [1/5] Stopping BAIZE service...
sc stop BAIZE >nul 2>&1
taskkill /F /IM baize.exe >nul 2>&1
timeout /t 3 /nobreak >nul

echo [2/5] Backing up current binary...
copy /Y "%ROOT%baize.exe" "%ROOT%baize.exe.stub.bak" >nul
if errorlevel 1 echo   WARN: backup failed

echo [3/5] Copying frontend-embedded build (desktop\baize.exe)...
copy /Y "%ROOT%desktop\baize.exe" "%ROOT%baize.exe" >nul
if errorlevel 1 (
  echo   ERROR: copy failed
  pause
  exit /b 1
)

echo [4/5] Starting BAIZE service...
sc start BAIZE >nul 2>&1
timeout /t 5 /nobreak >nul

echo [5/5] Verifying...
for /f "delims=" %%i in ('curl -s -o nul -w "%%{http_code}" --max-time 5 http://127.0.0.1:8787/api/health') do echo   /api/health = %%i
curl -s --max-time 5 http://127.0.0.1:8787/ | findstr /i "<html" >nul
if not errorlevel 1 (echo   root = HTML  (frontend OK)) else (echo   root = NO HTML  (still stub!)
)
echo.
echo DONE. Open http://127.0.0.1:8787 in a browser to confirm.
pause