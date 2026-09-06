@echo off
REM Start the UniFi Support File Analyzer on Windows.
setlocal
cd /d "%~dp0"
where bun >nul 2>nul || (
  echo This tool needs Bun. Install it from https://bun.com, e.g. in PowerShell:
  echo   powershell -c "irm bun.com/install.ps1 ^| iex"
  exit /b 1
)
bun install >nul 2>nul
bun run.ts %*
endlocal
