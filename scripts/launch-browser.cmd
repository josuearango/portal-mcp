@echo off
rem Start the dedicated portal-mcp browser on Windows (no Python needed).
rem Usage: launch-browser.cmd [port] [profile folder]
rem   Defaults: port 9222, profile %USERPROFILE%\.portal-mcp\chrome-profile
rem Sign in to your portals in the window that opens, then leave it open (minimized is fine).
setlocal
set "PORT=%~1"
if "%PORT%"=="" set "PORT=9222"
set "PROFILE=%~2"
if "%PROFILE%"=="" set "PROFILE=%USERPROFILE%\.portal-mcp\chrome-profile"

set "CHROME=%PORTAL_MCP_CHROME%"
if "%CHROME%"=="" if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" set "CHROME=%ProgramFiles%\Google\Chrome\Application\chrome.exe"
if "%CHROME%"=="" if exist "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" set "CHROME=%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"
if "%CHROME%"=="" if exist "%LocalAppData%\Google\Chrome\Application\chrome.exe" set "CHROME=%LocalAppData%\Google\Chrome\Application\chrome.exe"
if "%CHROME%"=="" if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" set "CHROME=%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
if "%CHROME%"=="" (
  echo Chrome or Edge not found. Set PORTAL_MCP_CHROME to the browser's full path.
  exit /b 1
)

if not exist "%PROFILE%" mkdir "%PROFILE%"
start "" "%CHROME%" --user-data-dir="%PROFILE%" --remote-debugging-port=%PORT% --remote-debugging-address=127.0.0.1 --no-first-run --no-default-browser-check
echo Started the portal-mcp browser on 127.0.0.1:%PORT% (profile: %PROFILE%).
endlocal
