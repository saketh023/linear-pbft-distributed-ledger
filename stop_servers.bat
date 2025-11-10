@echo off
REM stop_servers.bat
REM Batch script to stop all running PBFT server nodes

echo Stopping all PBFT server nodes...
echo.

REM Kill all server.exe processes first
taskkill /F /IM server.exe 2>nul

REM Also kill any go.exe processes that might be compiling/running
taskkill /F /IM go.exe 2>nul

if %errorlevel% equ 0 (
    echo All server nodes stopped!
) else (
    echo No running server processes found.
)
echo.
