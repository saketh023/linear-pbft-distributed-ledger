@echo off
REM start_servers.bat
REM Batch script to start all 7 PBFT server nodes

echo Starting all 7 PBFT server nodes...
echo.

REM Start each node in a new cmd window using the compiled executable
start "PBFT Node 1 - Port 50051" cmd /k "echo PBFT Node 1 && echo Port: 50051 && echo. && server.exe -id 1"
timeout /t 1 /nobreak >nul

start "PBFT Node 2 - Port 50052" cmd /k "echo PBFT Node 2 && echo Port: 50052 && echo. && server.exe -id 2"
timeout /t 1 /nobreak >nul

start "PBFT Node 3 - Port 50053" cmd /k "echo PBFT Node 3 && echo Port: 50053 && echo. && server.exe -id 3"
timeout /t 1 /nobreak >nul

start "PBFT Node 4 - Port 50054" cmd /k "echo PBFT Node 4 && echo Port: 50054 && echo. && server.exe -id 4"
timeout /t 1 /nobreak >nul

start "PBFT Node 5 - Port 50055" cmd /k "echo PBFT Node 5 && echo Port: 50055 && echo. && server.exe -id 5"
timeout /t 1 /nobreak >nul

start "PBFT Node 6 - Port 50056" cmd /k "echo PBFT Node 6 && echo Port: 50056 && echo. && server.exe -id 6"
timeout /t 1 /nobreak >nul

start "PBFT Node 7 - Port 50057" cmd /k "echo PBFT Node 7 && echo Port: 50057 && echo. && server.exe -id 7"

echo.
echo All 7 nodes started successfully!
echo.
echo To stop all servers, run: stop_servers.bat
