@echo off
title Parallel Encryptor GUI Launcher
echo ===================================================
echo     Parallel Encryptor - GUI Launcher
echo ===================================================
echo.
echo [1/3] Configuring environment paths...
set "PATH=C:\Program Files\nodejs;C:\msys64\ucrt64\bin;%PATH%"

echo [2/3] Checking Node.js installation...
node -v >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Node.js is not detected.
    echo Please install Node.js or run the installation command.
    pause
    exit /b 1
)

echo [2.5/3] Stopping any running server instances on port 3000...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :3000 ^| findstr LISTENING') do taskkill /f /pid %%a >nul 2>&1

echo [3/3] Launching web browser and starting server...
cd gui
:: Wait 1 second to give the server a moment to bind, then open browser
start http://localhost:3000
node server.js
pause
