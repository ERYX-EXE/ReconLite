@echo off
setlocal
cd /d C:\ReconLite

echo ================================================
echo ReconLite - Windows Sandbox
echo ================================================
echo This is a disposable Windows Sandbox session.
echo The project folder is mounted read-only.
echo Reports are written only to C:\ReconLiteOutput.
echo.

where py >nul 2>nul
if errorlevel 1 (
    echo Python was not found inside Windows Sandbox.
    echo Install Python 3.10+ INSIDE THIS SANDBOX, then run this file again.
    echo Opening the official Python downloads page...
    start "" https://www.python.org/downloads/windows/
    pause
    exit /b 1
)

py -3 --version
if errorlevel 1 (
    echo Python 3.10+ is required.
    pause
    exit /b 1
)

echo.
echo Installing ReconLite dependencies inside the sandbox...
py -3 -m pip install --user --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed. Check the sandbox internet connection.
    pause
    exit /b 1
)

echo.
echo Starting ReconLite. Reports go to C:\ReconLiteOutput.
echo Do not open unknown links from the report inside your normal Windows session.
echo.
py -3 main.py --out C:\ReconLiteOutput
pause
endlocal
