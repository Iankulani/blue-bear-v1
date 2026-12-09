@echo off
REM ============================================
REM BLUE-BEAR-V1 - Windows Installer
REM ============================================
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "VENV_DIR=%SCRIPT_DIR%.venv"

echo.
echo ============================================================
echo        BLUE-BEAR-V1 - Windows Installation
echo ============================================================
echo.

REM --- Check Python ---
python --version >nul 2>&1
if errorlevel 1 (
    echo [x] Python not found. Please install Python 3.8+ from https://python.org
    pause
    exit /b 1
)
python -c "import sys; sys.exit(0 if sys.version_info>=(3,8) else 1)" >nul 2>&1
if errorlevel 1 (
    echo [x] Python 3.8+ required.
    pause
    exit /b 1
)
echo [+] Python detected

REM --- Check admin ---
net session >nul 2>&1
if errorlevel 1 (
    echo [!] Not running as Administrator. Packet capture may fail.
    echo     Right-click install.bat and choose "Run as administrator" for full features.
) else (
    echo [+] Running as Administrator
)

REM --- Create venv ---
if not exist "%VENV_DIR%" (
    echo [+] Creating virtual environment...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [x] Failed to create virtual environment
        pause
        exit /b 1
    )
) else (
    echo [+] Virtual environment already exists
)

REM --- Activate venv ---
call "%VENV_DIR%\Scripts\activate.bat"
if errorlevel 1 (
    echo [x] Failed to activate virtual environment
    pause
    exit /b 1
)

REM --- Upgrade pip ---
echo [+] Upgrading pip...
python -m pip install --quiet --upgrade pip setuptools wheel

REM --- Install requirements ---
echo [+] Installing Python requirements...
pip install --quiet -r "%SCRIPT_DIR%requirements.txt"
if errorlevel 1 (
    echo [x] Failed to install requirements
    echo     If PyYAML or Scapy fails, install Visual C++ Build Tools:
    echo     https://visualstudio.microsoft.com/visual-cpp-build-tools/
    pause
    exit /b 1
)

REM --- Run requirements check ---
echo [+] Running requirements check...
python "%SCRIPT_DIR%requirements-check.py"

echo.
echo ============================================================
echo   Installation complete!
echo ============================================================
echo.
echo To run Blue-Bear-V1:
echo   cd /d "%SCRIPT_DIR%"
echo   .venv\Scripts\activate.bat
echo   python blue_bear_v1.py
echo.
echo Note: Use "Run as Administrator" for packet capture / DoS detection.
echo.
echo WARNING: Use only on systems you own or have permission to test.
echo.
pause
endlocal
