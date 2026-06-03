@echo off
setlocal
cd /d "%~dp0"

set "PYTHON_EXE="
if exist "..\.venv\Scripts\python.exe" (
  "..\.venv\Scripts\python.exe" --version >nul 2>nul
  if not errorlevel 1 set "PYTHON_EXE=..\.venv\Scripts\python.exe"
)
if not defined PYTHON_EXE (
  where python >nul 2>nul
  if not errorlevel 1 set "PYTHON_EXE=python"
)

if not defined PYTHON_EXE (
  echo Python was not found.
  echo Install Python or create a venv, then run:
  echo   pip install -r requirements.txt
  pause
  exit /b 1
)

"%PYTHON_EXE%" -c "import PyQt6, cryptography" >nul 2>nul
if errorlevel 1 (
  echo Installing required packages...
  "%PYTHON_EXE%" -m pip install -r requirements.txt
  if errorlevel 1 (
    echo Failed to install dependencies.
    pause
    exit /b 1
  )
)

"%PYTHON_EXE%" password_vault_qt.py
