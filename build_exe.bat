@echo off
setlocal
cd /d "%~dp0"

set "LOG_FILE=%CD%\build_log.txt"
echo Building MiaoPasswordVault.exe > "%LOG_FILE%"

set "PYTHON_EXE="
if exist "..\.venv-build\Scripts\python.exe" (
  "..\.venv-build\Scripts\python.exe" --version >nul 2>nul
  if not errorlevel 1 set "PYTHON_EXE=..\.venv-build\Scripts\python.exe"
)
if exist "..\.venv\Scripts\python.exe" (
  "..\.venv\Scripts\python.exe" --version >nul 2>nul
  if not errorlevel 1 if not defined PYTHON_EXE set "PYTHON_EXE=..\.venv\Scripts\python.exe"
)
if not defined PYTHON_EXE (
  where python >nul 2>nul
  if not errorlevel 1 set "PYTHON_EXE=python"
)
if not defined PYTHON_EXE (
  if exist ".venv\Scripts\python.exe" set "PYTHON_EXE=.venv\Scripts\python.exe"
)

if not defined PYTHON_EXE (
  echo Python was not found. >> "%LOG_FILE%"
  echo Python was not found.
  pause
  exit /b 1
)

"%PYTHON_EXE%" -m pip install -r requirements.txt pyinstaller >> "%LOG_FILE%" 2>&1
if errorlevel 1 (
  echo Failed to install build requirements. See build_log.txt.
  pause
  exit /b 1
)

"%PYTHON_EXE%" -m PyInstaller --clean --onefile --windowed --name "MiaoPasswordVault" --icon "assets\miao_chan_icon.ico" --add-data "assets\miao_chan_icon.png;assets" --add-data "assets\miao_chan_icon.ico;assets" --add-data "assets\checkmark.png;assets" --add-data "assets\combo_arrow.png;assets" password_vault_qt.py >> "%LOG_FILE%" 2>&1
if errorlevel 1 (
  echo Build failed. See build_log.txt.
  pause
  exit /b 1
)

echo Done: dist\MiaoPasswordVault.exe
pause
