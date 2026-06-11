@echo off
setlocal
cd /d "%~dp0"

set "STREAMLIT_PORT=8511"
set "PYTHON_EXE="
where python >nul 2>nul
if %errorlevel%==0 set "PYTHON_EXE=python"

if not defined PYTHON_EXE (
  where py >nul 2>nul
  if %errorlevel%==0 set "PYTHON_EXE=py -3"
)

if not defined PYTHON_EXE (
  if exist "%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" (
    set "PYTHON_EXE=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
  )
)

if not defined PYTHON_EXE (
  echo Python was not found. Please install Python 3.9+ or add it to PATH.
  pause
  exit /b 1
)

%PYTHON_EXE% -c "import streamlit" >nul 2>nul
if errorlevel 1 (
  echo Streamlit is not installed for %PYTHON_EXE%.
  echo Install it explicitly, for example:
  echo   %PYTHON_EXE% -m pip install streamlit
  echo This launcher will not install dependencies automatically.
  pause
  exit /b 1
)

echo Starting IP Risk Probe Web UI on http://localhost:%STREAMLIT_PORT%/
%PYTHON_EXE% -m streamlit run streamlit_app.py --server.port=%STREAMLIT_PORT% --server.headless=false --browser.gatherUsageStats=false
