@echo off
rem re launcher: bootstrap venv + deps instead of falling back to system python.
setlocal
set "DIR=%~dp0"
set "VENV=%DIR%.venv"
set "PY=%VENV%\Scripts\python.exe"

if exist "%PY%" goto have_venv
echo re: creating virtual environment... 1>&2
python -m venv "%VENV%"
if errorlevel 1 goto venv_fail

:have_venv
"%PY%" -c "import pefile, elftools, capstone, zstandard, serial" 2>nul
if not errorlevel 1 goto ready
echo re: installing dependencies... 1>&2
"%PY%" -m pip install -q --upgrade pip 1>&2
"%PY%" -m pip install -q -e "%DIR%." 1>&2
if errorlevel 1 goto dep_fail

:ready
set "PYTHONPATH=%DIR%src"
set "PYTHONUTF8=1"
if exist "%VENV%\Scripts\re.exe" (
  "%VENV%\Scripts\re.exe" %*
  exit /b %errorlevel%
)
"%PY%" -m pwre %*
exit /b %errorlevel%

:venv_fail
echo re: cannot create the venv. Is python on PATH? 1>&2
echo     manual fix: python -m venv .venv  then  .venv\Scripts\pip install -e . 1>&2
exit /b 2

:dep_fail
echo re: dependency install failed. manual fix: .venv\Scripts\pip install -e . 1>&2
exit /b 2
