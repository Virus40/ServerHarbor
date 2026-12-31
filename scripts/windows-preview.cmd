@echo off
setlocal
rem Developer UI preview only. No real SSH, passwords, billing or installation.
if not defined MSYS2_ROOT set "MSYS2_ROOT=C:\msys64"
set "PYTHON=%MSYS2_ROOT%\ucrt64\bin\python.exe"
if not exist "%PYTHON%" (
    echo MSYS2 UCRT64 Python not found. See CROSS-PLATFORM.md.
    exit /b 2
)
set "PATH=%MSYS2_ROOT%\ucrt64\bin;%PATH%"
set "PYTHONPATH="
set "PYTHONHOME="
set "GI_TYPELIB_PATH=%MSYS2_ROOT%\ucrt64\lib\girepository-1.0"
"%PYTHON%" -I "%~dp0check-platform.py" --ui-smoke
exit /b %ERRORLEVEL%
