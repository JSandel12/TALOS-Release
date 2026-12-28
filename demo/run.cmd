@echo off
rem demo\run.cmd -- Windows entry point for demo\run.sh.
rem
rem Why a wrapper: the `bash` on PATH in this environment is WSL1, which cannot reach Docker. The demo
rem must run under Git Bash, whose MSYS layer also understands the Windows paths Docker Desktop needs.
setlocal

set "BASH=%ProgramFiles%\Git\bin\bash.exe"
if not exist "%BASH%" set "BASH=%LOCALAPPDATA%\Programs\Git\bin\bash.exe"
if not exist "%BASH%" (
  echo [demo] Git Bash not found. Install Git for Windows, or run demo/run.sh in a POSIX shell.
  exit /b 1
)

"%BASH%" "%~dp0run.sh" %*
exit /b %ERRORLEVEL%
