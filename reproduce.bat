@echo off
REM One-click TALOS peer-review verification and paper reproduction (Windows).
setlocal
cd /d "%~dp0"
python scripts\review_reproduce.py --mode auto %*
set "RC=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %RC%
