@echo off
rem ---------------------------------------------------------------------------
rem deploy\egress-gate.cmd -- start talos-egress with the supply-chain gate ON.
rem
rem Why a launcher: the supply-chain gate inside talos-egress is opt-in via flags so local
rem development binaries can run standalone, whereas production deployments invoke this wrapper
rem to verify all pinned model and MCP manifest SHA-256 digests in spec\supply_chain.lock.json.
rem
rem It refuses instead of warning. If this host does not have the pinned artefacts, run the
rem binary directly and say so -- the launcher is the safe path, not the only path.
rem
rem Usage:  deploy\egress-gate.cmd [-h] [normal talos-egress flags]
rem ---------------------------------------------------------------------------
setlocal EnableExtensions

set "ROOT=%~dp0.."
for %%I in ("%ROOT%") do set "ROOT=%%~fI"
set "LOCK=%ROOT%\spec\supply_chain.lock.json"

if not exist "%LOCK%" (
  echo [egress] no supply-chain lock at "%LOCK%"; refusing to start 1>&2
  exit /b 1
)

rem 1) Is the pinned set complete here? 0 = yes, 3 = no, 2 = lock unreadable.
rem    `call` is load-bearing: invoking another .cmd without it transfers control and this
rem    script would end here, silently skipping the gate -- which is exactly what it did the
rem    first time it was run.
call "%ROOT%\scripts\py.cmd" "%ROOT%\scripts\pinned_artefacts_present.py" --root "%ROOT%"
if errorlevel 3 goto absent
if errorlevel 2 goto lockerror
if errorlevel 1 goto failed

rem 2) Turn the gate on. talos-egress verifies the hashes before it parses a flag.
set "TALOS_SUPPLY_CHAIN_LOCK=%LOCK%"
set "TALOS_SUPPLY_CHAIN_ROOT=%ROOT%"
echo [egress] supply-chain gate ON: %LOCK%

rem 3) Exec. `go run` keeps the launcher from depending on a prebuilt binary.
pushd "%ROOT%\proxy" || exit /b 1
go run ./cmd/talos-egress %*
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%

:absent
echo [egress] refusing to start: the pinned artefact set is not complete on this host. 1>&2
echo [egress] Provision the artefacts first, or run talos-egress directly and accept that it is unverified. 1>&2
exit /b 3

:lockerror
echo [egress] refusing to start: the supply-chain lock cannot be read. 1>&2
exit /b 2

:failed
echo [egress] refusing to start: the artefact-presence check failed. 1>&2
exit /b 1
