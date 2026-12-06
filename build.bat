@echo off
setlocal

rem Locate an MSYS2 install that has the mingw64 toolchain.
set "MSYS2_ROOT="
if exist "C:\msys64\mingw64\bin\g++.exe" set "MSYS2_ROOT=C:\msys64"
if not defined MSYS2_ROOT if exist "Z:\msys64\mingw64\bin\g++.exe" set "MSYS2_ROOT=Z:\msys64"
if not defined MSYS2_ROOT if exist "C:\msys2\mingw64\bin\g++.exe" set "MSYS2_ROOT=C:\msys2"

if not defined MSYS2_ROOT (
    echo Error: MSYS2 mingw64 g++ not found in C:\msys64, Z:\msys64 or C:\msys2.
    exit /b 1
)

set "PATH=%MSYS2_ROOT%\mingw64\bin;%MSYS2_ROOT%\usr\bin;%PATH%"
set "CXX=%MSYS2_ROOT%\mingw64\bin\g++.exe"
set "RC=%MSYS2_ROOT%\mingw64\bin\windres.exe"
set "CXXFLAGS=-std=c++17 -O2 -Os -ffunction-sections -fdata-sections -static -mwindows"
set "LDFLAGS=-Wl,--gc-sections -s -lbcrypt -lncrypt -lcrypt32 -ladvapi32 -lole32 -loleaut32 -lgdi32 -luser32 -luuid"

rem Prefer make; fall back to a direct g++ build when make is not installed.
where make >nul 2>nul
if not errorlevel 1 (
    make CXX="%CXX%" RC="%RC%" CXXFLAGS="%CXXFLAGS%" LDFLAGS="%LDFLAGS%" all
) else (
    "%RC%" -O coff -i app.rc -o app_rc.o
    if errorlevel 1 exit /b %errorlevel%
    "%CXX%" %CXXFLAGS% -o DocFlow.Monitor.Lite.exe main.cpp app_rc.o %LDFLAGS%
)
if errorlevel 1 exit /b %errorlevel%

rem The exe carries a requireAdministrator manifest, so this prompts for UAC.
if /i not "%~1"=="--no-run" (
    start "" /wait "%~dp0DocFlow.Monitor.Lite.exe"
)
endlocal
