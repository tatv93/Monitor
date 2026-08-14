@echo off
setlocal
set "PATH=C:\msys64\mingw64\bin;C:\msys64\usr\bin;%PATH%"
make all
if errorlevel 1 exit /b %errorlevel%
.\DocFlow.Monitor.exe
endlocal
