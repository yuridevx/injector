@echo off
setlocal

if not exist build mkdir build
cd build

echo [CMake] Generating Project Files...
cmake ..
if %ERRORLEVEL% NEQ 0 goto error

echo.
echo [CMake] Building Release Configuration...
cmake --build . --config Release
if %ERRORLEVEL% NEQ 0 goto error

echo.
echo Build Successful! Artifacts are in 'build/bin/Release' or 'build/bin'.
endlocal
exit /b 0

:error
echo.
echo Build Failed!
endlocal
exit /b 1
