@echo off
if not exist "bin" mkdir bin

echo Building TargetApp...
cl /nologo /EHsc /W3 TargetApp\main.cpp /Fo:bin\TargetApp.obj /Fe:bin\TargetApp.exe
if %ERRORLEVEL% NEQ 0 goto error

echo.
echo Building PayloadDll...
cl /nologo /LD /W3 PayloadDll\dllmain.cpp /Fo:bin\PayloadDll.obj /Fe:bin\Payload.dll user32.lib
if %ERRORLEVEL% NEQ 0 goto error

echo.
echo Building Injector...
cl /nologo /EHsc /W3 Injector\main.cpp Injector\injector.cpp /Fo:bin\Injector.obj /Fe:bin\Injector.exe user32.lib
if %ERRORLEVEL% NEQ 0 goto error

echo.
echo Build Successful! Output is in 'bin' directory.
goto end

:error
echo.
echo Build Failed! Make sure you are running this from a Visual Studio Developer Command Prompt.

:end
