# ManualMapDemo

A robust Manual Mapping Injector for Windows x64, implemented in C++. This project demonstrates advanced memory injection techniques including manual PE mapping, import resolution, base relocation, and TLS callback execution.

## Features

- **Pure C++ Implementation**: No external dependencies other than Windows SDK.
- **Manual PE Parsing & Mapping**: Maps headers, sections, and handles relocations.
- **Import Resolution**: Resolves imports and handles forwarded exports.
- **Trampoline Hooking**: MinHook-style hooking engine using absolute Jumps (x64).
- **Pattern Scanning**: Dynamic signature scanning to locate code/data at runtime.
- **TLS Support**: Executes TLS callbacks if present.
- **SEH Support**: Registers exception handlers using `RtlAddFunctionTable`.
- **Shellcode Execution**: Uses a custom shellcode loader to initialize the injected DLL.
- **Logging**: detailed logging via callback interface.

## Project Structure

- `Injector/`: CLI tool to perform the injection.
- `ManualMapLib/`: Static library containing the core injection logic.
- `PayloadDll/`: A sample DLL to test injection.
- `TargetApp/`: A dummy target application.

## Prerequisites

- Windows 10/11 x64
- Microsoft Visual Studio 2019 or later (with C++ Desktop Development workload)
- CMake 3.10+

## Building

1. Open a **Visual Studio Developer Command Prompt**.
2. Run the build script:
   ```cmd
   build.bat
   ```
   This will generate build artifacts in the `build/bin/Release` directory.

## Usage

1. Start the target application (or use any x64 process):
   ```cmd
   build\bin\Release\TargetApp.exe
   ```
   Note the Process ID (PID).

2. Inject the payload:
   ```cmd
   build\bin\Release\Injector.exe <PID> <PathToDll>
   ```
   Example:
   ```cmd
   build\bin\Release\Injector.exe 1234 build\bin\Release\Payload.dll
   ```

## Testing

A PowerShell test script is provided to verify functionality:
```powershell
powershell -ExecutionPolicy Bypass -File test_extensive.ps1
```
