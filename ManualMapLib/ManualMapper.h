#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <functional>

enum class InjectionError {
    Success = 0,
    InvalidProcess,
    FileOpenError,
    FileReadError,
    InvalidPE,
    ArchitectureMismatch,
    AllocationFailed,
    MappingFailed,
    RelocationFailed,
    ImportResolutionFailed,
    ProtectionFailed,
    ShellcodeAllocationFailed,
    ThreadHijackFailed,
    UnknownError
};

using LogCallback = std::function<void(const char*)>;

class ManualMapper {
public:
    // Always runs with maximum stealth (ErasePEHeader = true, etc.)
    static InjectionError Inject(DWORD pid, const char* dllPath);
    
    static void SetLogger(LogCallback logger);

private:
    static LogCallback s_logger;
    static void Log(const char* format, ...);

    static bool MapSections(HANDLE hProc, const std::vector<BYTE>& buffer, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase);
    static bool ProcessRelocations(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase);
    static bool ProcessImports(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase);
    static bool ApplyProtections(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase);
    static bool ThreadHijack(HANDLE hProc, void* pShellcode, void* pData);
    
    // Robust Remote Parsing
    static HMODULE GetRemoteModuleHandle(HANDLE hProc, const char* moduleName);
    static DWORD64 GetRemoteProcAddress(HANDLE hProc, HMODULE hRemoteMod, const char* funcName);
};
