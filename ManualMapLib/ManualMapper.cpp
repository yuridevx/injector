#include "ManualMapper.h"
#include <iostream>
#include <fstream>
#include <TlHelp32.h>
#include <cstdarg>
#include <memory>

// ---------------------------------------------------------
// Internal Utilities
// ---------------------------------------------------------

class HandleGuard {
public:
    HandleGuard(HANDLE h = NULL) : m_h(h) {}
    ~HandleGuard() { if (IsValid()) CloseHandle(m_h); }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
    HandleGuard(HandleGuard&& other) noexcept : m_h(other.m_h) { other.m_h = NULL; }
    HandleGuard& operator=(HandleGuard&& other) noexcept {
        if (this != &other) {
            if (IsValid()) CloseHandle(m_h);
            m_h = other.m_h;
            other.m_h = NULL;
        }
        return *this;
    }
    operator HANDLE() const { return m_h; }
    bool IsValid() const { return m_h != NULL && m_h != INVALID_HANDLE_VALUE; }
    void Reset(HANDLE h = NULL) {
        if (IsValid()) CloseHandle(m_h);
        m_h = h;
    }
private:
    HANDLE m_h;
};

struct MANUAL_MAPPING_DATA {
    DWORD64 pLoadLibraryA;
    DWORD64 pGetProcAddress;
    DWORD64 pRtlAddFunctionTable;
    DWORD64 pBaseAddress;
    DWORD64 pDllMain;
    DWORD64 pTlsDirectory;
    DWORD   TlsSize;
    DWORD   Padding;
    DWORD64 pExceptionDirectory;
    DWORD   ExceptionSize;
    DWORD   Reason;
    BYTE    Status;
};

extern "C" void LoaderShellcode();
extern "C" void LoaderShellcodeEnd();

// ---------------------------------------------------------
// Static Members
// ---------------------------------------------------------

LogCallback ManualMapper::s_logger = nullptr;

void ManualMapper::SetLogger(LogCallback logger) {
    s_logger = logger;
}

void ManualMapper::Log(const char* format, ...) {
    if (!s_logger) return;
    char buffer[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    s_logger(buffer);
}

// ---------------------------------------------------------
// Implementation
// ---------------------------------------------------------

InjectionError ManualMapper::Inject(DWORD pid, const char* dllPath) {
    Log("Starting injection for PID %d with DLL %s", pid, dllPath);

    HandleGuard hProc(OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid));
    if (!hProc.IsValid()) {
        Log("Failed to open process. Error: %d", GetLastError());
        return InjectionError::InvalidProcess;
    }

    BOOL wow64 = FALSE;
    IsWow64Process(hProc, &wow64);
    if (wow64) {
        Log("Target process is WoW64. Only x64 native is supported.");
        return InjectionError::ArchitectureMismatch;
    }

    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) {
        Log("Failed to open DLL file.");
        return InjectionError::FileOpenError;
    }
    
    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<BYTE> buffer(size);
    if (!file.read((char*)buffer.data(), size)) {
        Log("Failed to read DLL file.");
        return InjectionError::FileReadError;
    }

    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)buffer.data();
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return InjectionError::InvalidPE;
    PIMAGE_NT_HEADERS64 pNt = (PIMAGE_NT_HEADERS64)(buffer.data() + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE || pNt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        Log("Invalid PE header or architecture mismatch.");
        return InjectionError::InvalidPE;
    }

    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, NULL, pNt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pTargetBase) {
        Log("Failed to allocate memory in target process.");
        return InjectionError::AllocationFailed;
    }
    
    Log("Allocated target memory at %p", pTargetBase);

    InjectionError err = InjectionError::Success;

    if (!MapSections(hProc, buffer, pNt, pTargetBase)) { 
        Log("Failed to map sections.");
        err = InjectionError::MappingFailed; goto cleanup; 
    }
    if (!ProcessRelocations(hProc, pNt, pTargetBase)) { 
        Log("Failed to process relocations.");
        err = InjectionError::RelocationFailed; goto cleanup; 
    }
    if (!ProcessImports(hProc, pNt, pTargetBase)) { 
        Log("Failed to process imports.");
        err = InjectionError::ImportResolutionFailed; goto cleanup; 
    }
    if (!ApplyProtections(hProc, pNt, pTargetBase)) { 
        Log("Failed to apply memory protections.");
        err = InjectionError::ProtectionFailed; goto cleanup; 
    }

    // Shellcode Setup
    {
        // Resolve kernel32.dll helper functions from REMOTE process directly
        // This ensures we get the addresses valid in the target, not our process.
        HMODULE hKernel32 = GetRemoteModuleHandle(hProc, "kernel32.dll");
        if (!hKernel32) {
             Log("Failed to find kernel32.dll in target.");
             err = InjectionError::UnknownError; goto cleanup;
        }

        MANUAL_MAPPING_DATA data = {0};
        data.pBaseAddress = (DWORD64)pTargetBase;
        data.pDllMain = (DWORD64)pTargetBase + pNt->OptionalHeader.AddressOfEntryPoint;
        data.Reason = DLL_PROCESS_ATTACH;
        
        // Use our new robust remote proc address resolver
        data.pLoadLibraryA = GetRemoteProcAddress(hProc, hKernel32, "LoadLibraryA");
        data.pGetProcAddress = GetRemoteProcAddress(hProc, hKernel32, "GetProcAddress");
        data.pRtlAddFunctionTable = GetRemoteProcAddress(hProc, hKernel32, "RtlAddFunctionTable");
        
        if (!data.pLoadLibraryA || !data.pGetProcAddress || !data.pRtlAddFunctionTable) {
             Log("Failed to resolve kernel32 exports in target.");
             err = InjectionError::UnknownError; goto cleanup;
        }

        if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size > 0) {
            data.pTlsDirectory = (DWORD64)pTargetBase + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
            data.TlsSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size;
        }
        if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size > 0) {
            data.pExceptionDirectory = (DWORD64)pTargetBase + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            data.ExceptionSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }

        void* pData = VirtualAllocEx(hProc, NULL, sizeof(MANUAL_MAPPING_DATA), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        WriteProcessMemory(hProc, pData, &data, sizeof(data), NULL);
        
        size_t shellcodeSize = (size_t)LoaderShellcodeEnd - (size_t)LoaderShellcode;
        void* pShellcode = VirtualAllocEx(hProc, NULL, shellcodeSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        WriteProcessMemory(hProc, pShellcode, (LPCVOID)LoaderShellcode, shellcodeSize, NULL);
        
        Log("Hijacking thread to execute shellcode...");
        if (!ThreadHijack(hProc, pShellcode, pData)) {
            Log("Failed to hijack thread.");
            err = InjectionError::ThreadHijackFailed;
            VirtualFreeEx(hProc, pData, 0, MEM_RELEASE);
            VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
            goto cleanup;
        }
        Log("Injection sequence completed successfully.");
    }

    return InjectionError::Success;

cleanup:
    if (pTargetBase) VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
    return err;
}

// ---------------------------------------------------------
// Remote Logic
// ---------------------------------------------------------

HMODULE ManualMapper::GetRemoteModuleHandle(HANDLE hProc, const char* moduleName) {
    // 1. Snapshot method (easiest for now, though parsing PEB is stealthier)
    HandleGuard hSnap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetProcessId(hProc)));
    if (hSnap.IsValid()) {
        MODULEENTRY32 modEntry;
        modEntry.dwSize = sizeof(modEntry);
        if (Module32First(hSnap, &modEntry)) {
            do {
                if (_stricmp(modEntry.szModule, moduleName) == 0) {
                    return modEntry.hModule;
                }
            } while (Module32Next(hSnap, &modEntry));
        }
    }
    return NULL;
}

DWORD64 ManualMapper::GetRemoteProcAddress(HANDLE hProc, HMODULE hRemoteMod, const char* funcName) {
    // Read DOS Header
    BYTE headerBuffer[0x1000]; // Read first 4KB (enough for headers)
    if (!ReadProcessMemory(hProc, hRemoteMod, headerBuffer, sizeof(headerBuffer), NULL)) return 0;
    
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)headerBuffer;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    
    PIMAGE_NT_HEADERS64 pNt = (PIMAGE_NT_HEADERS64)(headerBuffer + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return 0;
    
    // Parse Export Directory
    DWORD exportDirRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD exportDirSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (exportDirRVA == 0) return 0;

    // Read Export Directory
    IMAGE_EXPORT_DIRECTORY exportDir;
    if (!ReadProcessMemory(hProc, (BYTE*)hRemoteMod + exportDirRVA, &exportDir, sizeof(exportDir), NULL)) return 0;

    std::vector<DWORD> functions(exportDir.NumberOfFunctions);
    std::vector<DWORD> names(exportDir.NumberOfNames);
    std::vector<WORD> ordinals(exportDir.NumberOfNames);

    ReadProcessMemory(hProc, (BYTE*)hRemoteMod + exportDir.AddressOfFunctions, functions.data(), functions.size() * sizeof(DWORD), NULL);
    ReadProcessMemory(hProc, (BYTE*)hRemoteMod + exportDir.AddressOfNames, names.data(), names.size() * sizeof(DWORD), NULL);
    ReadProcessMemory(hProc, (BYTE*)hRemoteMod + exportDir.AddressOfNameOrdinals, ordinals.data(), ordinals.size() * sizeof(WORD), NULL);

    for (DWORD i = 0; i < exportDir.NumberOfNames; i++) {
        char nameBuffer[256];
        if (ReadProcessMemory(hProc, (BYTE*)hRemoteMod + names[i], nameBuffer, sizeof(nameBuffer), NULL)) {
             if (strcmp(funcName, nameBuffer) == 0) {
                 DWORD funcRVA = functions[ordinals[i]];
                 
                 // Check for Forwarder: if funcRVA is inside the Export Directory range
                 if (funcRVA >= exportDirRVA && funcRVA < exportDirRVA + exportDirSize) {
                     // It is a forwarder string (e.g. "NTDLL.RtlAllocateHeap")
                     char forwarderName[256];
                     if (ReadProcessMemory(hProc, (BYTE*)hRemoteMod + funcRVA, forwarderName, sizeof(forwarderName), NULL)) {
                         std::string fwd(forwarderName);
                         size_t dotPos = fwd.find('.');
                         if (dotPos != std::string::npos) {
                             std::string modName = fwd.substr(0, dotPos) + ".dll";
                             std::string fnName = fwd.substr(dotPos + 1);
                             
                             HMODULE hFwdMod = GetRemoteModuleHandle(hProc, modName.c_str());
                             if (!hFwdMod) {
                                 // Try to load it? Or fail. 
                                 // For production, maybe just fail or fallback.
                                 // If kernel32 forwards to kernelbase, kernelbase IS loaded.
                                 return 0; 
                             }
                             return GetRemoteProcAddress(hProc, hFwdMod, fnName.c_str());
                         }
                     }
                     return 0;
                 }
                 
                 return (DWORD64)hRemoteMod + funcRVA;
             }
        }
    }
    
    return 0;
}

// ---------------------------------------------------------
// Existing Logic (Updated)
// ---------------------------------------------------------

bool ManualMapper::MapSections(HANDLE hProc, const std::vector<BYTE>& buffer, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    // Copy Header
    if (!WriteProcessMemory(hProc, pTargetBase, buffer.data(), pNt->OptionalHeader.SizeOfHeaders, NULL)) return false;
    
    // Copy Sections
    PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNt);
    for (int i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        if (pSection[i].SizeOfRawData > 0) {
            if (!WriteProcessMemory(hProc, pTargetBase + pSection[i].VirtualAddress, buffer.data() + pSection[i].PointerToRawData, pSection[i].SizeOfRawData, NULL))
                return false;
        }
    }
    return true;
}

bool ManualMapper::ProcessRelocations(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    DWORD64 delta = (DWORD64)pTargetBase - pNt->OptionalHeader.ImageBase;
    if (delta == 0) return true;
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size == 0) return true;

    DWORD relocRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    DWORD relocSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    DWORD bytesProcessed = 0;

    while (bytesProcessed < relocSize) {
        IMAGE_BASE_RELOCATION relocBlock;
        if (!ReadProcessMemory(hProc, pTargetBase + relocRVA + bytesProcessed, &relocBlock, sizeof(relocBlock), NULL)) return false;
        if (relocBlock.SizeOfBlock == 0) break;

        DWORD count = (relocBlock.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        std::vector<WORD> list(count);
        ReadProcessMemory(hProc, pTargetBase + relocRVA + bytesProcessed + sizeof(IMAGE_BASE_RELOCATION), list.data(), count * sizeof(WORD), NULL);

        for (DWORD i = 0; i < count; i++) {
            if (list[i] == 0) continue;
            int type = list[i] >> 12;
            int offset = list[i] & 0xFFF;
            if (type == IMAGE_REL_BASED_DIR64) {
                DWORD64 val = 0;
                ReadProcessMemory(hProc, pTargetBase + relocBlock.VirtualAddress + offset, &val, sizeof(val), NULL);
                val += delta;
                WriteProcessMemory(hProc, pTargetBase + relocBlock.VirtualAddress + offset, &val, sizeof(val), NULL);
            }
        }
        bytesProcessed += relocBlock.SizeOfBlock;
    }
    return true;
}

bool ManualMapper::ProcessImports(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size == 0) return true;

    DWORD importRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    while(true) {
         IMAGE_IMPORT_DESCRIPTOR importDesc;
         if (!ReadProcessMemory(hProc, pTargetBase + importRVA, &importDesc, sizeof(importDesc), NULL)) return false;
         if (importDesc.Name == 0) break;

         char modName[256];
         ReadProcessMemory(hProc, pTargetBase + importDesc.Name, modName, 256, NULL);
         
         // 1. Check if module is loaded in target
         HMODULE hRemoteMod = GetRemoteModuleHandle(hProc, modName);
         if (!hRemoteMod) {
             // 2. If not, try to load it via LoadLibraryA injected into target
             Log("Module %s not loaded in target. Attempting to load...", modName);
             
             // Get LoadLibraryA address (assume kernel32 is loaded, it always is)
             HMODULE hKernel32 = GetRemoteModuleHandle(hProc, "kernel32.dll");
             if (!hKernel32) return false;
             
             DWORD64 pLoadLib = GetRemoteProcAddress(hProc, hKernel32, "LoadLibraryA");
             if (!pLoadLib) return false;

             void* pRemoteString = VirtualAllocEx(hProc, NULL, 256, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
             WriteProcessMemory(hProc, pRemoteString, modName, strlen(modName) + 1, NULL);

             HandleGuard hThread(CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLib, pRemoteString, 0, NULL));
             if (hThread.IsValid()) WaitForSingleObject(hThread, 5000);
             VirtualFreeEx(hProc, pRemoteString, 0, MEM_RELEASE);

             // Re-check
             hRemoteMod = GetRemoteModuleHandle(hProc, modName);
             if (!hRemoteMod) {
                 Log("Failed to load dependency: %s", modName);
                 return false;
             }
         }
         
         DWORD64 originalFirstThunkRVA = importDesc.OriginalFirstThunk;
         DWORD64 firstThunkRVA = importDesc.FirstThunk;
         if (originalFirstThunkRVA == 0) originalFirstThunkRVA = firstThunkRVA;

         int thunkIndex = 0;
         while(true) {
             IMAGE_THUNK_DATA64 thunkData;
             ReadProcessMemory(hProc, pTargetBase + originalFirstThunkRVA + (thunkIndex * sizeof(IMAGE_THUNK_DATA64)), &thunkData, sizeof(thunkData), NULL);
             if (thunkData.u1.AddressOfData == 0) break;

             DWORD64 remoteFuncAddr = 0;
             if (thunkData.u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                 // Import by Ordinal
                 // Not fully implemented in GetRemoteProcAddress yet, but rare for modern DLLs
                 // TODO: Implement GetRemoteProcAddressByOrdinal
                 Log("Import by ordinal not supported in this version.");
                 return false; 
             } else {
                 DWORD64 nameRVA = thunkData.u1.AddressOfData;
                 char funcName[256];
                 ReadProcessMemory(hProc, pTargetBase + nameRVA + 2, funcName, 256, NULL);
                 remoteFuncAddr = GetRemoteProcAddress(hProc, hRemoteMod, funcName);
             }

             if (remoteFuncAddr == 0) {
                 Log("Failed to resolve import function.");
                 return false;
             }
             WriteProcessMemory(hProc, pTargetBase + firstThunkRVA + (thunkIndex * sizeof(IMAGE_THUNK_DATA64)), &remoteFuncAddr, sizeof(remoteFuncAddr), NULL);
             thunkIndex++;
         }
         importRVA += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return true;
}

bool ManualMapper::ApplyProtections(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    DWORD oldProt;

    // Header Handling (Stealth)
    Log("Erasing PE Header for stealth...");
    BYTE zero[0x1000];
    memset(zero, 0, 0x1000); // 4KB
    WriteProcessMemory(hProc, pTargetBase, zero, pNt->OptionalHeader.SizeOfHeaders, NULL);
    VirtualProtectEx(hProc, pTargetBase, pNt->OptionalHeader.SizeOfHeaders, PAGE_READONLY, &oldProt);

    PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNt);
    for (int i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        DWORD protection = PAGE_READONLY;
        DWORD sc = pSection[i].Characteristics;
        
        if (sc & IMAGE_SCN_MEM_EXECUTE) {
            if (sc & IMAGE_SCN_MEM_WRITE) protection = PAGE_EXECUTE_READWRITE;
            else protection = PAGE_EXECUTE_READ;
        } else {
            if (sc & IMAGE_SCN_MEM_WRITE) protection = PAGE_READWRITE;
            else protection = PAGE_READONLY;
        }
        
        if (pSection[i].SizeOfRawData > 0) {
            VirtualProtectEx(hProc, pTargetBase + pSection[i].VirtualAddress, pSection[i].SizeOfRawData, protection, &oldProt);
        }
    }
    return true;
}

bool ManualMapper::ThreadHijack(HANDLE hProc, void* pShellcode, void* pData) {
    HandleGuard hSnap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!hSnap.IsValid()) return false;
    
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    DWORD pid = GetProcessId(hProc);
    DWORD tid = 0;
    
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                tid = te.th32ThreadID;
                break;
            }
        } while (Thread32Next(hSnap, &te));
    }
    
    if (tid == 0) {
        Log("No threads found in target process.");
        return false;
    }
    
    HandleGuard hThread(OpenThread(THREAD_ALL_ACCESS, FALSE, tid));
    if (!hThread.IsValid()) return false;
    
    SuspendThread(hThread);
    
    CONTEXT ctx;
    ctx.ContextFlags = CONTEXT_FULL;
    GetThreadContext(hThread, &ctx);
    
    WriteProcessMemory(hProc, (BYTE*)pShellcode + 37, &pData, 8, NULL);
    
    ctx.Rsp -= 8;
    WriteProcessMemory(hProc, (LPVOID)ctx.Rsp, &ctx.Rip, 8, NULL);
    ctx.Rip = (DWORD64)pShellcode;
    
    SetThreadContext(hThread, &ctx);
    ResumeThread(hThread);
    
    return true;
}