#include "ManualMapper.h"
#include "XorStr.h"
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

    return Inject(hProc, NULL, dllPath);
}

InjectionError ManualMapper::Inject(HANDLE hProc, HANDLE hThread, const char* dllPath) {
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
    void* pData = nullptr;
    void* pShellcode = nullptr;

    if (!MapSections(hProc, buffer, pNt, pTargetBase)) {
        Log("Failed to map sections.");
        err = InjectionError::MappingFailed; goto cleanup;
    }
    if (!ProcessRelocations(hProc, pNt, pTargetBase)) {
        Log("Failed to process relocations.");
        err = InjectionError::RelocationFailed; goto cleanup;
    }
    // Imports are now processed by shellcode
    if (!ApplyProtections(hProc, pNt, pTargetBase)) {
        Log("Failed to apply memory protections.");
        err = InjectionError::ProtectionFailed; goto cleanup;
    }

    // Shellcode Setup
    {
        // Resolve kernel32.dll helper functions
        // Strategy: Use Local Address (System DLLs are shared/aligned in x64)
        // This is the most robust method for Early Injection (CREATE_SUSPENDED) where
        // the target's loader hasn't initialized the Ldr list yet.
        HMODULE hKernel32 = GetModuleHandleA(XOR("kernel32.dll"));
        if (!hKernel32) {
             Log("Failed to find local kernel32.dll.");
             err = InjectionError::UnknownError; goto cleanup;
        }

        MANUAL_MAPPING_DATA data = {0};
        data.pBaseAddress = (DWORD64)pTargetBase;
        data.pDllMain = (DWORD64)pTargetBase + pNt->OptionalHeader.AddressOfEntryPoint;
        data.Reason = DLL_PROCESS_ATTACH;
        
        // Resolve using local GetProcAddress (fast and reliable for System DLLs)
        data.pLoadLibraryA = (DWORD64)GetProcAddress(hKernel32, XOR("LoadLibraryA"));
        data.pGetProcAddress = (DWORD64)GetProcAddress(hKernel32, XOR("GetProcAddress"));
        data.pRtlAddFunctionTable = (DWORD64)GetProcAddress(hKernel32, XOR("RtlAddFunctionTable"));
        
        if (!data.pLoadLibraryA || !data.pGetProcAddress || !data.pRtlAddFunctionTable) {
             Log("Failed to resolve kernel32 exports locally.");
             err = InjectionError::UnknownError; goto cleanup;
        }

        if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size > 0) {
            data.pTlsDirectory = (DWORD64)pTargetBase + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
            data.TlsSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size;
        }
        
        // Populate Import Directory for Shellcode Resolution
        if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size > 0) {
            data.pImportDirectory = (DWORD64)pTargetBase + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        }

        if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size > 0) {
            data.pExceptionDirectory = (DWORD64)pTargetBase + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            data.ExceptionSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }

        pData = VirtualAllocEx(hProc, NULL, sizeof(MANUAL_MAPPING_DATA), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        WriteProcessMemory(hProc, pData, &data, sizeof(data), NULL);
        
        size_t shellcodeSize = (size_t)LoaderShellcodeEnd - (size_t)LoaderShellcode;
        // ALLOCATE AS RW FIRST (Avoids RWX detection)
        pShellcode = VirtualAllocEx(hProc, NULL, shellcodeSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        WriteProcessMemory(hProc, pShellcode, (LPCVOID)LoaderShellcode, shellcodeSize, NULL);
        
        // FLIP TO RX
        DWORD oldProt;
        VirtualProtectEx(hProc, pShellcode, shellcodeSize, PAGE_EXECUTE_READ, &oldProt);
        
        Log("Hijacking thread to execute shellcode...");

        // -------------------------------------------------
        // New Zero-Trace Hijack Logic
        // -------------------------------------------------
        
        HandleGuard hThreadGuard;
        if (hThread == NULL) {
            HandleGuard hSnap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
            if (hSnap.IsValid()) {
                THREADENTRY32 te;
                te.dwSize = sizeof(te);
                DWORD pid = GetProcessId(hProc);
                if (Thread32First(hSnap, &te)) {
                    do {
                        if (te.th32OwnerProcessID == pid) {
                            hThreadGuard.Reset(OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID));
                            break;
                        }
                    } while (Thread32Next(hSnap, &te));
                }
            }
            if (!hThreadGuard.IsValid()) {
                Log("Failed to find a thread to hijack.");
                err = InjectionError::ThreadHijackFailed; goto cleanup_shellcode;
            }
            hThread = hThreadGuard;
        }

        // 1. Capture Original Context
        CONTEXT ctxOrig;
        ctxOrig.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(hThread, &ctxOrig)) {
             Log("Failed to get thread context.");
             err = InjectionError::ThreadHijackFailed; goto cleanup_shellcode;
        }

        // 2. Prepare Shellcode Context
        CONTEXT ctxNew = ctxOrig;
        ctxNew.Rip = (DWORD64)pShellcode;
        ctxNew.Rsp -= 8; // Align/Shadow space preparation (Shellcode aligns itself too)

        // Patch placeholder in shellcode
        {
            std::vector<BYTE> patchedShellcode(shellcodeSize);
            if (ReadProcessMemory(hProc, pShellcode, patchedShellcode.data(), shellcodeSize, NULL)) {
                bool found = false;
                for (size_t i = 0; i < shellcodeSize - 8; i++) {
                    if (*(DWORD64*)(patchedShellcode.data() + i) == 0x1122334455667788) {
                        *(DWORD64*)(patchedShellcode.data() + i) = (DWORD64)pData;
                        found = true;
                        break;
                    }
                }
                if (found) {
                    WriteProcessMemory(hProc, pShellcode, patchedShellcode.data(), shellcodeSize, NULL);
                } else {
                    Log("Failed to find placeholder in shellcode.");
                    err = InjectionError::ThreadHijackFailed; goto cleanup_shellcode;
                }
            }
        }

        // 3. Set Context & Resume
        if (!SetThreadContext(hThread, &ctxNew)) {
             Log("Failed to set thread context.");
             err = InjectionError::ThreadHijackFailed; goto cleanup_shellcode;
        }

        Log("Resuming thread to run shellcode...");
        DWORD prevSuspend = ResumeThread(hThread);
        // If it was suspended multiple times, we might need to resume more.
        // But usually CreateProcess(SUSPENDED) is count 1.
        // If it was already running (Attach), ResumeThread returns 0? No, returns prev count.
        // We want it RUNNING.
        while (prevSuspend > 1) {
            prevSuspend = ResumeThread(hThread);
        }
        
        // 4. Wait for Shellcode Completion
        Log("Waiting for shellcode execution...");
        MANUAL_MAPPING_DATA remoteDataChk;
        int timeout = 0;
        while (true) {
            if (!ReadProcessMemory(hProc, pData, &remoteDataChk, sizeof(remoteDataChk), NULL)) {
                Log("Failed to read status.");
                break;
            }
            if (remoteDataChk.Status == 1) {
                Log("Shellcode finished successfully.");
                break;
            }
            Sleep(10);
            timeout += 10;
            if (timeout > 5000) {
                Log("Shellcode timed out!");
                // Force suspend and try to restore?
                break;
            }
        }

        // 5. Suspend & Restore
        Log("Cleaning up injection traces...");
        SuspendThread(hThread); // Pause the infinite loop
        
        // Restore Original Context (Registers, RIP, RSP, XMM)
        SetThreadContext(hThread, &ctxOrig);
        
        // 6. Free Shellcode Memory
        VirtualFreeEx(hProc, pData, 0, MEM_RELEASE);
        VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
        
        // The thread is now suspended at the OEP.
        // The Injector will return Success.
        // The caller (main.cpp) will call ResumeThread to start the app.
        
        Log("Injection sequence completed successfully.");
    }

    return InjectionError::Success;

cleanup_shellcode:
    VirtualFreeEx(hProc, pData, 0, MEM_RELEASE);
    VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
cleanup:
    if (pTargetBase) VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
    return err;
}

// ---------------------------------------------------------
// Remote Logic
// ---------------------------------------------------------

// Minimal definitions for PEB walking
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING;

typedef struct _PEB_LDR_DATA {
    ULONG Length;
    UCHAR Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} PEB_LDR_DATA, *PPEB_LDR_DATA;

typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;

typedef struct _PEB {
    UCHAR InheritedAddressSpace;
    UCHAR ReadImageFileExecOptions;
    UCHAR BeingDebugged;
    UCHAR BitField;
    UCHAR Padding0[4];
    PVOID Mutant;
    PVOID ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
} PEB, *PPEB;

typedef struct _PROCESS_BASIC_INFORMATION {
    PVOID Reserved1;
    PPEB PebBaseAddress;
    PVOID Reserved2[2];
    ULONG_PTR UniqueProcessId;
    PVOID Reserved3;
} PROCESS_BASIC_INFORMATION;

typedef NTSTATUS (NTAPI *pNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    DWORD ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

HMODULE ManualMapper::GetRemoteModuleHandle(HANDLE hProc, const char* moduleName) {
    // Strategy: Walk the PEB Ldr list. This is stealthier than CreateToolhelp32Snapshot
    // and works reliably for loaded modules in the target.

    static pNtQueryInformationProcess NtQueryInfoProcess = nullptr;
    if (!NtQueryInfoProcess) {
        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        if (hNtdll) NtQueryInfoProcess = (pNtQueryInformationProcess)GetProcAddress(hNtdll, "NtQueryInformationProcess");
    }

    if (!NtQueryInfoProcess) return NULL;

    PROCESS_BASIC_INFORMATION pbi = { 0 };
    ULONG len = 0;
    NTSTATUS status = NtQueryInfoProcess(hProc, 0, &pbi, sizeof(pbi), &len); // 0 = ProcessBasicInformation
    
    if (status != 0 || !pbi.PebBaseAddress) {
        // Fallback to Snapshot if PEB access fails (e.g. rights issue, though we have PROCESS_ALL_ACCESS)
        goto snapshot_fallback;
    }

    PEB peb;
    if (!ReadProcessMemory(hProc, pbi.PebBaseAddress, &peb, sizeof(peb), NULL)) goto snapshot_fallback;

    PEB_LDR_DATA ldr;
    if (!ReadProcessMemory(hProc, peb.Ldr, &ldr, sizeof(ldr), NULL)) goto snapshot_fallback;

    // Walk InLoadOrderModuleList
    LIST_ENTRY* pHead = ldr.InLoadOrderModuleList.Flink;
    LIST_ENTRY* pCurrent = pHead;

    // Guard against infinite loops with a max iteration count
    int safety = 0;
    while (safety < 200) {
        LDR_DATA_TABLE_ENTRY entry;
        // We calculate address of the containing structure based on the list entry offset
        // InLoadOrderLinks is the first member of LDR_DATA_TABLE_ENTRY, so pointer matches.
        if (!ReadProcessMemory(hProc, pCurrent, &entry, sizeof(entry), NULL)) break;

        if (entry.BaseDllName.Length > 0 && entry.BaseDllName.Buffer != NULL) {
            wchar_t wName[MAX_PATH];
            SIZE_T bytesRead = 0;
            size_t maxRead = (entry.BaseDllName.Length < sizeof(wName) - 2) ? entry.BaseDllName.Length : sizeof(wName) - 2;
            
            if (ReadProcessMemory(hProc, entry.BaseDllName.Buffer, wName, maxRead, &bytesRead)) {
                wName[bytesRead / 2] = 0; // Null terminate

                // Compare names
#ifdef UNICODE
                wchar_t wTarget[MAX_PATH];
                size_t converted = 0;
                mbstowcs_s(&converted, wTarget, moduleName, MAX_PATH);
                if (_wcsicmp(wName, wTarget) == 0) return (HMODULE)entry.DllBase;
#else
                char aName[MAX_PATH];
                size_t converted = 0;
                wcstombs_s(&converted, aName, wName, MAX_PATH);
                if (_stricmp(aName, moduleName) == 0) return (HMODULE)entry.DllBase;
#endif
            }
        }

        pCurrent = entry.InLoadOrderLinks.Flink;
        if (pCurrent == pHead) break;
        safety++;
    }

snapshot_fallback:
    // 1. Snapshot method (Legacy/Fallback)
    HandleGuard hSnap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetProcessId(hProc)));
    if (hSnap.IsValid()) {
        MODULEENTRY32 modEntry;
        modEntry.dwSize = sizeof(modEntry);
        if (Module32First(hSnap, &modEntry)) {
            do {
#ifdef UNICODE
                wchar_t wModuleName[256];
                size_t convertedChars = 0;
                mbstowcs_s(&convertedChars, wModuleName, moduleName, 255);
                if (_wcsicmp(modEntry.szModule, wModuleName) == 0) {
                    return modEntry.hModule;
                }
#else
                if (_stricmp(modEntry.szModule, moduleName) == 0) {
                    return modEntry.hModule;
                }
#endif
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
                                 // Forwarded module not found. 
                                 // This is critical. If we can't find it, we can't resolve it.
                                 // We cannot safely load libraries from here.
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
        DWORD protection = PAGE_READWRITE; // Default to RW for data (allows IAT write)
        DWORD sc = pSection[i].Characteristics;
        
        if (sc & IMAGE_SCN_MEM_EXECUTE) {
            if (sc & IMAGE_SCN_MEM_WRITE) protection = PAGE_EXECUTE_READWRITE;
            else protection = PAGE_EXECUTE_READ;
        } 
        // Else: Keep PAGE_READWRITE. 
        // We cannot use PAGE_READONLY because the Shellcode needs to write resolved imports 
        // to the IAT (which is typically in .rdata) AFTER protections are applied.
        
        if (pSection[i].SizeOfRawData > 0) {
            VirtualProtectEx(hProc, pTargetBase + pSection[i].VirtualAddress, pSection[i].SizeOfRawData, protection, &oldProt);
        }
    }
    return true;
}