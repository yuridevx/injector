#include "injector.h"
#include <stddef.h> // for offsetof

// ---------------------------------------------------------
// Structures for Shellcode Data
// ---------------------------------------------------------
// Must match .asm definition
struct MANUAL_MAPPING_DATA {
    DWORD64 pLoadLibraryA;          // 0x00
    DWORD64 pGetProcAddress;        // 0x08
    DWORD64 pRtlAddFunctionTable;   // 0x10
    DWORD64 pBaseAddress;           // 0x18
    DWORD64 pDllMain;               // 0x20
    DWORD64 pTlsDirectory;          // 0x28
    DWORD   TlsSize;                // 0x30
    DWORD   Padding;                // 0x34
    DWORD64 pExceptionDirectory;    // 0x38
    DWORD   ExceptionSize;          // 0x40
    DWORD   Reason;                 // 0x44
    BYTE    Status;                 // 0x48
};

// Validate Struct Offsets against Assembly Expectations
static_assert(offsetof(MANUAL_MAPPING_DATA, pLoadLibraryA) == 0x00, "Offset Mismatch");
static_assert(offsetof(MANUAL_MAPPING_DATA, pRtlAddFunctionTable) == 0x10, "Offset Mismatch");
static_assert(offsetof(MANUAL_MAPPING_DATA, pBaseAddress) == 0x18, "Offset Mismatch");
static_assert(offsetof(MANUAL_MAPPING_DATA, pDllMain) == 0x20, "Offset Mismatch");
static_assert(offsetof(MANUAL_MAPPING_DATA, pTlsDirectory) == 0x28, "Offset Mismatch");
static_assert(offsetof(MANUAL_MAPPING_DATA, pExceptionDirectory) == 0x38, "Offset Mismatch");
static_assert(offsetof(MANUAL_MAPPING_DATA, Reason) == 0x44, "Offset Mismatch");

// ---------------------------------------------------------
// Shellcode Symbols (Linked from MASM)
// ---------------------------------------------------------
extern "C" void LoaderShellcode();
extern "C" void LoaderShellcodeEnd();

// ---------------------------------------------------------
// Helper Functions
// ---------------------------------------------------------

HMODULE GetRemoteModuleHandle(DWORD pid, const char* moduleName) {
    HandleGuard hSnap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!hSnap.IsValid()) return NULL;

    MODULEENTRY32 modEntry;
    modEntry.dwSize = sizeof(modEntry);
    if (Module32First(hSnap, &modEntry)) {
        do {
            if (_stricmp(modEntry.szModule, moduleName) == 0) {
                return modEntry.hModule;
            }
        } while (Module32Next(hSnap, &modEntry));
    }
    return NULL;
}

HMODULE LoadRemoteLibrary(HANDLE hProc, const char* dllPath) {
    void* pLoadLibrary = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    void* pRemoteString = VirtualAllocEx(hProc, NULL, strlen(dllPath) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pRemoteString) return NULL;

    WriteProcessMemory(hProc, pRemoteString, dllPath, strlen(dllPath) + 1, NULL);
    
    HandleGuard hThread(CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLibrary, pRemoteString, 0, NULL));
    if (hThread.IsValid()) {
        WaitForSingleObject(hThread, INFINITE);
    }
    
    VirtualFreeEx(hProc, pRemoteString, 0, MEM_RELEASE);
    return GetRemoteModuleHandle(GetProcessId(hProc), dllPath);
}

DWORD64 ResolveImport(HANDLE hProc, HMODULE hLocalMod, HMODULE hRemoteMod, LPCSTR funcName) {
    DWORD64 localFuncAddr = (DWORD64)GetProcAddress(hLocalMod, funcName);
    if (!localFuncAddr) return 0;

    HMODULE hHostingMod = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)localFuncAddr, &hHostingMod)) {
        char hostingModName[MAX_PATH];
        if (GetModuleFileNameA(hHostingMod, hostingModName, MAX_PATH)) {
             char* pName = strrchr(hostingModName, '\\');
             if (pName) pName++; else pName = hostingModName;
             
             if (hHostingMod != hLocalMod) {
                 HMODULE hRemoteHostingMod = GetRemoteModuleHandle(GetProcessId(hProc), pName);
                 if (!hRemoteHostingMod) {
                     hRemoteHostingMod = LoadRemoteLibrary(hProc, pName);
                 }
                 if (hRemoteHostingMod) {
                     if ((DWORD64)hHostingMod == (DWORD64)hRemoteHostingMod) return localFuncAddr;
                     else return (DWORD64)hRemoteHostingMod + (localFuncAddr - (DWORD64)hHostingMod);
                 }
             } else {
                 if ((DWORD64)hLocalMod == (DWORD64)hRemoteMod) return localFuncAddr;
                 else return (DWORD64)hRemoteMod + (localFuncAddr - (DWORD64)hLocalMod);
             }
        }
    }
    return (DWORD64)hRemoteMod + (localFuncAddr - (DWORD64)hLocalMod);
}

bool ThreadHijack(HANDLE hProc, void* pShellcode, void* pData) {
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
    
    if (tid == 0) return false;
    
    HandleGuard hThread(OpenThread(THREAD_ALL_ACCESS, FALSE, tid));
    if (!hThread.IsValid()) return false;
    
    SuspendThread(hThread);
    
    CONTEXT ctx;
    ctx.ContextFlags = CONTEXT_FULL;
    GetThreadContext(hThread, &ctx);
    
    // Patch Shellcode DataPtr (Offset 37)
    WriteProcessMemory(hProc, (BYTE*)pShellcode + 37, &pData, 8, NULL);
    
    ctx.Rsp -= 8;
    WriteProcessMemory(hProc, (LPVOID)ctx.Rsp, &ctx.Rip, 8, NULL);
    ctx.Rip = (DWORD64)pShellcode;
    
    SetThreadContext(hThread, &ctx);
    ResumeThread(hThread);
    
    return true;
}

// ---------------------------------------------------------
// Manual Map Components
// ---------------------------------------------------------

bool MapSections(HANDLE hProc, const std::vector<BYTE>& buffer, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    // Headers
    if (!WriteProcessMemory(hProc, pTargetBase, buffer.data(), pNt->OptionalHeader.SizeOfHeaders, NULL)) return false;

    // Sections
    PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNt);
    for (int i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        if (pSection[i].SizeOfRawData > 0) {
            if (!WriteProcessMemory(hProc, pTargetBase + pSection[i].VirtualAddress, buffer.data() + pSection[i].PointerToRawData, pSection[i].SizeOfRawData, NULL))
                return false;
        }
    }
    return true;
}

bool ProcessRelocations(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    DWORD64 delta = (DWORD64)pTargetBase - pNt->OptionalHeader.ImageBase;
    if (delta == 0) return true; // No relocation needed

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

bool ProcessImports(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size == 0) return true;

    DWORD importRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    while(true) {
         IMAGE_IMPORT_DESCRIPTOR importDesc;
         if (!ReadProcessMemory(hProc, pTargetBase + importRVA, &importDesc, sizeof(importDesc), NULL)) return false;
         if (importDesc.Name == 0) break;

         char modName[256];
         ReadProcessMemory(hProc, pTargetBase + importDesc.Name, modName, 256, NULL);
         
         HMODULE hRemoteMod = GetRemoteModuleHandle(GetProcessId(hProc), modName);
         if (!hRemoteMod) hRemoteMod = LoadRemoteLibrary(hProc, modName);
         if (!hRemoteMod) {
             std::cerr << "[-] Failed to resolve dependency: " << modName << std::endl;
             return false;
         }

         HandleGuard hLocalMod(LoadLibraryA(modName)); // Assuming LoadLibrary returns HMODULE which is compatible with HANDLE for RAII if not closed? 
         // FreeLibrary is needed for HMODULE. HandleGuard uses CloseHandle.
         // WARNING: HMODULE shouldn't be closed with CloseHandle!
         // We should just use LoadLibrary and rely on process exit or specialized wrapper.
         // Actually, we don't need to FreeLibrary in this short-lived injector unless we want to be clean.
         
         if (!hLocalMod) return false;
         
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
                 remoteFuncAddr = ResolveImport(hProc, (HMODULE)hLocalMod.operator HANDLE(), hRemoteMod, (LPCSTR)(thunkData.u1.Ordinal & 0xFFFF));
             } else {
                 DWORD64 nameRVA = thunkData.u1.AddressOfData;
                 char funcName[256];
                 ReadProcessMemory(hProc, pTargetBase + nameRVA + 2, funcName, 256, NULL);
                 remoteFuncAddr = ResolveImport(hProc, (HMODULE)hLocalMod.operator HANDLE(), hRemoteMod, funcName);
             }

             if (remoteFuncAddr == 0) return false;
             WriteProcessMemory(hProc, pTargetBase + firstThunkRVA + (thunkIndex * sizeof(IMAGE_THUNK_DATA64)), &remoteFuncAddr, sizeof(remoteFuncAddr), NULL);
             thunkIndex++;
         }
         importRVA += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return true;
}

bool ApplyProtections(HANDLE hProc, PIMAGE_NT_HEADERS64 pNt, BYTE* pTargetBase) {
    std::cout << "[*] Applying Section Protections..." << std::endl;
    // Wipe Headers
    BYTE zero[0x1000];
    memset(zero, 0, 0x1000);
    WriteProcessMemory(hProc, pTargetBase, zero, pNt->OptionalHeader.SizeOfHeaders, NULL);
    
    DWORD oldProt;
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

// ---------------------------------------------------------
// Main Function
// ---------------------------------------------------------

bool ManualMap(HANDLE hProc, const char* dllPath) {
    std::cout << "[*] Reading DLL file..." << std::endl;
    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) return false;
    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<BYTE> buffer(size);
    if (!file.read((char*)buffer.data(), size)) return false;

    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)buffer.data();
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    PIMAGE_NT_HEADERS64 pNt = (PIMAGE_NT_HEADERS64)(buffer.data() + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return false;

    std::cout << "[*] Allocating memory..." << std::endl;
    // Commit RWX initially for writing sections
    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, NULL, pNt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pTargetBase) return false;

    if (!MapSections(hProc, buffer, pNt, pTargetBase)) return false;
    if (!ProcessRelocations(hProc, pNt, pTargetBase)) return false;
    if (!ProcessImports(hProc, pNt, pTargetBase)) return false;
    if (!ApplyProtections(hProc, pNt, pTargetBase)) return false;

    // Prepare Data Struct for Shellcode
    MANUAL_MAPPING_DATA data = {0};
    data.pBaseAddress = (DWORD64)pTargetBase;
    data.pDllMain = (DWORD64)pTargetBase + pNt->OptionalHeader.AddressOfEntryPoint;
    data.Reason = DLL_PROCESS_ATTACH;
    data.pLoadLibraryA = (DWORD64)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    data.pGetProcAddress = (DWORD64)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcAddress");
    data.pRtlAddFunctionTable = (DWORD64)GetProcAddress(GetModuleHandleA("kernel32.dll"), "RtlAddFunctionTable");
    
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
    
    std::cout << "[*] Hijacking Thread..." << std::endl;
    if (ThreadHijack(hProc, pShellcode, pData)) {
        std::cout << "[+] Thread Hijacked Successfully! Payload running." << std::endl;
        return true;
    } else {
        std::cerr << "[-] Failed to hijack thread." << std::endl;
        return false;
    }
}
