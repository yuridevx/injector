#include "injector.h"

// ---------------------------------------------------------
// Structures for Shellcode Data
// ---------------------------------------------------------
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

// ---------------------------------------------------------
// Shellcode Symbols (Linked from MASM)
// ---------------------------------------------------------
extern "C" void LoaderShellcode();
extern "C" void LoaderShellcodeEnd();

HMODULE GetRemoteModuleHandle(DWORD pid, const char* moduleName) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnap == INVALID_HANDLE_VALUE) return NULL;
    MODULEENTRY32 modEntry;
    modEntry.dwSize = sizeof(modEntry);
    if (Module32First(hSnap, &modEntry)) {
        do {
            if (_stricmp(modEntry.szModule, moduleName) == 0) {
                CloseHandle(hSnap);
                return modEntry.hModule;
            }
        } while (Module32Next(hSnap, &modEntry));
    }
    CloseHandle(hSnap);
    return NULL;
}

HMODULE LoadRemoteLibrary(HANDLE hProc, const char* dllPath) {
    void* pLoadLibrary = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    void* pRemoteString = VirtualAllocEx(hProc, NULL, strlen(dllPath) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WriteProcessMemory(hProc, pRemoteString, dllPath, strlen(dllPath) + 1, NULL);
    HANDLE hThread = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLibrary, pRemoteString, 0, NULL);
    WaitForSingleObject(hThread, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);
    VirtualFreeEx(hProc, pRemoteString, 0, MEM_RELEASE);
    return GetRemoteModuleHandle(GetProcessId(hProc), dllPath);
}

DWORD64 ResolveImport(HANDLE hProc, HMODULE hLocalMod, HMODULE hRemoteMod, LPCSTR funcName, bool ordinal) {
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
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return false;
    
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
    CloseHandle(hSnap);
    if (tid == 0) return false;
    
    HANDLE hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, tid);
    if (!hThread) return false;
    
    SuspendThread(hThread);
    
    CONTEXT ctx;
    ctx.ContextFlags = CONTEXT_FULL;
    GetThreadContext(hThread, &ctx);
    
    // Check offset for DataPtr in shellcode
    // New Logic: 
    // push x23 (24 bytes)
    // mov rbp, rsp (3 bytes)
    // and rsp, -16 (4 bytes)
    // sub rsp, 32 (4 bytes)
    // Total Prologue = 35 bytes.
    // mov rcx, imm64 is at Offset 35.
    // The immediate value (8 bytes) starts at 35 + 2 = 37.
    
    WriteProcessMemory(hProc, (BYTE*)pShellcode + 37, &pData, 8, NULL);
    
    ctx.Rsp -= 8;
    WriteProcessMemory(hProc, (LPVOID)ctx.Rsp, &ctx.Rip, 8, NULL);
    ctx.Rip = (DWORD64)pShellcode;
    
    SetThreadContext(hThread, &ctx);
    ResumeThread(hThread);
    CloseHandle(hThread);
    
    return true;
}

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
    // Map as RWX first to populate
    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, NULL, pNt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pTargetBase) return false;

    // Headers
    WriteProcessMemory(hProc, pTargetBase, buffer.data(), pNt->OptionalHeader.SizeOfHeaders, NULL);

    // Sections
    PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNt);
    for (int i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        if (pSection[i].SizeOfRawData > 0) {
            WriteProcessMemory(hProc, pTargetBase + pSection[i].VirtualAddress, buffer.data() + pSection[i].PointerToRawData, pSection[i].SizeOfRawData, NULL);
        }
    }

    // Relocations
    DWORD64 delta = (DWORD64)pTargetBase - pNt->OptionalHeader.ImageBase;
    if (delta != 0 && pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size > 0) {
        DWORD relocRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        DWORD relocSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        DWORD bytesProcessed = 0;
        while (bytesProcessed < relocSize) {
            IMAGE_BASE_RELOCATION relocBlock;
            if (!ReadProcessMemory(hProc, pTargetBase + relocRVA + bytesProcessed, &relocBlock, sizeof(relocBlock), NULL)) break;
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
    }

    // Imports
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size > 0) {
        DWORD importRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        while(true) {
             IMAGE_IMPORT_DESCRIPTOR importDesc;
             if (!ReadProcessMemory(hProc, pTargetBase + importRVA, &importDesc, sizeof(importDesc), NULL)) break;
             if (importDesc.Name == 0) break;
             char modName[256];
             ReadProcessMemory(hProc, pTargetBase + importDesc.Name, modName, 256, NULL);
             HMODULE hRemoteMod = GetRemoteModuleHandle(GetProcessId(hProc), modName);
             if (!hRemoteMod) hRemoteMod = LoadRemoteLibrary(hProc, modName);
             HMODULE hLocalMod = LoadLibraryA(modName);
             
             DWORD64 originalFirstThunkRVA = importDesc.OriginalFirstThunk;
             DWORD64 firstThunkRVA = importDesc.FirstThunk;
             if (originalFirstThunkRVA == 0) originalFirstThunkRVA = firstThunkRVA;
             int thunkIndex = 0;
             while(true) {
                 IMAGE_THUNK_DATA64 thunkData;
                 ReadProcessMemory(hProc, pTargetBase + originalFirstThunkRVA + (thunkIndex * sizeof(IMAGE_THUNK_DATA64)), &thunkData, sizeof(thunkData), NULL);
                 if (thunkData.u1.AddressOfData == 0) break;
                 DWORD64 remoteFuncAddr = 0;
                 if (thunkData.u1.Ordinal & IMAGE_ORDINAL_FLAG64) remoteFuncAddr = ResolveImport(hProc, hLocalMod, hRemoteMod, (LPCSTR)(thunkData.u1.Ordinal & 0xFFFF), true);
                 else {
                     DWORD64 nameRVA = thunkData.u1.AddressOfData;
                     char funcName[256];
                     ReadProcessMemory(hProc, pTargetBase + nameRVA + 2, funcName, 256, NULL);
                     remoteFuncAddr = ResolveImport(hProc, hLocalMod, hRemoteMod, funcName, false);
                 }
                 WriteProcessMemory(hProc, pTargetBase + firstThunkRVA + (thunkIndex * sizeof(IMAGE_THUNK_DATA64)), &remoteFuncAddr, sizeof(remoteFuncAddr), NULL);
                 thunkIndex++;
             }
             importRVA += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }

    // Section Protections
    std::cout << "[*] Applying Section Protections..." << std::endl;
    // Wipe Headers
    BYTE zero[0x1000];
    memset(zero, 0, 0x1000);
    WriteProcessMemory(hProc, pTargetBase, zero, pNt->OptionalHeader.SizeOfHeaders, NULL);
    DWORD oldProt;
    VirtualProtectEx(hProc, pTargetBase, pNt->OptionalHeader.SizeOfHeaders, PAGE_READONLY, &oldProt);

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

    // Data Structure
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
    
    // Copy Shellcode
    size_t shellcodeSize = (size_t)LoaderShellcodeEnd - (size_t)LoaderShellcode;
    std::cout << "[*] Shellcode Size: " << shellcodeSize << " bytes" << std::endl;
    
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
