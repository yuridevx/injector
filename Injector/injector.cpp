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
    DWORD   Reason;
    BYTE    Status;
};

// ---------------------------------------------------------
// Shellcode: Robust Loader (TLS, DllMain)
// ---------------------------------------------------------
unsigned char loader_shellcode[] = {
    // Prologue (Save All Regs - 16 registers * 8 = 128 bytes)
    // IMPORTANT: Stack Alignment.
    // RSP is usually aligned when entering a thread, but if we interrupt, it could be anything.
    // However, x64 calling convention requires 16-byte alignment before 'call'.
    
    // Push all registers
    0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
    0x9C, // pushfq
    
    // Save RSP to RBP so we can restore later
    0x48, 0x89, 0xE5,             // mov rbp, rsp
    
    // Align Stack
    0x48, 0x83, 0xE4, 0xF0,       // and rsp, -16
    0x48, 0x83, 0xEC, 0x20,       // sub rsp, 32 (Shadow Space)
    
    // Load Data Pointer (Offset 37)
    // 37 because of push instructions length?
    // Let's re-calculate offsets or use a signature scan/placeholder.
    // 23 pushes (1-2 bytes each) + mov + and + sub.
    // Better to use "lea rax, [rip+offset]" but data is not in code.
    // We patched it manually.
    0x48, 0xB9, 0x00,0,0,0,0,0,0,0, // mov rcx, DataPtr
    
    // TLS Callbacks
    0x48, 0x89, 0xCB,             // mov rbx, rcx (Save DataPtr)
    0x48, 0x83, 0x7B, 0x28, 0x00, // cmp qword ptr [rbx+0x28], 0
    0x74, 0x30,                   // je SkipTLS
    
    0x48, 0x8B, 0x43, 0x28,       // mov rax, [rbx+0x28] (TlsDirectory)
    0x48, 0x8B, 0x70, 0x18,       // mov rsi, [rax+0x18] (Callbacks)
    
    // Loop
    0x48, 0x8B, 0x06,             // mov rax, [rsi]
    0x48, 0x85, 0xC0,             // test rax, rax
    0x74, 0x19,                   // je SkipTLS
    
    0x48, 0x8B, 0x4B, 0x18,       // mov rcx, [rbx+0x18]
    0x8B, 0x53, 0x34,             // mov edx, [rbx+0x34]
    0x45, 0x31, 0xC0,             // xor r8d, r8d
    
    0xFF, 0xD0,                   // call rax
    
    0x48, 0x83, 0xC6, 0x08,       // add rsi, 8
    0xEB, 0xE4,                   // jmp TlsLoop
    
    // SkipTLS:
    
    // Call DllMain
    0x48, 0x8B, 0x4B, 0x18,       // mov rcx, [rbx+0x18]
    0x8B, 0x53, 0x34,             // mov edx, [rbx+0x34]
    0x45, 0x31, 0xC0,             // xor r8d, r8d
    
    0xFF, 0x53, 0x20,             // call [rbx+0x20]
    
    // Epilogue
    0x48, 0x89, 0xEC,             // mov rsp, rbp (Restore Stack Pointer)
    0x9D, // popfq
    0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5D, 0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0x58,
    
    0xC3                          // ret (Returns to where we hijacked)
};

// ... (Helpers: GetRemoteModuleHandle, LoadRemoteLibrary, ResolveImport same)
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
    // 0x50 ... 0x9C (Pushes) -> ~35 bytes?
    // 23 pushes = 23 - 46 bytes. 
    // Let's count EXACTLY.
    // 50 53 51 52 56 57 55 (7 bytes)
    // 41 50 ... 41 57 (16 bytes: 2 bytes each * 8 = 16)
    // 9C (1 byte)
    // Total Pushes = 7 + 16 + 1 = 24 bytes.
    // mov rbp, rsp (3 bytes: 48 89 E5)
    // and rsp, -16 (4 bytes: 48 83 E4 F0)
    // sub rsp, 32 (4 bytes: 48 83 EC 20)
    // Total Prologue = 24 + 3 + 4 + 4 = 35 bytes.
    // Offset for 'mov rcx, DataPtr' starts at 35.
    // The immediate value is at 35 + 2 = 37.
    
    WriteProcessMemory(hProc, (BYTE*)pShellcode + 37, &pData, 8, NULL);
    
    // Hijack Stack
    ctx.Rsp -= 8;
    WriteProcessMemory(hProc, (LPVOID)ctx.Rsp, &ctx.Rip, 8, NULL);
    ctx.Rip = (DWORD64)pShellcode;
    
    SetThreadContext(hThread, &ctx);
    ResumeThread(hThread);
    CloseHandle(hThread);
    
    return true;
}

bool ManualMap(HANDLE hProc, const char* dllPath) {
    // ... (Same logic as before, just ensuring clean state)
    // ...
    // Copying just the essential parts for brevity since helper functions are defined above
    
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
    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, NULL, pNt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pTargetBase) return false;

    WriteProcessMemory(hProc, pTargetBase, buffer.data(), pNt->OptionalHeader.SizeOfHeaders, NULL);

    PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNt);
    for (int i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        if (pSection[i].SizeOfRawData > 0) {
            WriteProcessMemory(hProc, pTargetBase + pSection[i].VirtualAddress, buffer.data() + pSection[i].PointerToRawData, pSection[i].SizeOfRawData, NULL);
        }
    }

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

    BYTE zero[0x1000];
    memset(zero, 0, 0x1000);
    WriteProcessMemory(hProc, pTargetBase, zero, pNt->OptionalHeader.SizeOfHeaders, NULL);
    
    MANUAL_MAPPING_DATA data = {0};
    data.pBaseAddress = (DWORD64)pTargetBase;
    data.pDllMain = (DWORD64)pTargetBase + pNt->OptionalHeader.AddressOfEntryPoint;
    data.Reason = DLL_PROCESS_ATTACH;
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size > 0) {
        data.pTlsDirectory = (DWORD64)pTargetBase + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        data.TlsSize = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size;
    }

    void* pData = VirtualAllocEx(hProc, NULL, sizeof(MANUAL_MAPPING_DATA), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WriteProcessMemory(hProc, pData, &data, sizeof(data), NULL);
    
    void* pShellcode = VirtualAllocEx(hProc, NULL, sizeof(loader_shellcode), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    WriteProcessMemory(hProc, pShellcode, loader_shellcode, sizeof(loader_shellcode), NULL);
    
    std::cout << "[*] Hijacking Thread..." << std::endl;
    if (ThreadHijack(hProc, pShellcode, pData)) {
        std::cout << "[+] Thread Hijacked Successfully! Payload running." << std::endl;
        return true;
    } else {
        std::cerr << "[-] Failed to hijack thread." << std::endl;
        return false;
    }
}
