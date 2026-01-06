#include "injector.h"

// Shellcode: Align Stack, Call DllMain, Return
unsigned char shellcode[] = {
    // Explicit Stack Alignment
    0x48, 0x83, 0xE4, 0xF0,             // and rsp, -16 (align to 16)
    0x48, 0x83, 0xEC, 0x20,             // sub rsp, 0x20 (32 bytes shadow)
    
    // Setup Call
    0x48, 0xB9, 0,0,0,0,0,0,0,0,        // mov rcx, BaseAddr (Imm at 10)
    0xBA, 0x01, 0x00, 0x00, 0x00,       // mov edx, 1
    0x49, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, // mov r8, 0
    0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, DllMainAddr (Imm at 35)
    0xFF, 0xD0,                         // call rax
    
    // Cleanup & Ret
    0x48, 0x83, 0xC4, 0x20,             // add rsp, 0x20
    0xC3                                // ret
};

// ... (Helpers same)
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
                     std::cout << "      [!] Loading missing dependency: " << pName << std::endl;
                     hRemoteHostingMod = LoadRemoteLibrary(hProc, pName);
                 }
                 if (hRemoteHostingMod) {
                     if ((DWORD64)hHostingMod == (DWORD64)hRemoteHostingMod) {
                         return localFuncAddr;
                     } else {
                         return (DWORD64)hRemoteHostingMod + (localFuncAddr - (DWORD64)hHostingMod);
                     }
                 }
             } else {
                 if ((DWORD64)hLocalMod == (DWORD64)hRemoteMod) {
                     return localFuncAddr;
                 } else {
                     return (DWORD64)hRemoteMod + (localFuncAddr - (DWORD64)hLocalMod);
                 }
             }
        }
    }
    return (DWORD64)hRemoteMod + (localFuncAddr - (DWORD64)hLocalMod);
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
    if (pNt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;

    std::cout << "[*] Allocating memory in target..." << std::endl;
    BYTE* pTargetBase = (BYTE*)VirtualAllocEx(hProc, NULL, pNt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pTargetBase) return false;
    std::cout << "[+] Allocated at: " << (void*)pTargetBase << std::endl;

    if (!WriteProcessMemory(hProc, pTargetBase, buffer.data(), pNt->OptionalHeader.SizeOfHeaders, NULL)) return false;

    PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNt);
    for (int i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
        if (pSection[i].SizeOfRawData > 0) {
            if (!WriteProcessMemory(hProc, pTargetBase + pSection[i].VirtualAddress, buffer.data() + pSection[i].PointerToRawData, pSection[i].SizeOfRawData, NULL)) return false;
        }
    }

    std::cout << "[*] Processing relocations..." << std::endl;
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

    std::cout << "[*] Processing imports..." << std::endl;
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size > 0) {
        DWORD importRVA = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        while(true) {
             IMAGE_IMPORT_DESCRIPTOR importDesc;
             if (!ReadProcessMemory(hProc, pTargetBase + importRVA, &importDesc, sizeof(importDesc), NULL)) break;
             if (importDesc.Name == 0) break;

             char modName[256];
             ReadProcessMemory(hProc, pTargetBase + importDesc.Name, modName, 256, NULL);
             // std::cout << "  Import: " << modName << std::endl;
             
             HMODULE hRemoteMod = GetRemoteModuleHandle(GetProcessId(hProc), modName);
             if (!hRemoteMod) {
                 hRemoteMod = LoadRemoteLibrary(hProc, modName);
                 if (!hRemoteMod) return false;
             }

             HMODULE hLocalMod = LoadLibraryA(modName); 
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
                     WORD ordinal = (WORD)(thunkData.u1.Ordinal & 0xFFFF);
                     remoteFuncAddr = ResolveImport(hProc, hLocalMod, hRemoteMod, (LPCSTR)ordinal, true);
                 } else {
                     DWORD64 nameRVA = thunkData.u1.AddressOfData;
                     char funcName[256];
                     ReadProcessMemory(hProc, pTargetBase + nameRVA + 2, funcName, 256, NULL);
                     remoteFuncAddr = ResolveImport(hProc, hLocalMod, hRemoteMod, funcName, false);
                 }

                 if (remoteFuncAddr == 0) {
                     std::cerr << "[-] Failed to resolve import." << std::endl;
                     return false;
                 }
                 
                 if (!WriteProcessMemory(hProc, pTargetBase + firstThunkRVA + (thunkIndex * sizeof(IMAGE_THUNK_DATA64)), &remoteFuncAddr, sizeof(remoteFuncAddr), NULL)) {
                      return false;
                 }
                 thunkIndex++;
             }
             importRVA += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }

    std::cout << "[*] Executing DllMain..." << std::endl;
    DWORD64 entryPoint = (DWORD64)pTargetBase + pNt->OptionalHeader.AddressOfEntryPoint;
    
    // Patch shellcode with correct offsets for new shellcode
    // 0: 48 83 E4 F0 (4)
    // 4: 48 83 EC 20 (4)
    // 8: 48 B9 ... (mov rcx, Imm at 10)
    // 18: BA 01... (5)
    // 23: 49 B8... (10)
    // 33: 48 B8... (mov rax, Imm at 35)
    
    *(DWORD64*)(shellcode + 10) = (DWORD64)pTargetBase;  // BaseAddr
    *(DWORD64*)(shellcode + 35) = (DWORD64)entryPoint;   // DllMainAddr
    
    void* pShellcode = VirtualAllocEx(hProc, NULL, sizeof(shellcode), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    WriteProcessMemory(hProc, pShellcode, shellcode, sizeof(shellcode), NULL);
    
    FlushInstructionCache(hProc, pTargetBase, pNt->OptionalHeader.SizeOfImage);
    FlushInstructionCache(hProc, pShellcode, sizeof(shellcode));
    
    HANDLE hThread = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)pShellcode, NULL, 0, NULL);
    if (!hThread) return false;
    
    WaitForSingleObject(hThread, INFINITE);
    
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    std::cout << "[+] DllMain thread exited with code: " << exitCode << std::endl;

    CloseHandle(hThread);
    VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);

    std::cout << "[+] Injection complete!" << std::endl;
    return true;
}
