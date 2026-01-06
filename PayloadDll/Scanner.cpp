#include "Scanner.h"
#include <windows.h>
#include <vector>

// PEB definitions (simplified for x64)
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _PEB_LDR_DATA {
    BYTE       Reserved1[8];
    PVOID      Reserved2[3];
    LIST_ENTRY InMemoryOrderModuleList;
} PEB_LDR_DATA, *PPEB_LDR_DATA;

typedef struct _PEB {
    BYTE          Reserved1[2];
    BYTE          BeingDebugged;
    BYTE          Reserved2[1];
    PVOID         Reserved3[2];
    PPEB_LDR_DATA Ldr;
} PEB, *PPEB;

typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID      DllBase;
    PVOID      EntryPoint;
    ULONG      SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;

void* Scanner::Scan(const char* pattern, const char* mask) {
    return Scan(GetModuleHandle(NULL), pattern, mask);
}

void* Scanner::Scan(HMODULE hMod, const char* pattern, const char* mask) {
    if (!hMod) return nullptr;
    
    // Get SizeOfImage from PE Header manually
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)hMod;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    
    PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)((BYTE*)hMod + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    
    DWORD size = pNt->OptionalHeader.SizeOfImage;
    
    return Scan((void*)hMod, size, pattern, mask);
}

void* Scanner::Scan(void* start, size_t length, const char* pattern, const char* mask) {
    const char* current = (const char*)start;
    size_t patternLen = strlen(mask);
    
    for (size_t i = 0; i < length - patternLen; i++) {
        bool found = true;
        for (size_t j = 0; j < patternLen; j++) {
            if (mask[j] != '?' && pattern[j] != current[i + j]) {
                found = false;
                break;
            }
        }
        
        if (found) {
            return (void*)&current[i];
        }
    }
    
    return nullptr;
}
