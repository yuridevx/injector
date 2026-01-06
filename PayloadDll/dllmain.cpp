#include <windows.h>
#include <iostream>
#include "Hooking.h"
#include "Scanner.h"
#include "../ManualMapLib/XorStr.h"

// Helper to log to file (since we might not have a console attached properly or it's messy)
void Log(const char* fmt, ...) {
    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    HANDLE hFile = CreateFileA("C:\\Windows\\Temp\\payload_log.txt", FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        hFile = CreateFileA("payload_log.txt", FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    
    if (hFile != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(hFile, buffer, lstrlenA(buffer), &written, NULL);
        CloseHandle(hFile);
    }
    
    // Also try to print to stdout if available
    HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hStdOut != INVALID_HANDLE_VALUE) {
        WriteConsoleA(hStdOut, buffer, lstrlenA(buffer), NULL, NULL);
    }
}

// ---------------------------------------------------------
// Hooks
// ---------------------------------------------------------

typedef void (*SecretFunction_t)(int);
SecretFunction_t oSecretFunction = nullptr;

void DetourSecretFunction(int id) {
    Log("[HOOK] Intercepted SecretFunction(ID: %d)\n", id);
    
    // Modify argument
    int newId = id + 1000;
    Log("[HOOK] Modified ID to %d\n", newId);
    
    // Call original
    if (oSecretFunction) oSecretFunction(newId);
    
    Log("[HOOK] Returned from original\n");
}

// ---------------------------------------------------------
// Main
// ---------------------------------------------------------

// TLS Callback
void NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved) {
    if (Reason == DLL_PROCESS_ATTACH) {
        Log("[TLS] TLS Callback Executed! DllHandle: %p\n", DllHandle);
    }
}

#pragma comment (linker, "/INCLUDE:_tls_used")
#pragma comment (linker, "/INCLUDE:tls_callback_func")
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK tls_callback_func = TlsCallback;
#pragma const_seg()

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        Log("[DllMain] Process Attach. Module Base: %p\n", hModule);
        
        // 1. Test Imports (Forwarder Check)
        // HeapAlloc is often forwarded to ntdll.RtlAllocateHeap
        {
            void* pMem = HeapAlloc(GetProcessHeap(), 0, 1024);
            if (pMem) {
                Log("[Import] HeapAlloc (Forwarded) worked! Ptr: %p\n", pMem);
                HeapFree(GetProcessHeap(), 0, pMem);
            } else {
                Log("[Import] HeapAlloc failed! Imports might be broken.\n");
            }
        }

        HMODULE hMain = GetModuleHandle(NULL);
        if (!hMain) return TRUE;

        // 2. Test Scanner
        {
            // Scan for the marker 0xDEADBEEF in SecretFunction
            // Pattern: EF BE AD DE (Little Endian)
            void* pMarker = Scanner::Scan(hMain, "\xEF\xBE\xAD\xDE", "xxxx");
            if (pMarker) {
                Log("[Scanner] Found 0xDEADBEEF marker at %p\n", pMarker);
            } else {
                Log("[Scanner] Failed to find 0xDEADBEEF marker.\n");
            }
        }

        // 3. Install Hooks
        {
            // We use GetProcAddress here to be reliable for the hook test, 
            // but in a real scenario we'd use the scanner result.
            void* pSecretFn = (void*)GetProcAddress(hMain, XOR("SecretFunction"));
            if (pSecretFn) {
                Log("[Hook] Hooking SecretFunction at %p...\n", pSecretFn);
                if (Hooking::Hook(pSecretFn, (void*)DetourSecretFunction, (void**)&oSecretFunction)) {
                    Log("[Hook] SecretFunction hooked successfully!\n");
                } else {
                    Log("[Hook] Failed to hook SecretFunction.\n");
                }
            } else {
                Log("[Hook] Could not find SecretFunction export.\n");
            }
        }
        break;
    }
    return TRUE;
}
