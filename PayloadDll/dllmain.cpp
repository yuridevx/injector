#include <windows.h>
#include <iostream>

void WriteToFile(const char* data) {
    HANDLE hFile = CreateFileA("C:\\Windows\\Temp\\payload_log.txt", FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        hFile = CreateFileA("payload_log.txt", FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    
    if (hFile != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(hFile, data, lstrlenA(data), &written, NULL);
        CloseHandle(hFile);
    }
}

// TLS Callback
void NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved) {
    if (Reason == DLL_PROCESS_ATTACH) {
        WriteToFile("[TLS] TLS Callback Executed!\r\n");
    }
}

// Register TLS Callback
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
        WriteToFile("[DllMain] Process Attach\r\n");
        
        // Test SEH
        __try {
            WriteToFile("[SEH] Raising Exception...\r\n");
            int* p = nullptr;
            *p = 0; // Access Violation
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            WriteToFile("[SEH] Exception Caught! SEH is working.\r\n");
        }

        HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (hStdOut != INVALID_HANDLE_VALUE) {
             const char* msg = "\n[+] Payload Injected! (TLS + SEH Checked)\n";
             WriteConsoleA(hStdOut, msg, lstrlenA(msg), NULL, NULL);
        }
        break;
    }
    return TRUE;
}
