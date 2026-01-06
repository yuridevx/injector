#include <windows.h>

void WriteToFile(const char* data) {
    // Use absolute path to ensure we know where it is
    HANDLE hFile = CreateFileA("C:\\Windows\\Temp\\payload_log.txt", FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        // Fallback to current directory if C:\Windows\Temp fails
        hFile = CreateFileA("payload_log.txt", FILE_APPEND_DATA, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    
    if (hFile != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(hFile, data, lstrlenA(data), &written, NULL);
        CloseHandle(hFile);
    }
}

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        WriteToFile("Payload injected successfully! (Run 38)\r\n");
        
        HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (hStdOut != INVALID_HANDLE_VALUE) {
             const char* msg = "\n[+] Payload Injected! (Direct from DllMain)\n";
             WriteConsoleA(hStdOut, msg, lstrlenA(msg), NULL, NULL);
        }
        break;
    }
    return TRUE;
}
