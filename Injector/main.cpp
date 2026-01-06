#include "injector.h"

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cout << "Usage: Injector.exe <PID> <DLL_PATH>" << std::endl;
        return 1;
    }

    DWORD pid = atoi(argv[1]);
    const char* dllPath = argv[2];

    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProc) {
        std::cerr << "[-] Failed to open process: " << pid << std::endl;
        return 1;
    }

    if (ManualMap(hProc, dllPath)) {
        std::cout << "[+] Injection successful!" << std::endl;
    } else {
        std::cerr << "[-] Injection failed." << std::endl;
    }

    CloseHandle(hProc);
    return 0;
}
