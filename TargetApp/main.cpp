#include <iostream>
#include <windows.h>
#include <vector>
#include <intrin.h>

// A global variable to scan for
volatile int g_SecretValue = 1337;

// A function with a specific pattern
// We can use a unique signature of bytes
#pragma optimize("", off)
extern "C" __declspec(dllexport) void SecretFunction(int id) {
    // Add NOP sled for safe hooking (16 bytes)
    __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop();
    __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop(); __nop();

    // Unique marker bytes for scanner (e.g., some NOPs or specific constants)
    volatile int marker = 0xDEADBEEF;
    (void)marker; 

    printf("[Target] SecretFunction called with ID: %d. SecretValue: %d\n", id, g_SecretValue);
}
#pragma optimize("", on)

int main() {
    SetConsoleTitleA("Target Application");
    std::cout << "Target Application Started." << std::endl;
    std::cout << "Process ID: " << GetCurrentProcessId() << std::endl;
    std::cout << "SecretFunction Address: " << (void*)&SecretFunction << std::endl;
    std::cout << "g_SecretValue Address: " << (void*)&g_SecretValue << std::endl;
    std::cout << "Waiting for injection..." << std::endl;

    int counter = 0;
    while (true) {
        SecretFunction(counter++);
        Sleep(2000);
    }
    return 0;
}
