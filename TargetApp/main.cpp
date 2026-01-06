#include <iostream>
#include <windows.h>

int main() {
    SetConsoleTitleA("Target Application");
    std::cout << "Target Application Started." << std::endl;
    std::cout << "Process ID: " << GetCurrentProcessId() << std::endl;
    std::cout << "Waiting for injection..." << std::endl;

    while (true) {
        Sleep(1000);
        std::cout << "." << std::flush;
    }

    return 0;
}
