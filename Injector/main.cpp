#include <iostream>
#include <string>
#include "../ManualMapLib/ManualMapper.h"

std::string GetErrorString(InjectionError err) {
    switch (err) {
        case InjectionError::Success: return "Success";
        case InjectionError::InvalidProcess: return "Invalid Process";
        case InjectionError::FileOpenError: return "File Open Error";
        case InjectionError::FileReadError: return "File Read Error";
        case InjectionError::InvalidPE: return "Invalid PE Header";
        case InjectionError::ArchitectureMismatch: return "Architecture Mismatch";
        case InjectionError::AllocationFailed: return "Allocation Failed";
        case InjectionError::MappingFailed: return "Mapping Failed";
        case InjectionError::RelocationFailed: return "Relocation Failed";
        case InjectionError::ImportResolutionFailed: return "Import Resolution Failed";
        case InjectionError::ProtectionFailed: return "Protection Failed";
        case InjectionError::ShellcodeAllocationFailed: return "Shellcode Allocation Failed";
        case InjectionError::ThreadHijackFailed: return "Thread Hijack Failed";
        case InjectionError::UnknownError: return "Unknown Error";
        default: return "Unknown Error Code";
    }
}

void ConsoleLogger(const char* msg) {
    std::cout << "[Lib] " << msg << std::endl;
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cout << "Usage: Injector.exe <PID> <DLL_PATH>" << std::endl;
        return 1;
    }

    DWORD pid = atoi(argv[1]);
    const char* dllPath = argv[2];

    std::cout << "Injecting " << dllPath << " into PID " << pid << "..." << std::endl;
    std::cout << "Note: Running in Maximum Stealth Mode (Headers Erased)" << std::endl;

    ManualMapper::SetLogger(ConsoleLogger);

    InjectionError err = ManualMapper::Inject(pid, dllPath);
    
    if (err == InjectionError::Success) {
        std::cout << "[+] Injection successful!" << std::endl;
        return 0;
    } else {
        std::cerr << "[-] Injection failed. Error: " << GetErrorString(err) << std::endl;
        return 1;
    }
}