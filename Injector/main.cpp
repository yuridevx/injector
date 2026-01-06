#include <iostream>
#include <string>
#include <algorithm>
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

bool IsExeFile(const std::string& path) {
    if (path.length() < 4) return false;
    std::string ext = path.substr(path.length() - 4);
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    return ext == ".exe";
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cout << "Usage: Injector.exe <PID or EXE_PATH> <DLL_PATH>" << std::endl;
        return 1;
    }

    std::string target = argv[1];
    const char* dllPath = argv[2];
    
    ManualMapper::SetLogger(ConsoleLogger);

    if (IsExeFile(target)) {
        std::cout << "Launching " << target << " suspended..." << std::endl;
        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        
        if (!CreateProcessA(target.c_str(), NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
            std::cerr << "[-] Failed to create process. Error: " << GetLastError() << std::endl;
            return 1;
        }
        
        std::cout << "Process created with PID " << pi.dwProcessId << std::endl;
        std::cout << "Injecting payload..." << std::endl;
        
        InjectionError err = ManualMapper::Inject(pi.hProcess, pi.hThread, dllPath);
        
        if (err == InjectionError::Success) {
            std::cout << "[+] Injection successful! Resuming thread..." << std::endl;
            ResumeThread(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            return 0;
        } else {
            std::cerr << "[-] Injection failed. Error: " << GetErrorString(err) << std::endl;
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            return 1;
        }
        
    } else {
        DWORD pid = atoi(target.c_str());
        std::cout << "Injecting " << dllPath << " into PID " << pid << "..." << std::endl;
        
        InjectionError err = ManualMapper::Inject(pid, dllPath);
        
        if (err == InjectionError::Success) {
            std::cout << "[+] Injection successful!" << std::endl;
            return 0;
        } else {
            std::cerr << "[-] Injection failed. Error: " << GetErrorString(err) << std::endl;
            return 1;
        }
    }
}
