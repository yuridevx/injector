#pragma once
#include <windows.h>

class RemoteMemoryGuard {
public:
    RemoteMemoryGuard(HANDLE hProc, size_t size, DWORD protect = PAGE_EXECUTE_READWRITE) : m_hProc(hProc), m_pMem(NULL), m_size(size) {
        if (m_hProc && m_hProc != INVALID_HANDLE_VALUE) {
            m_pMem = VirtualAllocEx(m_hProc, NULL, m_size, MEM_COMMIT | MEM_RESERVE, protect);
        }
    }
    
    // Explicit constructor for existing memory (take ownership)
    RemoteMemoryGuard(HANDLE hProc, void* pMem) : m_hProc(hProc), m_pMem(pMem), m_size(0) {}

    ~RemoteMemoryGuard() {
        if (m_pMem && m_hProc) {
            VirtualFreeEx(m_hProc, m_pMem, 0, MEM_RELEASE);
        }
    }

    // Disable copy
    RemoteMemoryGuard(const RemoteMemoryGuard&) = delete;
    RemoteMemoryGuard& operator=(const RemoteMemoryGuard&) = delete;

    // Enable move
    RemoteMemoryGuard(RemoteMemoryGuard&& other) noexcept : m_hProc(other.m_hProc), m_pMem(other.m_pMem), m_size(other.m_size) {
        other.m_pMem = NULL;
    }
    RemoteMemoryGuard& operator=(RemoteMemoryGuard&& other) noexcept {
        if (this != &other) {
            if (m_pMem && m_hProc) VirtualFreeEx(m_hProc, m_pMem, 0, MEM_RELEASE);
            m_hProc = other.m_hProc;
            m_pMem = other.m_pMem;
            m_size = other.m_size;
            other.m_pMem = NULL;
        }
        return *this;
    }

    void* Get() const { return m_pMem; }
    bool IsValid() const { return m_pMem != NULL; }
    
    // Release ownership (prevent destruction)
    void* Release() {
        void* temp = m_pMem;
        m_pMem = NULL;
        return temp;
    }

private:
    HANDLE m_hProc;
    void* m_pMem;
    size_t m_size;
};
