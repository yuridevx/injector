#pragma once
#include <windows.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <TlHelp32.h>

// Simple RAII wrapper for HANDLE
class HandleGuard {
public:
    HandleGuard(HANDLE h = NULL) : m_h(h) {}
    ~HandleGuard() { if (IsValid()) CloseHandle(m_h); }

    // Disable copy
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;

    // Enable move
    HandleGuard(HandleGuard&& other) noexcept : m_h(other.m_h) { other.m_h = NULL; }
    HandleGuard& operator=(HandleGuard&& other) noexcept {
        if (this != &other) {
            if (IsValid()) CloseHandle(m_h);
            m_h = other.m_h;
            other.m_h = NULL;
        }
        return *this;
    }

    operator HANDLE() const { return m_h; }
    // Remove operator& to avoid confusion and potential issues with address-of operator
    // Or return HANDLE* m_h address if intended for Output parameters, but that's risky if handle is already valid.
    // Better to use explicit getters or refactor usage.
    
    bool IsValid() const { return m_h != NULL && m_h != INVALID_HANDLE_VALUE; }
    void Reset(HANDLE h = NULL) {
        if (IsValid()) CloseHandle(m_h);
        m_h = h;
    }

private:
    HANDLE m_h;
};

bool ManualMap(HANDLE hProc, const char* dllPath);
