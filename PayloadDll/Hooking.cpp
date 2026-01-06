#include "Hooking.h"
#include <windows.h>
#include <vector>

// ---------------------------------------------------------
// Minimal Length Disassembler (Heuristic for Demo)
// WARNING: Not production ready. Use Zydis/MinHook in prod.
// ---------------------------------------------------------
size_t GetInstructionLength(BYTE* ip) {
    BYTE b0 = *ip;
    BYTE b1 = *(ip + 1);

    // 1-byte instructions
    if (b0 == 0x50) return 1; // push rax
    if (b0 == 0x51) return 1; // push rcx
    if (b0 == 0x52) return 1; // push rdx
    if (b0 == 0x53) return 1; // push rbx
    if (b0 == 0x54) return 1; // push rsp
    if (b0 == 0x55) return 1; // push rbp
    if (b0 == 0x56) return 1; // push rsi
    if (b0 == 0x57) return 1; // push rdi
    if (b0 == 0x90) return 1; // nop
    if (b0 == 0xC3) return 1; // ret
    if (b0 == 0xCC) return 1; // int 3

    // REX Prefix (0x40 - 0x4F)
    if ((b0 & 0xF0) == 0x40) {
        BYTE opcode = b1;
        // mov rbp, rsp (48 89 E5)
        if (opcode == 0x89 && *(ip + 2) == 0xE5) return 3;
        // sub rsp, imm8 (48 83 EC XX)
        if (opcode == 0x83 && *(ip + 2) == 0xEC) return 4;
        // sub rsp, imm32 (48 81 EC XX XX XX XX)
        if (opcode == 0x81 && *(ip + 2) == 0xEC) return 7;
        // mov reg, [rip + offset] (48 8B XX XX XX XX XX)
        if (opcode == 0x8B) return 7;
        // lea reg, [rip + offset] (48 8D XX XX XX XX XX)
        if (opcode == 0x8D) return 7;
        // mov [rsp + offset], reg (48 89 ...)
        if (opcode == 0x89) return 5;
    }

    // 2-byte instructions
    if (b0 == 0x33) return 2; // xor reg, reg
    if (b0 == 0x85) return 2; // test reg, reg

    // Default fallback (still risky, but improved for demo)
    return 1;
}

bool Hooking::Init() {
    return true;
}

bool Hooking::Hook(void* target, void* detour, void** original) {
    BYTE* pTarget = (BYTE*)target;
    
    // 1. Calculate length of stolen bytes (need >= 14 bytes for absolute JMP)
    size_t stolenLen = 0;
    while (stolenLen < 14) {
        size_t instLen = GetInstructionLength(pTarget + stolenLen);
        stolenLen += instLen;
    }
    
    // 2. Allocate Trampoline
    // We need: Stolen Bytes + JMP Back (14 bytes)
    BYTE* pTrampoline = (BYTE*)VirtualAlloc(NULL, stolenLen + 14, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!pTrampoline) return false;
    
    // 3. Copy Stolen Bytes to Trampoline
    memcpy(pTrampoline, pTarget, stolenLen);
    
    // 4. Append JMP Back to Trampoline
    // FF 25 00 00 00 00 (JMP [RIP+0])
    pTrampoline[stolenLen] = 0xFF;
    pTrampoline[stolenLen + 1] = 0x25;
    *(DWORD*)(pTrampoline + stolenLen + 2) = 0;
    *(DWORD64*)(pTrampoline + stolenLen + 6) = (DWORD64)(pTarget + stolenLen);
    
    *original = pTrampoline;
    
    // 5. Overwrite Target with JMP to Detour
    DWORD oldProt;
    VirtualProtect(pTarget, stolenLen, PAGE_EXECUTE_READWRITE, &oldProt);
    
    // FF 25 00 00 00 00 (JMP [RIP+0])
    pTarget[0] = 0xFF;
    pTarget[1] = 0x25;
    *(DWORD*)(pTarget + 2) = 0;
    *(DWORD64*)(pTarget + 6) = (DWORD64)detour;
    
    // NOP the rest
    for (size_t i = 14; i < stolenLen; i++) {
        pTarget[i] = 0x90;
    }
    
    VirtualProtect(pTarget, stolenLen, oldProt, &oldProt);
    FlushInstructionCache(GetCurrentProcess(), pTarget, stolenLen);
    
    return true;
}

bool Hooking::Unhook(void* target) {
    // Not implemented for this simple demo
    return false;
}
