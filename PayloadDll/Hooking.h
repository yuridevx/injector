#pragma once
#include <windows.h>

class Hooking {
public:
    // Initialize the hooking engine
    static bool Init();
    
    // Hook a function using a trampoline
    // target: Address of the function to hook
    // detour: Address of our function
    // original: Pointer to receive the trampoline address (to call original)
    static bool Hook(void* target, void* detour, void** original);
    
    // Unhook a function
    static bool Unhook(void* target);
};
