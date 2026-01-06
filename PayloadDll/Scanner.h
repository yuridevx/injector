#pragma once
#include <windows.h>
#include <vector>
#include <string>

class Scanner {
public:
    // Scan for a pattern in the main module
    // Pattern example: "\x48\x8B\x05\x00\x00\x00\x00"
    // Mask example: "xxx????"
    static void* Scan(const char* pattern, const char* mask);
    
    // Scan in a specific module
    static void* Scan(HMODULE hMod, const char* pattern, const char* mask);
    
    // Scan in a specific memory range
    static void* Scan(void* start, size_t length, const char* pattern, const char* mask);
};
