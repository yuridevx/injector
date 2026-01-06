#pragma once

// Minimal Compile-Time String Encryption (XOR)
// Use macros to force compile-time evaluation where possible

template <int X> struct XorStr {
    // This is a simplified version for the demo. 
    // In production, use a more robust implementation (e.g., SkCrypter)
    // to avoid the key being visible or easily seemingly.
    // Ideally, the key should be random per compilation.
};

// For this demo, we will simply use a helper that obfuscates string literals 
// to avoid cleartext strings in the binary. This is not "military grade" 
// but sufficient to defeat 'strings' utility.

#include <array>

namespace XorCompileTime {
    constexpr int Key = 0x55; // Simple fixed key for demo

    template <size_t N>
    struct EncryptedString {
        char content[N];
        
        constexpr EncryptedString(const char (&str)[N]) : content{} {
            for (size_t i = 0; i < N; ++i) {
                content[i] = str[i] ^ Key;
            }
        }
        
        void decrypt(char* buffer) const {
            for (size_t i = 0; i < N; ++i) {
                buffer[i] = content[i] ^ Key;
            }
        }
    };
}

#define XOR(str) ([]() { \
    constexpr auto encrypted = XorCompileTime::EncryptedString<sizeof(str)>(str); \
    static char decrypted[sizeof(str)]; \
    encrypted.decrypt(decrypted); \
    return decrypted; \
}())