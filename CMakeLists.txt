cmake_minimum_required(VERSION 3.10)
project(ManualMapDemo)

set(CMAKE_CXX_STANDARD 17)

# Enable MASM
enable_language(ASM_MASM)

# Use static runtime
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# Output directories
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# Target App
add_executable(TargetApp TargetApp/main.cpp)
if(MSVC)
    target_compile_options(TargetApp PRIVATE "/guard:cf-")
endif()

# Payload DLL
add_library(Payload SHARED PayloadDll/dllmain.cpp)
target_link_libraries(Payload user32)

if(MSVC)
    target_compile_options(Payload PRIVATE "/MT$<$<CONFIG:Debug>:d>" "/GS-" "/guard:cf-")
endif()

# Injector
# Add shellcode.asm
add_executable(Injector Injector/main.cpp Injector/injector.cpp Injector/injector.h Injector/shellcode.asm)
if(WIN32)
    target_link_libraries(Injector user32)
endif()
