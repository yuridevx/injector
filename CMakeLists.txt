cmake_minimum_required(VERSION 3.10)
project(ManualMapDemo)

if(NOT WIN32)
    message(FATAL_ERROR "This project is strictly for Windows.")
endif()

if(NOT MSVC)
    message(FATAL_ERROR "This project requires the Microsoft Visual C++ (MSVC) compiler.")
endif()

set(CMAKE_CXX_STANDARD 17)
enable_language(ASM_MASM)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# Target App
add_executable(TargetApp TargetApp/main.cpp)
target_compile_options(TargetApp PRIVATE "/guard:cf-")

# Payload DLL
add_library(Payload SHARED 
    PayloadDll/dllmain.cpp
    PayloadDll/Hooking.cpp
    PayloadDll/Scanner.cpp
)
# Removed user32 and psapi dependencies for stealth/stability
# target_link_libraries(Payload user32 psapi) 
target_compile_options(Payload PRIVATE "/MT$<$<CONFIG:Debug>:d>" "/GS-" "/guard:cf-")

# ManualMapLib (Static Library)
add_library(ManualMapLib STATIC 
    ManualMapLib/ManualMapper.cpp
    ManualMapLib/ManualMapper.h 
    ManualMapLib/shellcode.asm
)
# Ensure include directory is available to consumers
target_include_directories(ManualMapLib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/ManualMapLib)

# Injector (CLI Tool)
add_executable(Injector Injector/main.cpp)
target_link_libraries(Injector ManualMapLib user32)
