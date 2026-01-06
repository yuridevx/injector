cmake_minimum_required(VERSION 3.10)
project(ManualMapDemo)

set(CMAKE_CXX_STANDARD 17)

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
    # Using /ENTRY:DllMain with SEH is painful because manual mapping requires
    # us to be freestanding, but SEH requires CRT support.
    # To demonstrate TLS callbacks and manual mapping robustness, we don't strictly need SEH inside the payload
    # for the proof of concept if it complicates the build this much. 
    # However, to be "production ready", we should handle exceptions.
    # The easiest way is to let the CRT initialize (remove /ENTRY), but that requires our injector 
    # to be perfect (TLS, Initialization).
    
    # Let's revert to standard CRT initialization. This tests our injector's ability to handle
    # a "Real" DLL (which uses CRT).
    target_compile_options(Payload PRIVATE "/MT$<$<CONFIG:Debug>:d>" "/GS-" "/guard:cf-")
    # No /ENTRY:DllMain. We rely on standard _DllMainCRTStartup.
endif()

# Injector
add_executable(Injector Injector/main.cpp Injector/injector.cpp Injector/injector.h)
if(WIN32)
    target_link_libraries(Injector user32)
endif()
