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
    # /ENTRY:DllMain skips CRT startup. 
    # /GS- disables stack cookies.
    # /guard:cf- disables Control Flow Guard.
    target_link_options(Payload PRIVATE "/ENTRY:DllMain")
    target_compile_options(Payload PRIVATE "/MT$<$<CONFIG:Debug>:d>" "/GS-" "/guard:cf-")
endif()

# Injector
add_executable(Injector Injector/main.cpp Injector/injector.cpp Injector/injector.h)
if(WIN32)
    target_link_libraries(Injector user32)
endif()
