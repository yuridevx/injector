# Stealthy DLL Injection Framework Architecture

## 1. Overview
This document outlines the architecture for a robust, stealthy DLL injection framework targeting Windows applications. The system is designed to inject a payload into a target process at the earliest possible stage (before the main entry point), utilizing manual mapping to avoid disk artifacts and standard API monitoring. It includes a modular hooking engine and a dynamic pattern scanning subsystem to ensure resilience against updates and obfuscation.

## 2. System Components

The architecture consists of three main components:
1.  **Injector (Loader)**: A standalone executable responsible for process creation, memory allocation, and mapping.
2.  **Manual Mapping Library**: A shared library (static or source-included) implementing the core injection logic.
3.  **Payload DLL**: The code to be executed within the target process, containing the Hooking Engine and Pattern Scanner.

### 2.1 Injector (Loader)
-   **Role**: Orchestrator.
-   **Capabilities**:
    -   **Process Launching**: Uses `CreateProcessA/W` with `CREATE_SUSPENDED` flag.
    -   **Process Attachment**: Can attach to existing processes (fallback).
    -   **Memory Operations**: Uses `VirtualAllocEx`, `WriteProcessMemory` to prepare the target.
    -   **Context Manipulation**: Uses `GetThreadContext` and `SetThreadContext` to redirect execution.

### 2.2 Manual Mapping Library
-   **Role**: Stealthy Image Loader.
-   **Technique**: Replicates the Windows PE Loader behavior manually in the target process.
-   **Key Steps**:
    1.  **File Parsing**: Reads the DLL from disk (or memory).
    2.  **Section Mapping**: Maps PE sections (Text, Data, RData) to their virtual addresses.
    3.  **Relocations**: Applies base relocations (delta between preferred and actual image base).
    4.  **Import Resolution**: Parses the Import Table, loads dependencies (if missing), and resolves function addresses using a custom remote `GetProcAddress`.
    5.  **Protection Application**: Sets correct memory protections (RX, RW, R) for sections.
    6.  **Header Erasure**: Wipes the PE header (DOS/NT headers) from the target memory to thwart simple scanners.
    7.  **Shellcode Injection**: Injects a small assembly stub to handle TLS callbacks and call `DllMain`.

### 2.3 Payload DLL
-   **Role**: The active agent inside the target.
-   **Subsystems**:
    -   **Core**: `DllMain` entry point.
    -   **Pattern Scanner**: Locates internal functions and globals dynamically.
    -   **Hooking Engine**: Intercepts function calls.

---

## 3. Execution Flow (Step-by-Step)

### Phase 1: Early-Stage Injection
1.  **Launch**: The Injector calls `CreateProcess("Target.exe", ..., CREATE_SUSPENDED, ...)`.
    -   The target process is created, but the main thread is suspended at the entry point (or `LdrInitializeThunk`).
    -   We obtain `PROCESS_INFORMATION` containing `hProcess` and `hThread`.
2.  **Preparation**: The Injector reads the Payload DLL into its own memory.

### Phase 2: Manual Mapping
3.  **Allocation**: Injector allocates memory in the Target (`VirtualAllocEx`) for the DLL image.
4.  **Mapping**: Injector copies headers and sections to the allocated memory.
5.  **Relocation**: Injector adjusts pointers in the target memory based on the new base address.
6.  **Imports**: Injector resolves imports.
    -   *Note*: Since the process is suspended and not fully initialized, some system DLLs (like `kernel32.dll` or `ntdll.dll`) might be loaded, but others might not. The Manual Mapper must be robust enough to load missing dependencies or rely on `LdrLoadDll` (via shellcode) if necessary. However, `kernel32` and `ntdll` are usually present very early.
7.  **Stealth**: Injector zeroes out the PE header in the target.

### Phase 3: Thread Hijacking & Execution
8.  **Shellcode Setup**: Injector allocates and writes the "Loader Shellcode" into the target.
    -   This shellcode is responsible for calling TLS callbacks and `DllMain`.
9.  **Context Capture**: Injector calls `GetThreadContext(hThread, &ctx)`.
10. **Redirection**:
    -   Injector saves the original `ctx.Rip` (Instruction Pointer).
    -   Injector sets `ctx.Rip` to the address of the Loader Shellcode.
    -   Injector updates `ctx.Rsp` (Stack Pointer) to simulate a return address (pushing the original RIP or a "return to original" stub).
11. **Resume**: Injector calls `SetThreadContext` and then `ResumeThread(hThread)`.

### Phase 4: In-Process Execution
12. **Shellcode Execution**:
    -   The main thread wakes up and executes the Shellcode.
    -   Shellcode executes TLS Callbacks.
    -   Shellcode calls `DllMain(..., DLL_PROCESS_ATTACH, ...)`.
13. **Payload Initialization**:
    -   `DllMain` initializes the Pattern Scanner and Hooking Engine.
    -   Hooks are placed.
14. **Return to Normalcy**:
    -   Shellcode returns (or jumps) to the original Entry Point (saved in step 10).
    -   The Target Application continues its normal initialization, now with hooks active.

---

## 4. Technical Subsystems

### 4.1 Resilient Function Hooking (Trampoline/Detour)
To intercept functions without crashing or being easily detected:
-   **Trampoline**:
    1.  Read the first N bytes (min 5 for `JMP Rel32`, usually more to preserve instruction integrity) of the target function.
    2.  Copy these bytes to a newly allocated executable memory block (the "Trampoline").
    3.  Append a `JMP` back to the target function (after the overwritten bytes) to the Trampoline.
    4.  Overwrite the start of the target function with a `JMP` to the Detour Function (our handler).
-   **Instruction Length Decoding**: A lightweight Length Disassembler (LDE) is required to ensure we don't overwrite half an instruction.
-   **Concurrency**: `VirtualProtect` is used to make memory writable. `InterlockedExchange` or suspending threads (if late injection) ensures atomicity. For early injection, we are the only running thread, so it's safe.

### 4.2 Dynamic Symbol Resolution (Pattern Scanning)
To locate functions that are not exported or are obfuscated:
-   **AOB (Array of Bytes) Scanning**:
    -   Pattern: `E8 ? ? ? ? 48 8B 0D` (Example).
    -   Mask: `x????xxx`.
-   **Algorithm**:
    -   Scan the `.text` section of the target module.
    -   Compare memory against the pattern/mask.
    -   Resolve relative offsets (e.g., extracting the target of a `CALL` or `LEA`).
-   **Optimization**: Use SIMD (SSE/AVX) for fast memory comparison if scanning large regions.

### 4.3 Memory Management Strategy
-   **Allocation**: Use `VirtualAllocEx` for the DLL image.
-   **Protection**: strictly enforce `PAGE_EXECUTE_READ` for code and `PAGE_READWRITE` for data. Avoid `PAGE_EXECUTE_READWRITE` (RWX) to evade heuristics.
-   **Cleanup**: The Injector should free the Shellcode memory after execution (or the Shellcode can free itself/wipe itself).
-   **Artifacts**:
    -   **VAD (Virtual Address Descriptor)**: The memory will appear as `Private` and `Commit`. It will not be backed by a file on disk (unlike `LoadLibrary`).
    -   **Module List**: The DLL will *not* appear in the PEB `LdrData` list (InLoadOrderModuleList, etc.), making it invisible to `CreateToolhelp32Snapshot`.

### 4.4 Shellcode Logic (The Bootstrap)
The shellcode is the bridge between the injector and the target's execution context. It must be position-independent code (PIC).
-   **Responsibilities**:
    1.  **Base Address Resolution**: Since the shellcode is injected at an arbitrary location, it must be able to function without fixed absolute addresses for its own data.
    2.  **Import Handling**: While the Injector resolves most imports, the shellcode may need to handle late-bound imports if `GetProcAddress` or `LoadLibrary` are needed during initialization.
    3.  **TLS Callbacks**: Before `DllMain` runs, the shellcode must iterate through the PE header's TLS directory and execute any registered callbacks with `DLL_PROCESS_ATTACH`.
    4.  **DllMain Invocation**: Call the entry point of the manually mapped DLL with `DLL_PROCESS_ATTACH`.
    5.  **Return to Original Context**: Restore the stack and registers to their original state (saved from `GetThreadContext`) and jump back to the original entry point of the target process to resume normal execution.

## 5. Build & Project Structure
The solution is organized as a multi-project CMake build to ensure modularity and ease of testing.

-   **ManualMapLib**: A static library (`.lib`) containing the core mapping logic, PE parsing utilities, and memory manipulation routines. This isolates the complex injection logic from the specific loader implementation.
-   **Injector**: A console application (`.exe`) that acts as the Loader. It links against `ManualMapLib` and handles the user interface (CLI) and process creation.
-   **PayloadDll**: The dynamic library (`.dll`) intended for injection. It contains the actual business logic (Hooking, Scanning) and demonstrates the successful execution of code within the target.
-   **TargetApp**: A dummy console application (`.exe`) used for testing. It performs a predictable loop or task to allow verification of successful injection and hooking.

## 6. Security & Stealth Considerations
To minimize detection vectors, the framework employs several specific techniques:

-   **PE Header Erasure**: After mapping, the PE headers (DOS and NT headers) are zeroed out. This prevents memory scanners from easily identifying the memory region as a valid PE image.
-   **No Linked Lists**: Because we manually map the image, the DLL is not added to the PEB `Ldr` lists (`InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`). API calls like `GetModuleHandle` will return NULL for our DLL, and tools like Process Hacker won't list it in the modules tab.
-   **Thread Hijacking**: Utilizing `CreateProcess` (Suspended) and `SetThreadContext` (Thread Hijacking) avoids the usage of `CreateRemoteThread`. `CreateRemoteThread` is a noisy API often monitored by Anti-Cheats and AVs. Using the existing main thread is far more subtle.
-   **Memory Protection**: We strictly avoid `PAGE_EXECUTE_READWRITE` (RWX) whenever possible. Code sections are `RX`, and data sections are `RW` or `R`. This avoids common heuristics that flag RWX memory as suspicious.


