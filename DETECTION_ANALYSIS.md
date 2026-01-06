# Detection Vector Analysis

## 1. Memory Allocation (`MEM_PRIVATE` vs `MEM_IMAGE`)
**Severity:** HIGH  
**Detection Method:** Memory Region Enumeration

*   **The Issue:** `VirtualAllocEx` creates memory regions flagged as `MEM_PRIVATE`. Legitimate DLLs loaded by Windows are flagged as `MEM_IMAGE` because they are backed by a file on disk.
*   **The Indicator:** A memory scanner (like Process Hacker or Cheat Engine) sees an executable (`PAGE_EXECUTE_READ`) region that is `MEM_PRIVATE`. This is the #1 heuristic for "injected code."
*   **Mitigation Strategy:** 
    *   **Module Overloading:** Map a legitimate, unused DLL (e.g., `Accessibility.dll`) from disk to create a `MEM_IMAGE` section, then overwrite its code with your payload.
    *   **Phantom/Ghost Mapping:** Advanced techniques using `NtCreateSection` to map a file but modifying the view locally.

## 2. Call Stack Analysis (Return Address Checks)
**Severity:** HIGH  
**Detection Method:** Stack Walking

*   **The Issue:** When your payload calls a system API (e.g., `Log` calling `WriteFile` or `printf`), the return address pushed onto the stack points to your allocated memory range.
*   **The Indicator:** Security products hook common APIs. When called, they inspect the stack. If the return address points to a `MEM_PRIVATE` region (see #1) or a region not associated with a known module, it flags an "Unbacked Return Address."
*   **Mitigation Strategy:**
    *   **Stack Spoofing:** Artificially constructing a call stack that looks legitimate before calling system APIs.
    *   **ROP Gadgets:** Jumping to a `RET` instruction inside a valid module (like `kernel32`) to invoke the API, so the return address looks valid.

## 3. Inline Hook Detection
**Severity:** MEDIUM  
**Detection Method:** Integrity Checks

*   **The Issue:** We overwrite the first few bytes of `SecretFunction` with a `JMP` (0xE9 or 0xFF 0x25).
*   **The Indicator:** An Anti-Cheat can simply read the `.text` section of its own modules and compare them against the file on disk. Any discrepancy is a hook.
*   **Mitigation Strategy:**
    *   **Hardware Breakpoints:** Use Debug Registers (DR0-DR3) to trigger an exception when the function is executed, redirecting flow without modifying memory bytes.
    *   **VMT Hooking:** If the target is a C++ class, swap the Virtual Method Table pointer instead of patching code.
    *   **Mid-Function Hooking:** Hooking instructions deep inside a function to evade start-of-function checks.

## 4. Thread Start Address
**Severity:** MEDIUM  
**Detection Method:** Thread Enumeration

*   **The Issue:** Although we hijack an existing thread, if we were to create a *new* thread for the payload, its "Start Address" would point to our private memory.
*   **Current Status:** **SAFE**. We use Thread Hijacking (Context Set/Restore) on the main thread. We do *not* create a new thread (`CreateRemoteThread`), which is a major detection vector we successfully avoided.

## 5. Header Anomalies
**Severity:** LOW
**Detection Method:** Heuristics

*   **The Issue:** We zero out the PE header.
*   **The Indicator:** A 4KB block of zeroes at the start of an executable region is suspicious ("Hollowed" or "Stomped" header).
*   **Mitigation Strategy:**
    *   **Fake Header:** Copy a legitimate header from another DLL (like `ntdll.dll`) over the start of our region so it "looks" like a valid PE file to simple scanners.

## Summary & Recommendation
The current implementation is **production-ready for "Ring 3" (User Mode)** environments and bypasses standard anti-virus signatures and basic monitoring.

To defeat kernel-level Anti-Cheat (BattlEye, EAC) or EDRs (CrowdStrike, SentinelOne), the architecture would need to evolve to support **Module Overloading** (to fix Vector #1) and **Call Stack Spoofing** (to fix Vector #2).
