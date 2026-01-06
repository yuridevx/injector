; ---------------------------------------------------------
; Manual Map Loader Shellcode (x64) - Pure ASM Version
; ---------------------------------------------------------

.code

; Structure Definition (Matches C++ MANUAL_MAPPING_DATA)
; offsets:
; 0x00: pLoadLibraryA
; 0x08: pGetProcAddress
; 0x10: pRtlAddFunctionTable
; 0x18: pBaseAddress
; 0x20: pDllMain
; 0x28: pTlsDirectory
; 0x30: TlsSize (DWORD)
; 0x34: Padding
; 0x38: pExceptionDirectory
; 0x40: ExceptionSize (DWORD)
; 0x44: Reason (DWORD)
; 0x48: Status (BYTE) - Padding to 8

; Function Signature: void LoaderShellcode(MANUAL_MAPPING_DATA* pData);
; RCX = pData (Passed via patched placeholder)
LoaderShellcode PROC
    ; ---------------------------------------------------
    ; Prologue
    ; ---------------------------------------------------
    ; Save all registers (Volatile + Non-Volatile)
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    pushfq ; Save Flags

    ; Setup Stack Frame
    mov rbp, rsp
    
    ; Align Stack to 16 bytes
    and rsp, -16
    sub rsp, 32     ; Shadow Space

    ; Load Data Pointer (RCX) - Offset 37 (Fixed)
    mov rcx, 1122334455667788h ; Placeholder
    mov rbx, rcx               ; Save DataPtr in RBX

    ; ---------------------------------------------------
    ; 1. Register SEH (RtlAddFunctionTable)
    ; ---------------------------------------------------
    ; Check if pExceptionDirectory (Offset 0x38) exists
    cmp qword ptr [rbx + 38h], 0
    je SkipSEH

    ; RtlAddFunctionTable(FunctionTable, EntryCount, BaseAddress)
    mov rcx, [rbx + 38h]        ; FunctionTable
    mov eax, [rbx + 40h]        ; ExceptionSize
    mov edx, 0
    mov r8d, 12                 ; Entry Size = 12
    div r8d                     ; eax = Size / 12
    mov rdx, rax                ; EntryCount
    mov r8, [rbx + 18h]         ; BaseAddress
    
    call qword ptr [rbx + 10h]  ; RtlAddFunctionTable

SkipSEH:

    ; ---------------------------------------------------
    ; 2. TLS Callbacks
    ; ---------------------------------------------------
    ; Check pTlsDirectory (Offset 0x28)
    cmp qword ptr [rbx + 28h], 0
    je SkipTLS

    mov rax, [rbx + 28h]        ; pTlsDirectory
    mov rsi, [rax + 18h]        ; AddressOfCallBacks (Offset 0x18 in IMAGE_TLS_DIRECTORY64)
    
TlsLoop:
    mov rax, [rsi]              ; Get Callback Address
    test rax, rax               ; Check if NULL
    je SkipTLS                  ; End of list

    mov rcx, [rbx + 18h]        ; DllHandle (BaseAddress)
    mov edx, [rbx + 44h]        ; Reason (DLL_PROCESS_ATTACH)
    xor r8d, r8d                ; Reserved = 0
    
    call rax                    ; Execute Callback
    
    add rsi, 8                  ; Next Callback
    jmp TlsLoop

SkipTLS:

    ; ---------------------------------------------------
    ; 3. Call DllMain
    ; ---------------------------------------------------
    mov rcx, [rbx + 18h]        ; hModule (BaseAddress)
    mov edx, [rbx + 44h]        ; Reason
    xor r8d, r8d                ; Reserved = 0
    
    call qword ptr [rbx + 20h]  ; Call DllMain

    ; ---------------------------------------------------
    ; 4. Wipe Data (Stealth)
    ; ---------------------------------------------------
    ; Zero out MANUAL_MAPPING_DATA pointed to by RBX
    ; Size is approx 80 bytes (let's say 12 qwords to be safe)
    mov rdi, rbx                ; Dest
    xor rax, rax                ; Value 0
    mov rcx, 12                 ; Count (enough to cover the struct)
    rep stosq

    ; ---------------------------------------------------
    ; Epilogue
    ; ---------------------------------------------------
    mov rsp, rbp    ; Restore Stack Pointer
    
    popfq           ; Restore Flags
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    
    ret

LoaderShellcode ENDP

; Export symbol so we can copy it from C++
LoaderShellcodeEnd PROC
    nop
LoaderShellcodeEnd ENDP

END
