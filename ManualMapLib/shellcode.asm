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
; 0x38: pImportDirectory
; 0x40: pExceptionDirectory
; 0x48: ExceptionSize (DWORD)
; 0x4C: Reason (DWORD)
; 0x50: Status (BYTE)

; Function Signature: void LoaderShellcode(MANUAL_MAPPING_DATA* pData);
; RCX = pData (Passed via patched placeholder)
LoaderShellcode PROC
    ; ---------------------------------------------------
    ; Prologue
    ; ---------------------------------------------------
    ; No need to save registers (Injector restores full context)
    
    ; Setup Stack Frame for Calls (Alignment + Shadow Space)
    and rsp, -16       ; Align to 16 bytes
    sub rsp, 32        ; Shadow Space

    ; Load Data Pointer (RCX) - Offset 37 (Fixed)
    mov rcx, 1122334455667788h ; Placeholder
    mov rbx, rcx               ; Save DataPtr in RBX

    ; ---------------------------------------------------
    ; 1. Import Resolution
    ; ---------------------------------------------------
    cmp qword ptr [rbx + 38h], 0
    je SkipImports

    mov rsi, [rbx + 38h]        ; RSI = PIMAGE_IMPORT_DESCRIPTOR

ImportLoop:
    mov eax, [rsi + 12]         ; Name RVA
    test eax, eax
    jz SkipImports

    mov rcx, [rbx + 18h]        ; BaseAddress
    add rcx, rax                ; Module Name String
    
    sub rsp, 32
    call qword ptr [rbx + 00h]  ; pLoadLibraryA
    add rsp, 32
    
    test rax, rax
    jz NextImport
    mov r12, rax                ; HMODULE

    mov r8d, [rsi + 0]          ; OriginalFirstThunk RVA
    test r8d, r8d
    jnz HasOriginal
    mov r8d, [rsi + 16]         ; FirstThunk RVA
HasOriginal:
    
    mov r13, [rbx + 18h]        ; BaseAddress
    add r13, r8                 ; PIMAGE_THUNK_DATA
    
    mov r10d, [rsi + 16]        ; FirstThunk RVA
    mov r14, [rbx + 18h]        ; BaseAddress
    add r14, r10                ; IAT Ptr

ThunkLoop:
    mov rdx, [r13]
    test rdx, rdx
    jz NextImport

    mov rax, 8000000000000000h
    test rdx, rax
    jnz IsOrdinal

    ; Import by Name
    mov rax, [rbx + 18h]
    add rax, rdx
    lea rdx, [rax + 2]          ; Function Name String
    jmp Resolve

IsOrdinal:
    and rdx, 0FFFFh

Resolve:
    mov rcx, r12
    sub rsp, 32
    call qword ptr [rbx + 08h]  ; pGetProcAddress
    add rsp, 32
    
    test rax, rax
    jz SkipThunk

    mov [r14], rax

SkipThunk:
    add r13, 8
    add r14, 8
    jmp ThunkLoop

NextImport:
    add rsi, 20
    jmp ImportLoop

SkipImports:

    ; ---------------------------------------------------
    ; 2. Register SEH
    ; ---------------------------------------------------
    cmp qword ptr [rbx + 40h], 0
    je SkipSEH

    mov rcx, [rbx + 40h]
    mov eax, [rbx + 48h]
    mov edx, 0
    mov r8d, 12
    div r8d
    mov rdx, rax
    mov r8, [rbx + 18h]
    
    sub rsp, 32
    call qword ptr [rbx + 10h]  ; RtlAddFunctionTable
    add rsp, 32

SkipSEH:

    ; ---------------------------------------------------
    ; 3. TLS Callbacks
    ; ---------------------------------------------------
    cmp qword ptr [rbx + 28h], 0
    je SkipTLS

    mov rax, [rbx + 28h]
    mov rsi, [rax + 18h]        ; AddressOfCallBacks
    
TlsLoop:
    mov rax, [rsi]
    test rax, rax
    je SkipTLS

    mov rcx, [rbx + 18h]
    mov edx, [rbx + 4Ch]        ; Reason
    xor r8d, r8d
    
    sub rsp, 32
    call rax
    add rsp, 32
    
    add rsi, 8
    jmp TlsLoop

SkipTLS:

    ; ---------------------------------------------------
    ; 4. Call DllMain
    ; ---------------------------------------------------
    mov rcx, [rbx + 18h]
    mov edx, [rbx + 4Ch]        ; Reason
    xor r8d, r8d
    
    sub rsp, 32
    call qword ptr [rbx + 20h]  ; Call DllMain
    add rsp, 32

    ; ---------------------------------------------------
    ; 5. Wipe Data & Signal Completion
    ; ---------------------------------------------------
    ; Wipe first 10 qwords (80 bytes = 0x50)
    mov rdi, rbx
    xor rax, rax
    mov rcx, 10
    rep stosq

    ; Set Status = 1 (Done)
    mov byte ptr [rbx + 50h], 1

    ; ---------------------------------------------------
    ; 6. Infinite Loop
    ; ---------------------------------------------------
WaitForCleanup:
    pause
    jmp WaitForCleanup

LoaderShellcode ENDP

LoaderShellcodeEnd PROC
    nop
LoaderShellcodeEnd ENDP

END