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
    
    ; Align Stack to 16 bytes and Allocate Shadow Space (32) + FXSAVE Area (512)
    ; FXSAVE requires 16-byte alignment.
    and rsp, -16
    sub rsp, 512 + 32 
    
    ; Save FPU/XMM State to [rsp + 32]
    ; (Keep first 32 bytes for shadow space of function calls)
    fxsave [rsp + 32]

    ; Load Data Pointer (RCX) - Offset 37 (Fixed)
    mov rcx, 1122334455667788h ; Placeholder
    mov rbx, rcx               ; Save DataPtr in RBX

    ; ---------------------------------------------------
    ; 1.5 Import Resolution (New!)
    ; ---------------------------------------------------
    ; Check pImportDirectory (Offset 0x38 - Updated in struct)
    ; struct MANUAL_MAPPING_DATA offsets:
    ; ...
    ; 0x28: pTlsDirectory
    ; 0x30: TlsSize
    ; 0x38: pImportDirectory <--- We use this
    cmp qword ptr [rbx + 38h], 0
    je SkipImports

    mov rsi, [rbx + 38h]        ; RSI = PIMAGE_IMPORT_DESCRIPTOR

ImportLoop:
    mov eax, [rsi + 12]         ; Name RVA (Offset 12)
    test eax, eax
    jz SkipImports              ; End of Imports if Name RVA is 0

    ; 1. LoadLibraryA(ModuleName)
    mov rcx, [rbx + 18h]        ; BaseAddress
    add rcx, rax                ; RCX = Address of Module Name String
    
    ; Save volatile registers before call
    ; (rbx, rsi, rdi, rbp, r12-r15 are non-volatile and preserved)
    sub rsp, 32                 ; Shadow Space for Call
    call qword ptr [rbx + 00h]  ; pLoadLibraryA
    add rsp, 32
    
    test rax, rax
    jz NextImport               ; Failed to load? Skip (Should panic really)
    mov r12, rax                ; R12 = HMODULE

    ; 2. Process Thunks
    mov r8d, [rsi + 0]          ; OriginalFirstThunk RVA
    test r8d, r8d
    jnz HasOriginal
    mov r8d, [rsi + 16]         ; FirstThunk RVA (Fallback)
HasOriginal:
    
    mov r13, [rbx + 18h]        ; BaseAddress
    add r13, r8                 ; R13 = Current Original Thunk Ptr (PIMAGE_THUNK_DATA)
    
    mov r10d, [rsi + 16]        ; FirstThunk RVA
    mov r14, [rbx + 18h]        ; BaseAddress
    add r14, r10                ; R14 = Current IAT Ptr (Where we write)

ThunkLoop:
    mov rdx, [r13]              ; Read Thunk Data (RVA or Ordinal)
    test rdx, rdx
    jz NextImport               ; End of Thunks

    ; Check for Ordinal (High bit set)
    mov rax, 8000000000000000h
    test rdx, rax
    jnz IsOrdinal

    ; Import by Name
    mov rax, [rbx + 18h]        ; BaseAddress
    add rax, rdx                ; RAX = PIMAGE_IMPORT_BY_NAME
    lea rdx, [rax + 2]          ; RDX = Function Name String
    jmp Resolve

IsOrdinal:
    and rdx, 0FFFFh             ; Mask to get Ordinal (Low 16 bits)
    ; RDX is now ordinal

Resolve:
    mov rcx, r12                ; HMODULE
    ; RDX is already set (Name or Ordinal)
    
    sub rsp, 32
    call qword ptr [rbx + 08h]  ; pGetProcAddress
    add rsp, 32
    
    test rax, rax
    jz SkipThunk                ; Failed?

    mov [r14], rax              ; Write resolved address to IAT

SkipThunk:
    add r13, 8                  ; Next Original Thunk
    add r14, 8                  ; Next IAT Entry
    jmp ThunkLoop

NextImport:
    add rsi, 20                 ; Next IMAGE_IMPORT_DESCRIPTOR
    jmp ImportLoop

SkipImports:

    ; ---------------------------------------------------
    ; 2. Register SEH (RtlAddFunctionTable)
    ; ---------------------------------------------------
    ; Check if pExceptionDirectory (Offset 0x40 - Updated)
    ; struct MANUAL_MAPPING_DATA {
    ;   ...
    ;   0x38: pImportDirectory
    ;   0x40: pExceptionDirectory <--- Check this
    ;   0x48: ExceptionSize
    ; }
    cmp qword ptr [rbx + 40h], 0
    je SkipSEH

    ; RtlAddFunctionTable(FunctionTable, EntryCount, BaseAddress)
    mov rcx, [rbx + 40h]        ; FunctionTable
    mov eax, [rbx + 48h]        ; ExceptionSize
    mov edx, 0
    mov r8d, 12                 ; Entry Size = 12
    div r8d                     ; eax = Size / 12
    mov rdx, rax                ; EntryCount
    mov r8, [rbx + 18h]         ; BaseAddress
    
    sub rsp, 32
    call qword ptr [rbx + 10h]  ; RtlAddFunctionTable
    add rsp, 32

SkipSEH:

    ; ---------------------------------------------------
    ; 3. TLS Callbacks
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
    mov edx, [rbx + 4Ch]        ; Reason (DLL_PROCESS_ATTACH) - Updated to 0x4C
    xor r8d, r8d                ; Reserved = 0
    
    sub rsp, 32
    call rax                    ; Execute Callback
    add rsp, 32
    
    add rsi, 8                  ; Next Callback
    jmp TlsLoop

SkipTLS:

    ; ---------------------------------------------------
    ; 4. Call DllMain
    ; ---------------------------------------------------
    mov rcx, [rbx + 18h]        ; hModule (BaseAddress)
    mov edx, [rbx + 4Ch]        ; Reason - Updated to 0x4C
    xor r8d, r8d                ; Reserved = 0
    
    sub rsp, 32
    call qword ptr [rbx + 20h]  ; Call DllMain
    add rsp, 32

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
    ; Restore FPU/XMM State
    fxrstor [rsp + 32]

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
