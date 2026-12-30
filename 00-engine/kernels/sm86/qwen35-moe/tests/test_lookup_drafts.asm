; Exercise host_qwen4.asm's prompt-lookup drafting helper (mtp_lookup.inc)
; as a standalone Linux program.
;   stdin : u32 P, then P+1 u32 history tokens (sample_history[0..P])
;   stdout: u32 n, then n u32 drafts
bits 64
default rel
%define MTP_K 3
; .data (zero-filled) rather than .bss: a zero-filesz PT_LOAD segment is not
; mapped by every emulator (Rosetta/QEMU), and this test only runs on Linux.
section .data
sample_history: times 65536 dd 0
position: times 1 dq 0
mtp_vtoks: times 4 dd 0
inbuf:  times 1 + 65536 dd 0
outbuf: times 8 dd 0
section .text
global _start
%include "mtp_lookup.inc"
_start:
    xor r8d, r8d
.rd:
    xor eax, eax                    ; sys_read
    xor edi, edi
    lea rsi, [inbuf + r8]
    mov edx, 262148
    sub edx, r8d
    jbe .rd_done
    syscall
    test rax, rax
    jle .rd_done
    add r8, rax
    jmp .rd
.rd_done:
    mov eax, [inbuf]
    mov [position], rax
    mov ecx, eax
    inc ecx
    lea rsi, [inbuf + 4]
    lea rdi, [sample_history]
    rep movsd
    call mtp_lookup_drafts
    mov [outbuf], eax
    mov ecx, eax
    test ecx, ecx
    jz .no_cp
    lea rsi, [mtp_vtoks+4]
    lea rdi, [outbuf+4]
    rep movsd
.no_cp:
    mov edx, eax
    inc edx
    shl edx, 2
    mov eax, 1                      ; sys_write
    mov edi, 1
    lea rsi, [outbuf]
    syscall
    mov eax, 60
    xor edi, edi
    syscall
