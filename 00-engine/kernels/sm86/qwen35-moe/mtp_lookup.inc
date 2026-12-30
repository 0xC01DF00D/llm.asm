; ============================================================================
; mtp_lookup.inc - prompt-lookup drafting helper (host side, opt-in).
; Included by host_qwen4.asm; defined here so tests/test_lookup_drafts.asm can
; exercise it with its own sample_history / position / mtp_vtoks / MTP_K.
; ============================================================================
; ============================================================================
; Prompt-lookup drafting (opt-in: mtp_lookup_on).
; Proposes up to MTP_K drafts copied from an earlier occurrence of the last
; LOOK_L tokens of the context (within the last LOOK_W positions). The drafts
; are only proposals -- the trunk verifies them -- so a wrong lookup cannot
; change the output, and the draft-layer forwards still run unchanged.
;   in:  [position] = P, sample_history[P] = current token
;   out: [mtp_vtoks+4 ..] = drafts, eax = number written (0..MTP_K)
; ============================================================================
%define LOOK_L 4
%define LOOK_W 4096
mtp_lookup_drafts:
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    xor eax,eax
    mov r8,[position]
    cmp r8,LOOK_L+1
    jb .done
    xor r11d,r11d
    mov rsi,r8
    sub rsi,LOOK_W
    cmovae r11,rsi                    ; floor = max(0, P - LOOK_W)
    lea r10,[sample_history]
    mov r9,r8
    dec r9                            ; candidate match end i
.lp:
    cmp r9,LOOK_L-1
    jb .done
    cmp r9,r11
    jb .done
    xor ecx,ecx
.cmp:
    mov rsi,r9
    sub rsi,rcx
    mov ebx,[r10+rsi*4]
    mov rsi,r8
    sub rsi,rcx
    cmp ebx,[r10+rsi*4]
    jne .next
    inc ecx
    cmp ecx,LOOK_L
    jb .cmp
    ; match ending at i: copy the min(MTP_K, P - i) tokens that follow it
    mov rdx,r8
    sub rdx,r9
    jz .next
    cmp rdx,MTP_K
    jbe .have
    mov edx,MTP_K
.have:
    mov rcx,rdx
    lea rsi,[r10+r9*4+4]
    lea rdi,[mtp_vtoks+4]
.cp:
    mov ebx,[rsi]
    mov [rdi],ebx
    add rsi,4
    add rdi,4
    dec rcx
    jnz .cp
    mov eax,edx
    jmp .done
.next:
    dec r9
    jmp .lp
.done:
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    ret

