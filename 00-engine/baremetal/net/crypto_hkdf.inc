; ============================================================================
; net/crypto_hkdf.inc - HMAC-SHA256 (RFC 2104) + HKDF (RFC 5869) +
;                       TLS 1.3 HKDF-Expand-Label (RFC 8446 7.1)
; ============================================================================
; QUIC/TLS 1.3 crypto substrate, stage 1: the TLS 1.3 key schedule is HKDF
; over SHA-256. Builds directly on load/sha256.inc (init/blocks/final +
; SHA-NI detection). The caller runs sha256_detect() once before first use
; so the SHA-NI path is selected when present.
;
; Everything is caller-owned memory: no globals, all scratch (ipad/opad,
; hash contexts, T buffers) lives on the stack. Keys of any length are
; supported (long keys are hashed first per RFC 2104). data/info/context
; must be contiguous buffers.
;
;   hmac_sha256(rdi=out32, rsi=key, rdx=key_len, rcx=data, r8=data_len)
;       -> eax = 1 ok / 0 bad args (length > 1 GiB). Empty key and empty
;       data are legal (empty key == 64 zero bytes).
;   hkdf_extract(rdi=prk_out32, rsi=salt, rdx=salt_len, rcx=ikm, r8=ikm_len)
;       -> eax = 1 ok. PRK = HMAC-SHA256(salt, IKM); salt may be 0/empty.
;   hkdf_expand(rdi=okm, rsi=prk, rdx=prk_len, rcx=info, r8=info_len,
;               r9=okm_len) -> eax = 1 ok / 0 bad args.
;       T(0) empty; T(i) = HMAC(PRK, T(i-1) || info || byte i); 1 <= okm_len
;       <= 8160 (255 blocks); info_len <= 512; 1 <= prk_len <= 512.
;   hkdf_expand_label(rdi=HXL_PARMS) -> eax = 1 ok / 0 bad args.
;       info = be16(out_len) || u8(6+strlen(label)) || "tls13 " || label ||
;              u8(context_len) || context; OKM = HKDF-Expand(secret, info).
;
; SysV: rax/rcx/rdx/rsi/rdi/r8-r11 clobbered; rbx/rbp/r12-r15 preserved.
; ============================================================================

%ifndef CRYPTO_HKDF
%define CRYPTO_HKDF

HKDF_MAX_INFO equ 512          ; HkdfLabel info bound (label <= 247 bytes)
HKDF_MAX_OKM  equ 255*32       ; RFC 5869: N <= 255
HKDF_MAX_LEN  equ 0x40000000   ; 1 GiB sanity bound on input lengths

struc HXL_PARMS
    .out:         resq 1
    .out_len:     resq 1      ; 1..255*32 (written as the u16 length field)
    .secret:      resq 1
    .secret_len:  resq 1      ; 1..512
    .label:       resq 1      ; NUL-terminated, WITHOUT the "tls13 " prefix
    .context:     resq 1      ; 0 allowed
    .context_len: resq 1      ; 0..255
endstruc

; ----------------------------------------------------------------------------
; hmac_sha256(rdi=out32, rsi=key, rdx=key_len, rcx=data, r8=data_len)
; ----------------------------------------------------------------------------
hmac_sha256:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,256
    ; [rsp+0..31]    ctx A            [rsp+32..63]    ctx B
    ; [rsp+64..127]  K' -> ipad       [rsp+128..191]  opad
    ; [rsp+192..223] inner digest
    mov r12,rdi                    ; out
    mov r13,rsi                    ; key
    mov r14,rdx                    ; key_len
    mov rbx,rcx                    ; data
    mov r15,r8                     ; data_len
    cmp r14,HKDF_MAX_LEN
    ja .bad
    cmp r15,HKDF_MAX_LEN
    ja .bad

    ; K' into [rsp+64..127], zero-padded
    lea rdi,[rsp+64]
    xor eax,eax
    mov ecx,8
    rep stosq
    cmp r14,64
    ja .long_key
    lea rdi,[rsp+64]
    mov rsi,r13
    mov rcx,r14
    rep movsb
    jmp .have_key
.long_key:
    ; K' = SHA256(key). rbp holds the total length (callee-saved).
    lea rdi,[rsp+0]
    call sha256_init
    mov rbp,r14
    mov rdx,r14
    shr rdx,6
    test rdx,rdx
    jz .lk_tail
    lea rdi,[rsp+0]
    mov rsi,r13
    call sha256_blocks
.lk_tail:
    lea rdi,[rsp+0]
    mov rsi,r13
    mov rax,rbp
    and rax,~63
    add rsi,rax
    mov rdx,rbp
    and rdx,63
    mov rcx,rbp
    lea r8,[rsp+64]
    call sha256_final
.have_key:
    ; opad = K' copy; then ipad ^= 0x36, opad ^= 0x5c
    lea rdi,[rsp+128]
    lea rsi,[rsp+64]
    mov ecx,8
    rep movsq
    lea rdi,[rsp+64]
    mov ecx,16
    mov eax,0x36363636
.x36:
    xor [rdi],eax
    add rdi,4
    dec ecx
    jnz .x36
    lea rdi,[rsp+128]
    mov ecx,16
    mov eax,0x5c5c5c5c
.x5c:
    xor [rdi],eax
    add rdi,4
    dec ecx
    jnz .x5c

    ; inner = SHA256(ipad || data)
    lea rdi,[rsp+0]
    call sha256_init
    lea rdi,[rsp+0]
    lea rsi,[rsp+64]
    mov edx,1
    call sha256_blocks
    mov rdx,r15
    shr rdx,6
    test rdx,rdx
    jz .inner_tail
    lea rdi,[rsp+0]
    mov rsi,rbx
    call sha256_blocks
.inner_tail:
    lea rdi,[rsp+0]
    mov rsi,rbx
    mov rax,r15
    and rax,~63
    add rsi,rax
    mov rdx,r15
    and rdx,63
    lea rcx,[r15+64]                ; total = ipad block + data
    lea r8,[rsp+192]
    call sha256_final

    ; out = SHA256(opad || inner)
    lea rdi,[rsp+32]
    call sha256_init
    lea rdi,[rsp+32]
    lea rsi,[rsp+128]
    mov edx,1
    call sha256_blocks
    lea rdi,[rsp+32]
    lea rsi,[rsp+192]
    mov edx,32
    mov ecx,64+32
    mov r8,r12
    call sha256_final

    mov eax,1
    jmp .out
.bad:
    xor eax,eax
.out:
    add rsp,256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; hkdf_extract(rdi=prk_out32, rsi=salt, rdx=salt_len, rcx=ikm, r8=ikm_len)
; PRK = HMAC-SHA256(key=salt, data=ikm): argument order already matches.
; ----------------------------------------------------------------------------
hkdf_extract:
    jmp hmac_sha256

; ----------------------------------------------------------------------------
; hkdf_expand(rdi=okm, rsi=prk, rdx=prk_len, rcx=info, r8=info_len, r9=okm_len)
; ----------------------------------------------------------------------------
hkdf_expand:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,640
    ; [rsp+0..31]   T (current block)
    ; [rsp+64..597] msg = T(i-1) || info || counter byte
    ; [rsp+608]     i (dword)
    ; [rsp+616]     produced (qword)
    mov r12,rdi                    ; okm
    mov r13,rsi                    ; prk
    mov r14,rdx                    ; prk_len
    mov rbx,rcx                    ; info
    mov r15,r8                     ; info_len
    mov rbp,r9                     ; okm_len
    cmp r15,HKDF_MAX_INFO
    ja .bad
    test rbp,rbp
    jz .bad
    cmp rbp,HKDF_MAX_OKM
    ja .bad
    test r14,r14
    jz .bad
    cmp r14,HKDF_MAX_INFO
    ja .bad
    mov qword [rsp+616],0
    mov dword [rsp+608],0

.loop:
    mov eax,[rsp+608]
    inc eax
    mov [rsp+608],eax
    ; msg = (i>1 ? T : nothing) || info || byte(i)
    lea rdi,[rsp+64]
    cmp eax,1
    je .no_t
    mov rax,[rsp+0]
    mov [rdi],rax
    mov rax,[rsp+8]
    mov [rdi+8],rax
    mov rax,[rsp+16]
    mov [rdi+16],rax
    mov rax,[rsp+24]
    mov [rdi+24],rax
    add rdi,32
.no_t:
    mov rsi,rbx
    mov rcx,r15
    rep movsb
    mov eax,[rsp+608]
    mov [rdi],al
    ; T = HMAC(prk, prk_len, msg, msg_len)
    lea rdi,[rsp+0]
    mov rsi,r13
    mov rdx,r14
    lea rcx,[rsp+64]
    mov r8,r15
    inc r8
    cmp dword [rsp+608],1
    je .mlen
    add r8,32
.mlen:
    call hmac_sha256
    ; copy min(32, okm_len - produced) bytes of T into okm
    mov rax,rbp
    sub rax,[rsp+616]
    cmp rax,32
    jbe .copy
    mov eax,32
.copy:
    add [rsp+616],rax               ; count (<= 32 or 32): rcx dies in movsb
    mov rcx,rax
    mov rsi,[rsp+616]
    sub rsi,rax
    lea rdi,[r12+rsi]
    lea rsi,[rsp+0]
    rep movsb
    cmp qword [rsp+616],rbp
    jae .done
    jmp .loop
.done:
    mov eax,1
    jmp .out
.bad:
    xor eax,eax
.out:
    add rsp,640
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; hkdf_expand_label(rdi=HXL_PARMS)
; ----------------------------------------------------------------------------
hkdf_expand_label:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,528
    ; [rsp+0..511]  info
    ; [rsp+512]     label_len (dword)
    mov r12,rdi                    ; parms
    mov r13,[r12+HXL_PARMS.out]
    mov r14,[r12+HXL_PARMS.out_len]
    mov rbx,[r12+HXL_PARMS.secret]
    mov rbp,[r12+HXL_PARMS.secret_len]

    ; validate out_len / secret_len / context_len
    test r14,r14
    jz .bad
    cmp r14,HKDF_MAX_OKM
    ja .bad
    test rbp,rbp
    jz .bad
    cmp rbp,HKDF_MAX_INFO
    ja .bad
    mov rax,[r12+HXL_PARMS.context_len]
    cmp rax,255
    ja .bad

    ; label_len = strlen(parms.label), <= 247
    mov rdi,[r12+HXL_PARMS.label]
    xor eax,eax
.slen:
    cmp byte [rdi],0
    je .slen_done
    inc rdi
    inc eax
    cmp eax,247
    ja .bad
    jmp .slen
.slen_done:
    mov [rsp+512],eax
    ; info[0..1] = be16(out_len)
    mov rdx,r14
    xchg dl,dh
    mov [rsp+0],dx
    ; info[2] = 6 + label_len; info[3..8] = "tls13 "
    lea ecx,[eax+6]
    mov [rsp+2],cl
    mov dword [rsp+3],'tls1'
    mov word [rsp+7],'3 '
    ; info[9..9+label_len-1] = label
    lea rdi,[rsp+9]
    mov rsi,[r12+HXL_PARMS.label]
    mov ecx,[rsp+512]
    rep movsb
    ; info[9+label_len] = context_len; then context
    mov rax,[r12+HXL_PARMS.context_len]
    mov [rdi],al
    inc rdi
    mov rsi,[r12+HXL_PARMS.context]
    mov rcx,rax
    rep movsb
    ; info_len = 9 + label_len + 1 + context_len
    mov r8d,[rsp+512]              ; zero-extend the dword label_len
    add r8,10
    add r8,rax

    ; hkdf_expand(out, secret, secret_len, info, info_len, out_len)
    mov rdi,r13
    mov rsi,rbx
    mov rdx,rbp
    lea rcx,[rsp+0]
    mov r9,r14
    call hkdf_expand
    jmp .out
.bad:
    xor eax,eax
.out:
    add rsp,528
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

%endif ; CRYPTO_HKDF
