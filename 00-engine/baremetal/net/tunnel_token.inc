; ============================================================================
; net/tunnel_token.inc - Cloudflare tunnel token parsing
; ============================================================================
; A tunnel token is base64(JSON) of:
;   { "a": accountTag (string),
;     "s": base64(tunnelSecret 32 bytes) (string),
;     "t": tunnelId UUID (string, 8-4-4-4-12 hex),
;     "e": endpoint (string, optional) }
;
;   tunnel_b64_decode(rdi=in, rsi=in_len, rdx=out, rcx=out_cap) -> rax = out_len or 0
;   tunnel_token_parse(rdi=token, rsi=len, rdx=TUNNEL_CREDS*) -> eax = 1 ok / 0 fail
;
; Credentials layout (TUNNEL_CREDS, all NUL-padded):
;   +0    accountTag   (64 bytes)   +72   accountTag len (qword)
;   +80   tunnelSecret (32 bytes)
;   +112  tunnelId     (16 bytes binary UUID)
;   +128  endpoint     (128 bytes)  +256  endpoint len (qword)
;   TUNNEL_CREDS_SIZE = 264
;
; SysV: rax/rcx/rdx/rsi/rdi/r8-r11 clobbered; rbx/rbp/r12-r15 preserved.
; ============================================================================

%ifndef TUNNEL_TOKEN
%define TUNNEL_TOKEN

; Credentials layout (TUNNEL_CREDS):
;   +0    accountTag   (64 bytes)   +64   accountTag len (qword)
;   +72   tunnelSecret (64 bytes)   +136  tunnelSecret len (qword)
;   +144  tunnelId     (16 bytes binary UUID)
;   +160  endpoint     (128 bytes)  +288  endpoint len (qword)
TUNNEL_ACCT_OFF   equ 0
TUNNEL_ACCT_LEN   equ 64
TUNNEL_SECRET_OFF equ 72
TUNNEL_SECRET_LEN equ 136
TUNNEL_TID_OFF    equ 144
TUNNEL_EP_OFF     equ 160
TUNNEL_EP_LEN     equ 288
TUNNEL_CREDS_SIZE equ 296

; ---------------------------------------------------------------------------
; tunnel_b64_val: al = char -> eax = 0..63, or -1 invalid
; ---------------------------------------------------------------------------
tunnel_b64_val:
    movzx eax,al
    cmp al,'A'
    jb .dig
    cmp al,'Z'
    ja .lower
    sub eax,'A'
    ret
.lower:
    cmp al,'a'
    jb .sym
    cmp al,'z'
    ja .sym
    sub eax,'a'
    add eax,26
    ret
.dig:
    cmp al,'0'
    jb .sym
    cmp al,'9'
    ja .sym
    sub eax,'0'
    add eax,52
    ret
.sym:
    cmp al,'+'
    je .plus
    cmp al,'/'
    je .slash
    mov eax,-1
    ret
.plus:
    mov eax,62
    ret
.slash:
    mov eax,63
    ret

; ---------------------------------------------------------------------------
; tunnel_b64_decode(rdi=in, rsi=in_len, rdx=out, rcx=out_cap) -> rax = out_len
; Standard base64 with '=' padding. Returns 0 on error.
; ---------------------------------------------------------------------------
tunnel_b64_decode:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi              ; in
    mov r13,rsi              ; in_len
    mov r14,rdx              ; out
    mov r15,rcx              ; out_cap
    xor rbx,rbx              ; out pos
    xor ecx,ecx              ; i
.loop:
    cmp rcx,r13
    jae .done
    movzx eax,byte [r12+rcx]
    cmp al,'='
    je .done
    xor r8d,r8d              ; accumulator
    xor r9d,r9d              ; chars in group
.quad:
    cmp r9d,4
    jae .quad_done
    cmp rcx,r13
    jae .quad_done
    movzx eax,byte [r12+rcx]
    cmp al,'='
    je .quad_done
    call tunnel_b64_val
    test eax,eax
    js .bad
    inc rcx
    shl r8d,6
    or r8d,eax
    inc r9d
    jmp .quad
.quad_done:
    cmp r9d,2
    jb .bad
    cmp r9d,4
    je .e4
    cmp r9d,3
    je .e3
    ; r9d == 2 -> 1 byte (12 bits -> bits 11..4)
    mov eax,r8d
    shr eax,4
    and eax,0xFF
    cmp rbx,r15
    jae .bad
    mov [r14+rbx],al
    inc rbx
    jmp .loop
.e3:
    ; 18 bits -> 2 bytes (bits 17..10, 9..2)
    mov eax,r8d
    shr eax,10
    and eax,0xFF
    cmp rbx,r15
    jae .bad
    mov [r14+rbx],al
    inc rbx
    mov eax,r8d
    shr eax,2
    and eax,0xFF
    cmp rbx,r15
    jae .bad
    mov [r14+rbx],al
    inc rbx
    jmp .loop
.e4:
    ; 24 bits -> 3 bytes (bits 23..16, 15..8, 7..0)
    mov eax,r8d
    shr eax,16
    and eax,0xFF
    cmp rbx,r15
    jae .bad
    mov [r14+rbx],al
    inc rbx
    mov eax,r8d
    shr eax,8
    and eax,0xFF
    cmp rbx,r15
    jae .bad
    mov [r14+rbx],al
    inc rbx
    mov eax,r8d
    and eax,0xFF
    cmp rbx,r15
    jae .bad
    mov [r14+rbx],al
    inc rbx
    jmp .loop
.done:
    mov rax,rbx
    jmp .out
.bad:
    xor eax,eax
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; ---------------------------------------------------------------------------
; tunnel_json_str(rdi=json, rsi=json_len, edx=key_byte, rcx=out, r8=out_cap)
;   -> rax = value length (0 if not found)
; Finds `"<key>"` then `:` then a quoted string; copies the string into out.
; ---------------------------------------------------------------------------
tunnel_json_str:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12,rdi              ; json
    mov r13,rsi              ; len
    mov r14d,edx             ; key byte
    mov r15,rcx              ; out
    sub r8,1                 ; room for NUL
    mov rbx,r8               ; out cap (minus NUL)
    xor ecx,ecx              ; pos
.scan:
    lea rax,[rcx+4]
    cmp rax,r13
    jae .notfound
    cmp byte [r12+rcx],'"'
    jne .next
    movzx eax,byte [r12+rcx+1]
    cmp eax,r14d
    jne .next
    cmp byte [r12+rcx+2],'"'
    jne .next
    ; found "X" -- skip whitespace, colon, whitespace, quote
    lea rdx,[rcx+3]
.ws1:
    cmp rdx,r13
    jae .notfound
    movzx eax,byte [r12+rdx]
    cmp al,':'
    je .colon
    cmp al,' '
    je .ws1a
    cmp al,9
    je .ws1a
    jmp .notfound           ; not a value? (e.g. nested) -> abort
.ws1a:
    inc rdx
    jmp .ws1
.colon:
    inc rdx
.ws2:
    cmp rdx,r13
    jae .notfound
    movzx eax,byte [r12+rdx]
    cmp al,'"'
    je .value
    cmp al,' '
    je .ws2a
    cmp al,9
    je .ws2a
    jmp .notfound
.ws2a:
    inc rdx
    jmp .ws2
.value:
    inc rdx
    xor rax,rax              ; count
.copy:
    cmp rdx,r13
    jae .copydone
    movzx r8d,byte [r12+rdx]
    cmp r8b,'"'
    je .copydone
    cmp rax,rbx
    jae .copydone
    mov [r15+rax],r8b
    inc rax
    inc rdx
    jmp .copy
.copydone:
    mov byte [r15+rax],0
    jmp .out
.next:
    inc rcx
    jmp .scan
.notfound:
    xor eax,eax
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tunnel_hexval: al = hex char -> eax = 0..15 or -1
; ---------------------------------------------------------------------------
tunnel_hexval:
    movzx eax,al
    cmp al,'0'
    jb .bad
    cmp al,'9'
    ja .alpha
    sub eax,'0'
    ret
.alpha:
    cmp al,'a'
    jb .upper
    cmp al,'f'
    ja .bad
    sub eax,'a'
    add eax,10
    ret
.upper:
    cmp al,'A'
    jb .bad
    cmp al,'F'
    ja .bad
    sub eax,'A'
    add eax,10
    ret
.bad:
    mov eax,-1
    ret

; ---------------------------------------------------------------------------
; tunnel_uuid_parse(rdi=str, rsi=len, rdx=out16) -> eax = 1 ok / 0 fail
; Parses a 36-char UUID (8-4-4-4-12 hex with dashes) into 16 bytes.
; ---------------------------------------------------------------------------
tunnel_uuid_parse:
    push rbx
    xor ecx,ecx              ; input pos
    xor ebx,ebx              ; output pos
.loop:
    cmp ecx,36
    jae .done
    cmp ebx,16
    jae .done
    movzx eax,byte [rdi+rcx]
    cmp al,'-'
    jne .hex
    inc ecx
    jmp .loop
.hex:
    call tunnel_hexval
    test eax,eax
    js .bad
    shl eax,4
    mov r8d,eax
    inc ecx
    movzx eax,byte [rdi+rcx]
    call tunnel_hexval
    test eax,eax
    js .bad
    or r8d,eax
    mov [rdx+rbx],r8b
    inc rbx
    inc ecx
    jmp .loop
.done:
    mov eax,1
    jmp .out
.bad:
    xor eax,eax
.out:
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tunnel_token_parse(rdi=token, rsi=len, rdx=TUNNEL_CREDS*) -> eax = 1 ok
; Token = base64(JSON). Extracts a (account tag), s (base64 secret),
; t (UUID), e (endpoint, optional).
; ---------------------------------------------------------------------------
; Stack: [rsp+0..1023] decoded JSON, [rsp+1024..1087] scratch string
tunnel_token_parse:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 1152
    mov r12,rdx              ; creds
    mov r14,rdi              ; token ptr (rdi is clobbered by the zero loop)
    mov r15,rsi              ; token len
    ; zero the creds struct (264 bytes = 33 qwords)
    mov rdi,r12
    xor eax,eax
    mov ecx,TUNNEL_CREDS_SIZE/8
    rep stosq
    ; base64-decode the token into [rsp+0]
    mov rdi,r14
    mov rsi,r15
    lea rdx,[rsp+0]
    mov rcx,1024
    call tunnel_b64_decode
    test rax,rax
    jz .fail
    mov r13,rax              ; json length
    lea r14,[rsp+0]          ; json base
    ; ---- "a": accountTag ----
    lea rdi,[rsp+0]
    mov rsi,r13
    mov edx,'a'
    lea rcx,[r12+TUNNEL_ACCT_OFF]
    mov r8d,64
    call tunnel_json_str
    mov [r12+TUNNEL_ACCT_LEN],rax
    ; ---- "s": tunnelSecret (base64) ----
    lea rdi,[rsp+0]
    mov rsi,r13
    mov edx,'s'
    lea rcx,[rsp+1024]
    mov r8d,64
    call tunnel_json_str
    test rax,rax
    jz .fail
    ; decode base64 secret into creds+TUNNEL_SECRET_OFF
    lea rdi,[rsp+1024]
    mov rsi,rax
    lea rdx,[r12+TUNNEL_SECRET_OFF]
    mov ecx,64
    call tunnel_b64_decode
    test rax,rax
    jz .fail
    mov [r12+TUNNEL_SECRET_LEN],rax
    ; ---- "t": tunnelId UUID ----
    lea rdi,[rsp+0]
    mov rsi,r13
    mov edx,'t'
    lea rcx,[rsp+1024]
    mov r8d,64
    call tunnel_json_str
    test rax,rax
    jz .fail
    lea rdi,[rsp+1024]
    mov rsi,rax
    lea rdx,[r12+TUNNEL_TID_OFF]
    call tunnel_uuid_parse
    test eax,eax
    jz .fail
    ; ---- "e": endpoint (optional) ----
    lea rdi,[rsp+0]
    mov rsi,r13
    mov edx,'e'
    lea rcx,[r12+TUNNEL_EP_OFF]
    mov r8d,128
    call tunnel_json_str
    mov [r12+TUNNEL_EP_LEN],rax
    mov eax,1
    jmp .out
.fail:
    xor eax,eax
.out:
    add rsp, 1152
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

%endif ; TUNNEL_TOKEN
