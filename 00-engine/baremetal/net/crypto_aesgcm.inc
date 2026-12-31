; ============================================================================
; net/crypto_aesgcm.inc - AES-128/256-GCM (NIST SP 800-38D) for TLS 1.3/QUIC
; ============================================================================
; QUIC/TLS 1.3 crypto substrate, stage 2: AEAD for TLS_AES_128_GCM_SHA256 /
; TLS_AES_256_GCM_SHA384 records; the raw block helper also serves future
; QUIC header-protection masks.
;
; Requires AES-NI + PCLMULQDQ + SSE4.1 (aesgcm_detect checks; every Westmere
; 2010+ CPU and QEMU/TCG have them). Key expansion is the FIPS-197 schedule
; computed one dword at a time with the S-box in crypto_aesgcm_data.inc;
; GHASH runs in the byte-reflected domain: each block is PSHUFB-swapped so
; LE bit j carries the natural GCM exponent x^j, PCLMULQDQ forms the
; carryless product, and a two-step reduction folds x^128 to the tail
; x^7+x^2+x+1 (0x87). AES-CTR runs the AESENC/AESENCLAST chain.
;
;   aesgcm_detect() -> eax = 1 when AES-NI + PCLMULQDQ + SSE4.1 present.
;   aesgcm_init(rdi=ctx, rsi=key, edx=bits 128|256) -> eax = 1 ok / 0.
;       Expands the key schedule and derives H = E_K(0^128), byte-reflected.
;       ctx must be 16-byte aligned (AGC_CTX, 292 bytes).
;   aesgcm_encrypt(rdi=ctx, rsi=AGC_PARMS) -> eax = 1 ok; tag at parms.tag.
;   aesgcm_decrypt(rdi=ctx, rsi=AGC_PARMS) -> eax = 1 ok / 0 tag rejected.
;       A rejected tag leaves dst untouched.
;   aesgcm_ecb_block(rdi=ctx, rsi=in16, rdx=out16): raw forward cipher.
;
; GCM contract (SP 800-38D, 96-bit IV only): J0 = IV || 0x00000001, data
; blocks run CTR from counter 2, tag = E_K(J0) ^ GHASH(AAD || pad || CT ||
; pad || be64(aad_bits) || be64(ct_bits)). In-place (dst == src) supported
; in both directions. ctx is reusable across records: encrypt/decrypt reset
; the GHASH state; every record needs a unique nonce.
;
; SysV: rax/rcx/rdx/rsi/rdi/r8-r11 + xmm0-xmm6 clobbered; rbx/rbp/r12-r15
; preserved. No globals.
; ============================================================================

%ifndef CRYPTO_AESGCM
%define CRYPTO_AESGCM

AGC_MAX_BITS equ 0x40000000      ; 1 GiB bound on data/aad lengths

struc AGC_CTX
    .rk:       resb 16*15        ; round keys rk[0..nr]
    .nr:       resd 1            ; rounds: 10 (AES-128) or 14 (AES-256)
    .h:        resb 16           ; GHASH subkey H, byte-reflected
    .y:        resb 16           ; GHASH accumulator, byte-reflected
    .aad_bits: resq 1            ; AAD bits in this record
    .ct_bits:  resq 1            ; ciphertext bits in this record
endstruc

struc AGC_PARMS
    .dst:     resq 1             ; ciphertext (encrypt) / plaintext (decrypt)
    .src:     resq 1             ; plaintext (encrypt) / ciphertext (decrypt)
    .len:     resq 1             ; byte length
    .nonce:   resq 1             ; 12-byte unique nonce
    .aad:     resq 1             ; additional authenticated data, 0 allowed
    .aad_len: resq 1             ; AAD byte length
    .tag:     resq 1             ; 16-byte tag: out (encrypt), in (decrypt)
endstruc

; ----------------------------------------------------------------------------
; aesgcm_detect() -> eax = 1 if AES-NI + PCLMULQDQ + SSE4.1
; ----------------------------------------------------------------------------
aesgcm_detect:
    push rbx
    xor eax,eax
    cpuid                          ; highest leaf
    cmp eax,1
    jb .no
    mov eax,1
    xor ecx,ecx
    cpuid
    mov ebx,ecx
    test ebx,(1<<25)               ; AES-NI
    jz .no
    test ebx,(1<<1)                ; PCLMULQDQ
    jz .no
    test ebx,(1<<19)               ; SSE4.1 (pshufb)
    jz .no
    mov eax,1
.no:
    pop rbx
    ret

; ----------------------------------------------------------------------------
; agc_subword(eax) -> eax: AES SubWord over the four bytes.
; ----------------------------------------------------------------------------
agc_subword:
    push rbx
    lea rbx,[agc_sbox]
    movzx ecx,al
    movzx ecx,byte [rbx+rcx]
    movzx edx,ah
    movzx edx,byte [rbx+rdx]
    shl edx,8
    or ecx,edx
    ror eax,16
    movzx edx,al
    movzx edx,byte [rbx+rdx]
    shl edx,16
    or ecx,edx
    movzx edx,ah
    movzx edx,byte [rbx+rdx]
    shl edx,24
    or ecx,edx
    mov eax,ecx
    pop rbx
    ret

; ----------------------------------------------------------------------------
; agc_enc_xmm(rdi=ctx): xmm0 = E_K(xmm0). Clobbers rax, rcx.
; ----------------------------------------------------------------------------
agc_enc_xmm:
    ; The AGC ctx may sit at any offset inside its owner (e.g. QUIC_CTX.agc is
    ; not 16-byte aligned), so load round keys with movdqu into a register and
    ; use the register form of AESENC/AESENCLAST: the m128 forms fault on
    ; unaligned addresses.
    movdqu xmm1,[rdi+AGC_CTX.rk]
    pxor xmm0,xmm1
    lea rax,[rdi+AGC_CTX.rk+16]
    mov ecx,[rdi+AGC_CTX.nr]
    dec ecx
.rounds:
    movdqu xmm1,[rax]
    aesenc xmm0,xmm1
    add rax,16
    dec ecx
    jnz .rounds
    movdqu xmm1,[rax]
    aesenclast xmm0,xmm1
    ret

; ----------------------------------------------------------------------------
; agc_ecb_block(rdi=ctx, rsi=in16, rdx=out16): out = E_K(in); may alias.
; ----------------------------------------------------------------------------
agc_ecb_block:
    movdqu xmm0,[rsi]
    call agc_enc_xmm
    movdqu [rdx],xmm0
    mov eax,1
    ret

; ----------------------------------------------------------------------------
; aesgcm_init(rdi=ctx, rsi=key, edx=bits 128|256) -> eax = 1 ok / 0
; ----------------------------------------------------------------------------
aesgcm_init:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,288
    ; [rsp+0..239]   w[] dwords (60 max, big-endian values)
    ; [rsp+256..271] zero block scratch
    ; r12=ctx  r13=key  r14=rounds  r15=words  rbx=Nk  rbp=i
    mov r12,rdi
    mov r13,rsi
    mov ebx,edx
    cmp ebx,128
    je .k128
    cmp ebx,256
    je .k256
    jmp .bad
.k128:
    mov r14d,10
    mov r15d,44
    mov ebx,4
    jmp .load
.k256:
    mov r14d,14
    mov r15d,60
    mov ebx,8
.load:
    xor ecx,ecx
.wload:
    mov eax,[r13+rcx*4]
    bswap eax
    mov [rsp+rcx*4],eax
    inc ecx
    cmp ecx,ebx
    jb .wload
    mov ebp,ebx                     ; i = Nk
.expand:
    cmp ebp,r15d
    jae .emit
    mov eax,[rsp+rbp*4-4]           ; t = w[i-1]
    ; j = i mod Nk (Nk is 4 or 8)
    mov ecx,ebx
    dec ecx                         ; mask = Nk-1
    mov edx,ebp
    and edx,ecx
    test edx,edx
    jnz .maybe_sub
    ; j == 0: RotWord + SubWord + Rcon
    rol eax,8
    call agc_subword
    mov ecx,2
    cmp ebx,8
    jne .sh
    mov ecx,3
.sh:
    mov edx,ebp
    shr edx,cl                      ; i / Nk
    dec edx                         ; rcon index
    mov ecx,edx
    lea rdx,[agc_rcon]
    movzx edx,byte [rdx+rcx]
    shl edx,24                    ; Rcon XORs the first byte of the word
    xor eax,edx
    jmp .combine
.maybe_sub:
    ; Nk == 8 and j == 4: SubWord only
    cmp ebx,8
    jne .combine
    cmp edx,4
    jne .combine
    call agc_subword
.combine:
    ; w[i] = w[i-Nk] ^ t
    mov ecx,ebp
    sub ecx,ebx
    xor eax,[rsp+rcx*4]
    mov [rsp+rbp*4],eax
    inc ebp
    jmp .expand
.emit:
    ; round keys: rk[r] = big-endian bytes of w[4r..4r+3]
    xor edx,edx
.em:
    cmp edx,r14d
    ja .em_done
    lea rdi,[r12+AGC_CTX.rk]
    mov ecx,edx
    shl ecx,4
    add rdi,rcx                    ; dst = ctx + 16*r
    mov ecx,edx
    shl ecx,4
    lea rsi,[rsp+rcx]              ; src = w + 4*r words = 16*r bytes
    xor ebx,ebx
.emw:
    mov eax,[rsi+rbx*4]
    bswap eax
    mov [rdi+rbx*4],eax
    inc ebx
    cmp ebx,4
    jb .emw
    inc edx
    jmp .em
.em_done:
    mov [r12+AGC_CTX.nr],r14d
    ; H = reflect(E_K(0^128))
    lea rdi,[rsp+256]
    xor eax,eax
    mov [rdi],rax
    mov [rdi+8],rax
    mov rdi,r12
    lea rsi,[rsp+256]
    lea rdx,[rsp+256]
    call agc_ecb_block
    movdqu xmm0,[rsp+256]
    movdqa xmm1,[agc_bswap]
    pshufb xmm0,xmm1
    movdqu [r12+AGC_CTX.h],xmm0
    mov eax,1
    jmp .out
.bad:
    xor eax,eax
.out:
    add rsp,288
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; agc_ghash_block(rdi=ctx, rsi=block16): fold one natural-order block into Y.
; GCM bit convention (SP 800-38D / spec Algorithm 1): the LEFTMOST bit of a
; block is x^0. After PSHUFB-swapping the block into a little-endian 128-bit
; integer, LE bit j carries x^(127-j), so the PCLMULQDQ product P (256-bit)
; has LE bit n = x^(254-n): the degrees >= 128 live in the LOW 127 bits.
; Reduction folds them with the tail x^7+x^2+x+1: low bit n contributes at
; bits {n+121, n+126, n+127, n+128}, i.e. (v * 0xE1) << 121, done in two
; 64-bit rounds (verified against the spec Algorithm 1 on 300 random
; products; see tests/test_crypto.py).
; ----------------------------------------------------------------------------

; v * 0xE1 = v ^ v<<5 ^ v<<6 ^ v<<7 (carryless): rdx = low 64, rsi = high 7.
; Clobbers rdx, rsi, r10, r11; %1 (input) preserved.
%macro AGC_CLMUL_E1 1
    mov rdx,%1
    mov rsi,%1
    shl rsi,5
    xor rdx,rsi
    mov rsi,%1
    shl rsi,6
    xor rdx,rsi
    mov rsi,%1
    shl rsi,7
    xor rdx,rsi
    mov rsi,%1
    shr rsi,57
    mov r10,%1
    shr r10,58
    xor rsi,r10
    mov r10,%1
    shr r10,59
    xor rsi,r10
%endmacro

agc_ghash_block:
    movdqu xmm0,[rsi]
    movdqa xmm1,[agc_bswap]
    pshufb xmm0,xmm1                ; byte-swapped block (LE bit j = x^(127-j))
    movdqu xmm2,[rdi+AGC_CTX.y]
    pxor xmm0,xmm2                  ; X = Y ^ block
    movdqu xmm2,[rdi+AGC_CTX.h]     ; H (byte-swapped domain; offset not 16-aligned)
    movdqa xmm3,xmm0
    pclmulqdq xmm3,xmm2,0x00        ; X.lo * H.lo   -> product bits 0..127
    movdqa xmm4,xmm0
    pclmulqdq xmm4,xmm2,0x11        ; X.hi * H.hi   -> product bits 128..255
    movdqa xmm5,xmm0
    pclmulqdq xmm5,xmm2,0x01        ; X.lo * H.hi   -> product bits 64..191
    movdqa xmm6,xmm0
    pclmulqdq xmm6,xmm2,0x10        ; X.hi * H.lo   -> product bits 64..191
    pxor xmm5,xmm6                  ; mid (product bits 64..191)
    movdqa xmm6,xmm5
    pslldq xmm6,8                   ; mid.lo -> bits 64..127
    pxor xmm3,xmm6                  ; product_lo ^= mid_lo << 64
    psrldq xmm5,8                   ; mid.hi -> bits 128..191
    pxor xmm4,xmm5                  ; product_hi ^= mid_hi
    ; P = (xmm4 : xmm3) as a 256-bit LE value. Reduce:
    movq rax,xmm3                   ; lo_q0 = bits 0..63
    pextrq rcx,xmm3,1               ; lo_q1 = bits 64..127
    movq r8,xmm4                    ; hi_q0 = bits 128..191
    pextrq r9,xmm4,1                ; hi_q1 = bits 192..255
    ; Round A: fold lo_q0 (degrees 254..191); w = lo_q0 * 0xE1
    AGC_CLMUL_E1 rax
    mov r10,rdx
    shl r10,57
    xor rcx,r10                     ; lo_q1 ^= w_lo << 57   (bits 121..127)
    mov r10,rdx
    shr r10,7
    xor r8,r10                      ; hi_q0 ^= w_lo >> 7    (bits 128..184)
    mov r10,rsi
    shl r10,57
    xor r8,r10                      ; hi_q0 ^= w_hi << 57   (bits 185..191)
    ; Round B: fold lo_q1 bits 0..62 (degrees 190..128); bit 63 (degree 127)
    ; is the result bit and stays. w = (lo_q1 & ~bit63) * 0xE1
    mov rax,rcx
    btr rax,63
    AGC_CLMUL_E1 rax
    mov r10,rdx
    shl r10,57
    xor r8,r10                      ; hi_q0 ^= w_lo << 57   (bits 185..191)
    mov r10,rdx
    shr r10,7
    xor r9,r10                      ; hi_q1 ^= w_lo >> 7    (bits 192..248)
    mov r10,rsi
    shl r10,57
    xor r9,r10                      ; hi_q1 ^= w_hi << 57   (bits 249..254)
    ; Y' = 256-bit bits 127..254: q0 = lo_q1 bit 63 | hi_q0 << 1,
    ;                                   q1 = hi_q0 bit 63 | hi_q1 << 1
    mov r10,rcx
    shr r10,63
    mov r11,r8
    shl r11,1
    or r10,r11
    mov r11,r8
    shr r11,63
    mov rdx,r9
    shl rdx,1
    or r11,rdx
    mov [rdi+AGC_CTX.y+0],r10
    mov [rdi+AGC_CTX.y+8],r11
    ret

; ----------------------------------------------------------------------------
; agc_ghash_data(rdi=ctx, rsi=data, rdx=len): fold len bytes, zero-padded.
; ----------------------------------------------------------------------------
agc_ghash_data:
    push rbx
    push r12
    push r13
    mov rbx,rdi
    mov r12,rsi
    mov r13,rdx
.blocks:
    cmp r13,16
    jb .tail
    mov rdi,rbx
    mov rsi,r12
    call agc_ghash_block
    add r12,16
    sub r13,16
    jmp .blocks
.tail:
    test r13,r13
    jz .done
    sub rsp,16
    xor eax,eax
    mov [rsp],rax
    mov [rsp+8],rax
    mov rcx,r13
    mov rdi,rsp
    mov rsi,r12
    rep movsb
    mov rdi,rbx
    mov rsi,rsp
    call agc_ghash_block
    add rsp,16
.done:
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; agc_ghash_len(rdi=ctx, rsi=aad_bits, rdx=ct_bits): fold the length block.
; ----------------------------------------------------------------------------
agc_ghash_len:
    sub rsp,16
    mov rax,rsi
    bswap rax
    mov [rsp],rax
    mov rax,rdx
    bswap rax
    mov [rsp+8],rax
    mov rsi,rsp
    call agc_ghash_block
    add rsp,16
    ret

; ----------------------------------------------------------------------------
; agc_ctr(rdi=ctx, rsi=dst, rdx=src, rcx=len, r8=ctr16)
; CTR stream over dst/src (in-place fine); ctr16 = nonce || be32 counter and
; is updated in place.
; ----------------------------------------------------------------------------
agc_ctr:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx,rdi
    mov r12,rsi
    mov r13,rdx
    mov r14,rcx
    mov r15,r8
.blocks:
    cmp r14,16
    jb .tail
    movdqu xmm0,[r15]
    mov rdi,rbx
    call agc_enc_xmm
    movdqu xmm1,[r13]
    pxor xmm0,xmm1
    movdqu [r12],xmm0
    mov eax,[r15+12]
    bswap eax
    inc eax
    bswap eax
    mov [r15+12],eax
    add r12,16
    add r13,16
    sub r14,16
    jmp .blocks
.tail:
    test r14,r14
    jz .done
    sub rsp,16
    movdqu xmm0,[r15]
    mov rdi,rbx
    call agc_enc_xmm
    movdqu [rsp],xmm0
    xor ecx,ecx
.byte:
    cmp rcx,r14
    jae .tdone
    mov al,[r13+rcx]
    xor al,[rsp+rcx]
    mov [r12+rcx],al
    inc rcx
    jmp .byte
.tdone:
    mov eax,[r15+12]
    bswap eax
    inc eax
    bswap eax
    mov [r15+12],eax
    add rsp,16
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; aesgcm_encrypt(rdi=ctx, rsi=AGC_PARMS) -> eax = 1 ok
; ----------------------------------------------------------------------------
aesgcm_encrypt:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,32
    ; [rsp+0..15]  J0 = nonce || be32(1)   (tag block)
    ; [rsp+16..31] CTR start = nonce || be32(2)
    mov rbx,rdi
    mov r12,rsi
    mov rax,[r12+AGC_PARMS.len]
    cmp rax,AGC_MAX_BITS
    ja .bad
    mov rax,[r12+AGC_PARMS.aad_len]
    cmp rax,AGC_MAX_BITS
    ja .bad
    ; reset the GHASH state
    xor eax,eax
    mov [rbx+AGC_CTX.y],rax
    mov [rbx+AGC_CTX.y+8],rax
    mov [rbx+AGC_CTX.aad_bits],rax
    mov [rbx+AGC_CTX.ct_bits],rax
    ; J0 = nonce || 0x00000001
    mov rdi,rsp
    mov rsi,[r12+AGC_PARMS.nonce]
    mov ecx,12
    rep movsb
    mov eax,1
    bswap eax
    mov [rsp+12],eax
    ; CTR block = nonce || 0x00000002
    mov rax,[rsp]
    mov [rsp+16],rax
    mov eax,[rsp+8]
    mov [rsp+24],eax
    mov eax,2
    bswap eax
    mov [rsp+28],eax
    ; 1) CTR-encrypt plaintext -> dst
    mov rdi,rbx
    mov rsi,[r12+AGC_PARMS.dst]
    mov rdx,[r12+AGC_PARMS.src]
    mov rcx,[r12+AGC_PARMS.len]
    lea r8,[rsp+16]
    call agc_ctr
    ; 2) GHASH AAD, then ciphertext
    mov rax,[r12+AGC_PARMS.aad_len]
    shl rax,3
    mov [rbx+AGC_CTX.aad_bits],rax
    mov rax,[r12+AGC_PARMS.len]
    shl rax,3
    mov [rbx+AGC_CTX.ct_bits],rax
    mov rdi,rbx
    mov rsi,[r12+AGC_PARMS.aad]
    mov rdx,[r12+AGC_PARMS.aad_len]
    call agc_ghash_data
    mov rdi,rbx
    mov rsi,[r12+AGC_PARMS.dst]
    mov rdx,[r12+AGC_PARMS.len]
    call agc_ghash_data
    ; 3) length block
    mov rdi,rbx
    mov rsi,[rbx+AGC_CTX.aad_bits]
    mov rdx,[rbx+AGC_CTX.ct_bits]
    call agc_ghash_len
    ; 4) tag = E_K(J0) ^ unreflect(Y)
    mov rdi,rbx
    lea rsi,[rsp+0]
    lea rdx,[rsp+0]
    call agc_ecb_block
    movdqu xmm0,[rsp]                 ; E_K(J0), natural byte order
    movdqu xmm2,[rbx+AGC_CTX.y]       ; Y, byte-reflected domain
    movdqa xmm1,[agc_bswap]
    pshufb xmm2,xmm1                  ; un-reflect Y
    pxor xmm0,xmm2
    mov rax,[r12+AGC_PARMS.tag]
    movdqu [rax],xmm0
    mov eax,1
    jmp .out
.bad:
    xor eax,eax
.out:
    add rsp,32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; aesgcm_decrypt(rdi=ctx, rsi=AGC_PARMS) -> eax = 1 ok / 0 tag rejected
; ----------------------------------------------------------------------------
aesgcm_decrypt:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,32
    ; [rsp+0..15]  J0        [rsp+16..31] CTR start
    mov rbx,rdi
    mov r12,rsi
    mov rax,[r12+AGC_PARMS.len]
    cmp rax,AGC_MAX_BITS
    ja .bad
    mov rax,[r12+AGC_PARMS.aad_len]
    cmp rax,AGC_MAX_BITS
    ja .bad
    xor eax,eax
    mov [rbx+AGC_CTX.y],rax
    mov [rbx+AGC_CTX.y+8],rax
    mov [rbx+AGC_CTX.aad_bits],rax
    mov [rbx+AGC_CTX.ct_bits],rax
    mov rdi,rsp
    mov rsi,[r12+AGC_PARMS.nonce]
    mov ecx,12
    rep movsb
    mov eax,1
    bswap eax
    mov [rsp+12],eax
    mov rax,[rsp]
    mov [rsp+16],rax
    mov eax,[rsp+8]
    mov [rsp+24],eax
    mov eax,2
    bswap eax
    mov [rsp+28],eax
    ; 1) GHASH AAD, then the ciphertext (src)
    mov rax,[r12+AGC_PARMS.aad_len]
    shl rax,3
    mov [rbx+AGC_CTX.aad_bits],rax
    mov rax,[r12+AGC_PARMS.len]
    shl rax,3
    mov [rbx+AGC_CTX.ct_bits],rax
    mov rdi,rbx
    mov rsi,[r12+AGC_PARMS.aad]
    mov rdx,[r12+AGC_PARMS.aad_len]
    call agc_ghash_data
    mov rdi,rbx
    mov rsi,[r12+AGC_PARMS.src]
    mov rdx,[r12+AGC_PARMS.len]
    call agc_ghash_data
    mov rdi,rbx
    mov rsi,[rbx+AGC_CTX.aad_bits]
    mov rdx,[rbx+AGC_CTX.ct_bits]
    call agc_ghash_len
    ; 2) tag' = E_K(J0) ^ unreflect(Y); branchless compare
    mov rdi,rbx
    lea rsi,[rsp+0]
    lea rdx,[rsp+0]
    call agc_ecb_block
    movdqu xmm0,[rsp]                 ; E_K(J0), natural byte order
    movdqu xmm2,[rbx+AGC_CTX.y]       ; Y, byte-reflected domain
    movdqa xmm1,[agc_bswap]
    pshufb xmm2,xmm1                  ; un-reflect Y
    pxor xmm0,xmm2
    mov rax,[r12+AGC_PARMS.tag]
    movdqu xmm3,[rax]
    pxor xmm0,xmm3
    pextrq rax,xmm0,0
    pextrq rdx,xmm0,1
    or rax,rdx
    jnz .reject
    ; 3) CTR-decrypt ciphertext -> dst
    mov rdi,rbx
    mov rsi,[r12+AGC_PARMS.dst]
    mov rdx,[r12+AGC_PARMS.src]
    mov rcx,[r12+AGC_PARMS.len]
    lea r8,[rsp+16]
    call agc_ctr
    mov eax,1
    jmp .out
.reject:
    xor eax,eax
    jmp .out
.bad:
    xor eax,eax
.out:
    add rsp,32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

%endif ; CRYPTO_AESGCM
