; ============================================================================
; net/crypto_x25519.inc - X25519 Diffie-Hellman (RFC 7748) for TLS 1.3
; ============================================================================
; QUIC/TLS 1.3 crypto substrate, stage 3: the key_share for the TLS 1.3
; handshake with Cloudflare's edge (x25519 is the mandatory-to-implement
; group; quic.cftunnel.com negotiates it).
;
; Field: GF(2^255 - 19), radix 2^51, five 64-bit limbs (the classic
; curve25519-donna-c64 layout). fe_mul pre-reduces its inputs on private
; stack copies (limbs < 2^55 always accepted; out may alias), forms the
; 5x5 schoolbook products with 128-bit accumulation and 19-weighted
; folding, then runs the carry chain. fe_tobytes does the weak reduce,
; then the +19 cascade for the conditional p-subtraction, then the
; carry chain (the classic donna pack). Inversion uses a self-derived
; chain: z^31, then 49 iterations of T -> T^32 * T0 reaching z^(2^250-1),
; then ^32 * z^11 for z^(2^255-21). The ladder is the RFC 7748 section 5
; pseudocode verbatim with a masked (branch-free) cswap; clamping applied
; internally (k[0] &= 248, k[31] &= 127, k[31] |= 64).
;
;   x25519_base(rdi=out32, rsi=scalar32)   -> eax = 1: out = scalar * B
;   x25519_shared(rdi=out32, rsi=scalar32, rdx=u32)
;                                           -> eax = 1: out = scalar * u
;   Both mask the MSB of u per RFC 7748 and fully reduce the result.
;
; SysV: rax/rcx/rdx/rsi/rdi/r8-r11 clobbered; rbx/rbp/r12-r15 preserved.
; No globals. ~2.4k fe-muls per scalar multiplication (sub-millisecond on
; the 3090 host CPU; the TLS handshake runs this exactly twice).
; ============================================================================

%ifndef CRYPTO_X25519
%define CRYPTO_X25519

X25519_M51 equ 0x7ffffffffffff         ; (1<<51)-1

; ----------------------------------------------------------------------------
; fe_reduce_at(rdi = ptr to 5 limbs): weak reduction in place.
; Inputs < 2^55.x; outputs: limbs 1..4 < 2^51, limb0 < 2^51 + 2^9.
; ----------------------------------------------------------------------------
fe_reduce_at:
    mov rsi,X25519_M51                 ; (clobbers rax, rcx, rdx, rsi)
    xor edx,edx                        ; carry
%assign OFF 0
%rep 5
    mov rax,[rdi+OFF]
    add rax,rdx
    mov rcx,rax
    and rcx,rsi
    mov [rdi+OFF],rcx
    shr rax,51
    mov rdx,rax
%assign OFF OFF+8
%endrep
    imul rdx,rdx,19
    add [rdi],rdx
    ret

; ----------------------------------------------------------------------------
; fe_mul(rdi=out, rsi=a, rdx=b): out = a*b mod p. out may alias a or b.
; ----------------------------------------------------------------------------
fe_mul:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov rbp,rdi                    ; out (rdi is clobbered below)
    sub rsp,176
    ; [rsp+0..39]   a (stack copy)      [rsp+40..79]   b (stack copy)
    ; [rsp+80..159] r0..r4 (lo,hi pairs)
    mov rax,[rsi+0]
    mov [rsp+0],rax
    mov rax,[rsi+8]
    mov [rsp+8],rax
    mov rax,[rsi+16]
    mov [rsp+16],rax
    mov rax,[rsi+24]
    mov [rsp+24],rax
    mov rax,[rsi+32]
    mov [rsp+32],rax
    mov rax,[rdx+0]
    mov [rsp+40],rax
    mov rax,[rdx+8]
    mov [rsp+48],rax
    mov rax,[rdx+16]
    mov [rsp+56],rax
    mov rax,[rdx+24]
    mov [rsp+64],rax
    mov rax,[rdx+32]
    mov [rsp+72],rax
    lea rdi,[rsp+0]
    call fe_reduce_at
    lea rdi,[rsp+40]
    call fe_reduce_at

    ; r0 = a0*b0 + 19*(a1*b4 + a2*b3 + a3*b2 + a4*b1)
    xor r13d,r13d
    xor r14d,r14d
    mov rax,[rsp+0]
    mul qword [rsp+40]
    add r13,rax
    adc r14,rdx
    xor r15d,r15d
    xor ebx,ebx
    mov rax,[rsp+8]
    mul qword [rsp+72]
    add r15,rax
    adc rbx,rdx
    mov rax,[rsp+16]
    mul qword [rsp+64]
    add r15,rax
    adc rbx,rdx
    mov rax,[rsp+24]
    mul qword [rsp+56]
    add r15,rax
    adc rbx,rdx
    mov rax,[rsp+32]
    mul qword [rsp+48]
    add r15,rax
    adc rbx,rdx
    mov rax,19
    mul r15
    add r13,rax
    adc r14,rdx
    imul rax,rbx,19
    add r14,rax
    mov [rsp+80],r13
    mov [rsp+88],r14

    ; r1 = a0*b1 + a1*b0 + 19*(a2*b4 + a3*b3 + a4*b2)
    xor r13d,r13d
    xor r14d,r14d
    mov rax,[rsp+0]
    mul qword [rsp+48]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+8]
    mul qword [rsp+40]
    add r13,rax
    adc r14,rdx
    xor r15d,r15d
    xor ebx,ebx
    mov rax,[rsp+16]
    mul qword [rsp+72]
    add r15,rax
    adc rbx,rdx
    mov rax,[rsp+24]
    mul qword [rsp+64]
    add r15,rax
    adc rbx,rdx
    mov rax,[rsp+32]
    mul qword [rsp+56]
    add r15,rax
    adc rbx,rdx
    mov rax,19
    mul r15
    add r13,rax
    adc r14,rdx
    imul rax,rbx,19
    add r14,rax
    mov [rsp+96],r13
    mov [rsp+104],r14

    ; r2 = a0*b2 + a1*b1 + a2*b0 + 19*(a3*b4 + a4*b3)
    xor r13d,r13d
    xor r14d,r14d
    mov rax,[rsp+0]
    mul qword [rsp+56]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+8]
    mul qword [rsp+48]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+16]
    mul qword [rsp+40]
    add r13,rax
    adc r14,rdx
    xor r15d,r15d
    xor ebx,ebx
    mov rax,[rsp+24]
    mul qword [rsp+72]
    add r15,rax
    adc rbx,rdx
    mov rax,[rsp+32]
    mul qword [rsp+64]
    add r15,rax
    adc rbx,rdx
    mov rax,19
    mul r15
    add r13,rax
    adc r14,rdx
    imul rax,rbx,19
    add r14,rax
    mov [rsp+112],r13
    mov [rsp+120],r14

    ; r3 = a0*b3 + a1*b2 + a2*b1 + a3*b0 + 19*(a4*b4)
    xor r13d,r13d
    xor r14d,r14d
    mov rax,[rsp+0]
    mul qword [rsp+64]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+8]
    mul qword [rsp+56]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+16]
    mul qword [rsp+48]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+24]
    mul qword [rsp+40]
    add r13,rax
    adc r14,rdx
    xor r15d,r15d
    xor ebx,ebx
    mov rax,[rsp+32]
    mul qword [rsp+72]
    add r15,rax
    adc rbx,rdx
    mov rax,19
    mul r15
    add r13,rax
    adc r14,rdx
    imul rax,rbx,19
    add r14,rax
    mov [rsp+128],r13
    mov [rsp+136],r14

    ; r4 = a0*b4 + a1*b3 + a2*b2 + a3*b1 + a4*b0
    xor r13d,r13d
    xor r14d,r14d
    mov rax,[rsp+0]
    mul qword [rsp+72]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+8]
    mul qword [rsp+64]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+16]
    mul qword [rsp+56]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+24]
    mul qword [rsp+48]
    add r13,rax
    adc r14,rdx
    mov rax,[rsp+32]
    mul qword [rsp+40]
    add r13,rax
    adc r14,rdx
    mov [rsp+144],r13
    mov [rsp+152],r14

    ; carry chain: c = r_i >> 51; r_{i+1} += c; r0 += 19*(r4 >> 51)
    ; Register plan: rsi = mask, rbp = out; temps rax/rdx/rcx;
    ; finals r8 (r0), r11 (r1), r12 (r2), r13 (r3), r14 (r4).
    mov rsi,X25519_M51
    mov rax,[rsp+80]
    mov rdx,[rsp+88]
    mov r8,rax
    and r8,rsi
    shrd rax,rdx,51
    mov rdx,[rsp+96]
    mov rcx,[rsp+104]
    add rdx,rax
    adc rcx,0
    mov r11,rdx
    and r11,rsi
    shrd rdx,rcx,51
    mov rax,[rsp+112]
    mov rcx,[rsp+120]
    add rax,rdx
    adc rcx,0
    mov r12,rax
    and r12,rsi
    shrd rax,rcx,51
    mov rdx,[rsp+128]
    mov rcx,[rsp+136]
    add rdx,rax
    adc rcx,0
    mov r13,rdx
    and r13,rsi
    shrd rdx,rcx,51
    mov rax,[rsp+144]
    mov rcx,[rsp+152]
    add rax,rdx
    adc rcx,0
    mov r14,rax
    and r14,rsi
    shrd rax,rcx,51
    imul rax,rax,19
    add r8,rax
    mov [rbp+0],r8
    mov [rbp+8],r11
    mov [rbp+16],r12
    mov [rbp+24],r13
    mov [rbp+32],r14
    ; The chain's final 19*(r4>>51) can leave limb0 near 2^61 (fits u64 but
    ; exceeds the fe_sub bias range); normalize the output in place so
    ; every fe limb leaving this function is < 2^52.
    mov rdi,rbp
    call fe_reduce_at
    add rsp,176
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; fe_add(rdi=out, rsi=a, rdx=b): limb-wise add (fe_mul pre-reduces).
; ----------------------------------------------------------------------------
fe_add:
    mov rax,[rsi+0]
    add rax,[rdx+0]
    mov [rdi+0],rax
    mov rax,[rsi+8]
    add rax,[rdx+8]
    mov [rdi+8],rax
    mov rax,[rsi+16]
    add rax,[rdx+16]
    mov [rdi+16],rax
    mov rax,[rsi+24]
    add rax,[rdx+24]
    mov [rdi+24],rax
    mov rax,[rsi+32]
    add rax,[rdx+32]
    mov [rdi+32],rax
    ret

; ----------------------------------------------------------------------------
; fe_sub(rdi=out, rsi=a, rdx=b): a - b with the 16p bias.
; ----------------------------------------------------------------------------
fe_sub:
    lea rcx,[x25519_p16]
    mov rax,[rsi+0]
    add rax,[rcx]
    sub rax,[rdx+0]
    mov [rdi+0],rax
    mov rax,[rsi+8]
    add rax,[rcx+8]
    sub rax,[rdx+8]
    mov [rdi+8],rax
    mov rax,[rsi+16]
    add rax,[rcx+16]
    sub rax,[rdx+16]
    mov [rdi+16],rax
    mov rax,[rsi+24]
    add rax,[rcx+24]
    sub rax,[rdx+24]
    mov [rdi+24],rax
    mov rax,[rsi+32]
    add rax,[rcx+32]
    sub rax,[rdx+32]
    mov [rdi+32],rax
    ret

; ----------------------------------------------------------------------------
; fe_copy(rdi=out, rsi=a)
; ----------------------------------------------------------------------------
fe_copy:
    mov rax,[rsi+0]
    mov [rdi+0],rax
    mov rax,[rsi+8]
    mov [rdi+8],rax
    mov rax,[rsi+16]
    mov [rdi+16],rax
    mov rax,[rsi+24]
    mov [rdi+24],rax
    mov rax,[rsi+32]
    mov [rdi+32],rax
    ret

; ----------------------------------------------------------------------------
; fe_cswap(rdi=a, rsi=b, edx = bit): masked conditional swap of two fe's.
; ----------------------------------------------------------------------------
fe_cswap:
    mov ecx,edx
    neg rcx
%assign OFF 0
%rep 5
    mov rax,[rdi+OFF]
    xor rax,[rsi+OFF]
    and rax,rcx
    xor [rdi+OFF],rax
    xor [rsi+OFF],rax
%assign OFF OFF+8
%endrep
    ret

; ----------------------------------------------------------------------------
; fe_frombytes(rdi=fe, rsi=bytes32): unpack, bit 255 masked per RFC 7748.
; ----------------------------------------------------------------------------
fe_frombytes:
    mov r8,X25519_M51                  ; (clobbers rax, rcx, rdx, r8)
    mov rax,[rsi+0]
    mov rcx,rax
    and rcx,r8
    mov [rdi+0],rcx
    mov rdx,[rsi+8]
    shrd rax,rdx,51
    and rax,r8
    mov [rdi+8],rax
    mov rax,rdx
    mov rdx,[rsi+16]
    shrd rax,rdx,38
    and rax,r8
    mov [rdi+16],rax
    mov rax,rdx
    mov rdx,[rsi+24]
    shrd rax,rdx,25
    and rax,r8
    mov [rdi+24],rax
    mov rax,rdx
    shr rax,12
    and rax,r8
    mov [rdi+32],rax
    ret

; ----------------------------------------------------------------------------
; fe_tobytes(rdi=out32, rsi=fe): weak reduce, +19 cascade conditional
; p-subtraction, carry chain, little-endian pack.
; ----------------------------------------------------------------------------
fe_tobytes:
    push rbx
    push r12
    push r13
    push r14
    sub rsp,48
    mov r12,rdi                    ; out32 (rdi is clobbered below)
    ; [rsp+0..39] working limbs
    mov rax,[rsi+0]
    mov [rsp+0],rax
    mov rax,[rsi+8]
    mov [rsp+8],rax
    mov rax,[rsi+16]
    mov [rsp+16],rax
    mov rax,[rsi+24]
    mov [rsp+24],rax
    mov rax,[rsi+32]
    mov [rsp+32],rax
    lea rdi,[rsp+0]
    call fe_reduce_at
    mov r8,X25519_M51
    ; cascade: q = (l0+19)>>51; q = (li+q)>>51 for i=1..4; l0 += 19*q
    mov rax,[rsp+0]
    add rax,19
    shr rax,51
    mov rdx,rax
    mov rax,[rsp+8]
    add rax,rdx
    shr rax,51
    mov rdx,rax
    mov rax,[rsp+16]
    add rax,rdx
    shr rax,51
    mov rdx,rax
    mov rax,[rsp+24]
    add rax,rdx
    shr rax,51
    mov rdx,rax
    mov rax,[rsp+32]
    add rax,rdx
    shr rax,51
    imul rax,rax,19
    add [rsp+0],rax
    ; carry chain, final carry out of limb4 is the 2^256 wrap: drop it
    xor edx,edx
%assign OFF 0
%rep 5
    mov rax,[rsp+OFF]
    add rax,rdx
    mov rcx,rax
    and rcx,rsi
    mov [rsp+OFF],rcx
    shr rax,51
    mov rdx,rax
%assign OFF OFF+8
%endrep
    ; serialize 32 little-endian bytes from the five limbs
    ; rax = acc, rcx = bit count (shifts via cl), rbx = byte index,
    ; r14 = limb index, rdx = limb value, rdi = out, rsi = limbs
    mov rdi,r12
    xor ebx,ebx                       ; byte index
    xor ecx,ecx                       ; bits in acc
    xor eax,eax                       ; acc
    xor r14d,r14d                     ; limb index
    lea rsi,[rsp+0]
.limb:
    cmp r14d,5
    jae .sdone
    mov rdx,[rsi+r14*8]
    shl rdx,cl
    or rax,rdx
    add rcx,51
.drain:
    cmp rcx,8
    jb .nl
    mov [rdi+rbx],al
    shr rax,8
    sub rcx,8
    inc ebx
    jmp .drain
.nl:
    inc r14
    jmp .limb
.sdone:
    ; remaining bits (< 8) form the next byte, then zero-fill to 32
    cmp ebx,32
    jae .zdone
    mov [rdi+rbx],al
    inc ebx
.zero:
    cmp ebx,32
    jae .zdone
    mov byte [rdi+rbx],0
    inc ebx
    jmp .zero
.zdone:
    add rsp,48
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; fe_invert(rdi=out, rsi=z): out = z^(p-2) = z^(2^255-21).
; Chain: T0 = z^31; 49x T -> T^32 * T0 gives z^(2^250-1);
; then ^32 * z^11: 32*(2^250-1) + 11 = 2^255 - 21.
; ----------------------------------------------------------------------------
fe_invert:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,208
    ; [rsp+0..39]   T        [rsp+40..79]  T0 (z^31)
    ; [rsp+80..119] z2       [rsp+120..159] z8    [rsp+160..199] z11
    mov rbx,rsi                        ; z
    mov r14,rdi                        ; out
    ; z2 = z^2
    lea rdi,[rsp+80]
    mov rsi,rbx
    mov rdx,rbx
    call fe_mul
    ; z8 = (z2^2)^2 = z4^2
    lea rdi,[rsp+120]
    lea rsi,[rsp+80]
    lea rdx,[rsp+80]
    call fe_mul
    lea rdi,[rsp+120]
    lea rsi,[rsp+120]
    lea rdx,[rsp+120]
    call fe_mul
    ; z11 = z8 * z2 * z
    lea rdi,[rsp+160]
    lea rsi,[rsp+120]
    lea rdx,[rsp+80]
    call fe_mul
    lea rdi,[rsp+160]
    lea rsi,[rsp+160]
    mov rdx,rbx
    call fe_mul
    ; T0 = z^31: T0 = z, then 4x { T0 = T0^2 * z } (t -> 2t+1 from t=1)
    lea rdi,[rsp+40]
    mov rsi,rbx
    call fe_copy
    mov r12d,4
.z31:
    lea rdi,[rsp+40]
    lea rsi,[rsp+40]
    lea rdx,[rsp+40]
    call fe_mul
    lea rdi,[rsp+40]
    lea rsi,[rsp+40]
    mov rdx,rbx
    call fe_mul
    dec r12d
    jnz .z31
    ; T = T0; 49x { 5 squarings; T = T * T0 }
    lea rdi,[rsp+0]
    lea rsi,[rsp+40]
    call fe_copy
    mov r13d,49
.pow:
    mov r12d,5
.sq32:
    lea rdi,[rsp+0]
    lea rsi,[rsp+0]
    lea rdx,[rsp+0]
    call fe_mul
    dec r12d
    jnz .sq32
    lea rdi,[rsp+0]
    lea rsi,[rsp+0]
    lea rdx,[rsp+40]
    call fe_mul
    dec r13d
    jnz .pow
    ; T = T^32 (5 squarings)
    mov r12d,5
.sq32b:
    lea rdi,[rsp+0]
    lea rsi,[rsp+0]
    lea rdx,[rsp+0]
    call fe_mul
    dec r12d
    jnz .sq32b
    ; out = T * z11
    mov rdi,r14
    lea rsi,[rsp+0]
    lea rdx,[rsp+160]
    call fe_mul
    add rsp,208
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; x25519_shared(rdi=out32, rsi=scalar32, rdx=u32) -> eax = 1
; RFC 7748 section 5 Montgomery ladder, bits 254..0 of the clamped scalar.
; ----------------------------------------------------------------------------
x25519_shared:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,696
    ; fe slots (40 bytes each):
    ;   [0]  x1   [40] x2   [80] z2  [120] x3  [160] z3
    ;   [200] A   [240] AA  [280] B  [320] BB [360] E
    ;   [400] C   [440] D   [480] DA [520] CB
    ;   [560] T   [600] T2
    ; [640..671] clamped scalar   [672] i  [676] swap
    ; [680] k (dword)             [688] out32 (qword)
    mov [rsp+688],rdi
    ; clamp-copy the scalar
    lea rdi,[rsp+640]
    mov ecx,32
    rep movsb
    and byte [rsp+640],248
    and byte [rsp+671],127
    or byte [rsp+671],64
    ; x1 = frombytes(u) (bit 255 masked)
    mov rbx,rdx
    lea rdi,[rsp+0]
    mov rsi,rbx
    call fe_frombytes
    ; x2 = 1, z2 = 0, x3 = x1, z3 = 1
    mov qword [rsp+40],1
    mov qword [rsp+48],0
    mov qword [rsp+56],0
    mov qword [rsp+64],0
    mov qword [rsp+72],0
    mov qword [rsp+80],0
    mov qword [rsp+88],0
    mov qword [rsp+96],0
    mov qword [rsp+104],0
    mov qword [rsp+112],0
    lea rdi,[rsp+120]
    lea rsi,[rsp+0]
    call fe_copy
    mov qword [rsp+160],1
    mov qword [rsp+168],0
    mov qword [rsp+176],0
    mov qword [rsp+184],0
    mov qword [rsp+192],0
    ; pointer assignments for the loop
    lea rbx,[rsp+0]                    ; x1
    lea rbp,[rsp+640]                  ; scalar
    lea r12,[rsp+40]                   ; x2
    lea r13,[rsp+80]                   ; z2
    lea r14,[rsp+120]                  ; x3
    lea r15,[rsp+160]                  ; z3
    mov dword [rsp+672],254            ; i
    mov dword [rsp+676],0              ; swap

.bit:
    ; k = (scalar[i>>3] >> (i&7)) & 1
    mov eax,[rsp+672]
    mov ecx,eax
    shr eax,3
    movzx edx,byte [rbp+rax]
    and ecx,7
    shr edx,cl
    and edx,1
    mov [rsp+680],edx
    ; swap ^= k; cswap(swap, x2,x3); cswap(swap, z2,z3); swap = k
    mov eax,[rsp+676]
    xor eax,edx
    and eax,1
    mov rdi,r12
    mov rsi,r14
    mov edx,eax
    call fe_cswap
    mov edx,[rsp+676]
    mov eax,[rsp+680]
    xor edx,eax
    and edx,1
    mov rdi,r13
    mov rsi,r15
    call fe_cswap
    mov eax,[rsp+680]
    mov [rsp+676],eax
    ; A = x2+z2; AA = A^2
    lea rdi,[rsp+200]
    mov rsi,r12
    mov rdx,r13
    call fe_add
    lea rdi,[rsp+240]
    lea rsi,[rsp+200]
    lea rdx,[rsp+200]
    call fe_mul
    ; B = x2-z2; BB = B^2
    lea rdi,[rsp+280]
    mov rsi,r12
    mov rdx,r13
    call fe_sub
    lea rdi,[rsp+320]
    lea rsi,[rsp+280]
    lea rdx,[rsp+280]
    call fe_mul
    ; E = AA-BB
    lea rdi,[rsp+360]
    lea rsi,[rsp+240]
    lea rdx,[rsp+320]
    call fe_sub
    ; C = x3+z3; D = x3-z3
    lea rdi,[rsp+400]
    mov rsi,r14
    mov rdx,r15
    call fe_add
    lea rdi,[rsp+440]
    mov rsi,r14
    mov rdx,r15
    call fe_sub
    ; DA = D*A; CB = C*B
    lea rdi,[rsp+480]
    lea rsi,[rsp+440]
    lea rdx,[rsp+200]
    call fe_mul
    lea rdi,[rsp+520]
    lea rsi,[rsp+400]
    lea rdx,[rsp+280]
    call fe_mul
    ; x3 = (DA+CB)^2
    lea rdi,[rsp+560]
    lea rsi,[rsp+480]
    lea rdx,[rsp+520]
    call fe_add
    mov rdi,r14
    lea rsi,[rsp+560]
    lea rdx,[rsp+560]
    call fe_mul
    ; z3 = x1*(DA-CB)^2
    lea rdi,[rsp+560]
    lea rsi,[rsp+480]
    lea rdx,[rsp+520]
    call fe_sub
    lea rdi,[rsp+560]
    lea rsi,[rsp+560]
    lea rdx,[rsp+560]
    call fe_mul
    mov rdi,r15
    mov rsi,rbx
    lea rdx,[rsp+560]
    call fe_mul
    ; x2 = AA*BB
    mov rdi,r12
    lea rsi,[rsp+240]
    lea rdx,[rsp+320]
    call fe_mul
    ; T = E*a24; T2 = AA+T; z2 = E*T2
    lea rdi,[rsp+560]
    lea rsi,[rsp+360]
    lea rdx,[x25519_a24]
    call fe_mul
    lea rdi,[rsp+600]
    lea rsi,[rsp+240]
    lea rdx,[rsp+560]
    call fe_add
    mov rdi,r13
    lea rsi,[rsp+360]
    lea rdx,[rsp+600]
    call fe_mul
    ; next bit
    dec dword [rsp+672]
    jns .bit

    ; final conditional swap with the pending swap bit
    mov edx,[rsp+676]
    and edx,1
    mov rdi,r12
    mov rsi,r14
    call fe_cswap
    mov edx,[rsp+676]
    and edx,1
    mov rdi,r13
    mov rsi,r15
    call fe_cswap
    ; z2inv = z2^(p-2); x2 = x2 * z2inv
    lea rdi,[rsp+560]
    mov rsi,r13
    call fe_invert
    mov rdi,r12
    mov rsi,r12
    lea rdx,[rsp+560]
    call fe_mul
    ; out = pack(x2)
    mov rdi,[rsp+688]
    mov rsi,r12
    call fe_tobytes
    mov eax,1
    add rsp,696
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; x25519_base(rdi=out32, rsi=scalar32) -> eax = 1: scalar * basepoint u=9.
; ----------------------------------------------------------------------------
x25519_base:
    push rbp
    sub rsp,48
    mov rbp,rdi
    mov r8,rsi
    mov rdi,rsp
    lea rsi,[x25519_base_u]
    mov ecx,32
    rep movsb
    mov rdi,rbp
    mov rsi,r8
    mov rdx,rsp
    call x25519_shared
    add rsp,48
    pop rbp
    ret

%endif ; CRYPTO_X25519
