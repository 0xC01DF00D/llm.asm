; ============================================================================
; net/crypto_p384.inc - NIST P-384 (secp384r1) ECDH for TLS 1.3 KeyShare
; ============================================================================
; QUIC/TLS 1.3 crypto substrate: the Cloudflare tunnel edge (argotunnel)
; HelloRetryRequests secp384r1 (group 0x0018); x25519 is refused. This
; module implements the field + curve arithmetic needed to answer a P-384
; key_share:
;
;   Field GF(p), p = 2^384 - 2^128 - 2^96 + 2^32 - 1
;   Elements: 6 x 64-bit little-endian limbs (48 bytes), kept in Montgomery
;   form (value * 2^384 mod p) internally.
;     n0inv = -p^-1 mod 2^64 = 0x100000001
;
;   Curve: y^2 = x^3 - 3x + b (a = -3, the P-384 curve).
;   Points: Jacobian coordinates (X, Y, Z), 144 bytes, Montgomery form.
;     affine (x, y) <-> (X/Z^2, Y/Z^3), infinity encoded as Z = 0.
;
;   Entry points:
;     p384_keygen(rdi=priv48, rsi=out96)   -> public = priv * G (x||y, BE)
;     p384_ecdh(rdi=priv48, rsi=peer97, rdx=out48)
;                                          -> shared x-coordinate (BE)
;     p384_scalarmul(rdi=scalar48, rsi=point97, rdx=out96)
;                                          -> scalar * point (affine x||y)
;     field helpers: p384_fe_add/sub/mul/inv/frombytes/tobytes
;     point helpers: p384_pt_double, p384_pt_add
;
; SysV: rax/rcx/rdx/rsi/rdi/r8-r11 clobbered; rbx/rbp/r12-r15 preserved.
; No globals.
; ============================================================================

%ifndef CRYPTO_P384
%define CRYPTO_P384

; ----------------------------------------------------------------------------
; p384_fe_add(rdi = a, rsi = b, rdx = out): out = (a + b) mod p
; Inputs/outputs in Montgomery form (the reduction is representation-agnostic).
; ----------------------------------------------------------------------------
p384_fe_add:
    push rbx
    sub rsp, 48                       ; candidate u = (a+b) - p
    ; ---- s = a + b into out, carry out in r8 ----
    mov r8, [rdi+0]
    add r8, [rsi+0]
    mov [rdx+0], r8
    mov r8, [rdi+8]
    adc r8, [rsi+8]
    mov [rdx+8], r8
    mov r8, [rdi+16]
    adc r8, [rsi+16]
    mov [rdx+16], r8
    mov r8, [rdi+24]
    adc r8, [rsi+24]
    mov [rdx+24], r8
    mov r8, [rdi+32]
    adc r8, [rsi+32]
    mov [rdx+32], r8
    mov r8, [rdi+40]
    adc r8, [rsi+40]
    mov [rdx+40], r8
    ; CF = carry out of bit 383. Save as r8 = 0/1 without touching CF.
    mov eax, 0
    adc eax, 0
    mov r8d, eax                      ; r8 = carry (0 or 1)
    ; ---- u = s - p into [rsp], borrow in CF ----
    mov rax, [rdx+0]
    sub rax, [p384_p+0]
    mov [rsp+0], rax
    mov rax, [rdx+8]
    sbb rax, [p384_p+8]
    mov [rsp+8], rax
    mov rax, [rdx+16]
    sbb rax, [p384_p+16]
    mov [rsp+16], rax
    mov rax, [rdx+24]
    sbb rax, [p384_p+24]
    mov [rsp+24], rax
    mov rax, [rdx+32]
    sbb rax, [p384_p+32]
    mov [rsp+32], rax
    mov rax, [rdx+40]
    sbb rax, [p384_p+40]
    mov [rsp+40], rax
    ; Use u when carry != 0 OR borrow == 0; otherwise keep s (already in out).
    ; NOTE: test clears CF, so branch on CF first.
    jc .have_borrow
.use_u:
    jmp .do_use_u
.have_borrow:
    test r8, r8
    jz .done                          ; borrow set and no carry: s < p, keep s
.do_use_u:
    mov rax, [rsp+0]
    mov [rdx+0], rax
    mov rax, [rsp+8]
    mov [rdx+8], rax
    mov rax, [rsp+16]
    mov [rdx+16], rax
    mov rax, [rsp+24]
    mov [rdx+24], rax
    mov rax, [rsp+32]
    mov [rdx+32], rax
    mov rax, [rsp+40]
    mov [rdx+40], rax
.done:
    add rsp, 48
    pop rbx
    ret

; ----------------------------------------------------------------------------
; p384_fe_sub(rdi = a, rsi = b, rdx = out): out = (a - b) mod p
; ----------------------------------------------------------------------------
p384_fe_sub:
    mov rax, [rdi+0]
    sub rax, [rsi+0]
    mov [rdx+0], rax
    mov rax, [rdi+8]
    sbb rax, [rsi+8]
    mov [rdx+8], rax
    mov rax, [rdi+16]
    sbb rax, [rsi+16]
    mov [rdx+16], rax
    mov rax, [rdi+24]
    sbb rax, [rsi+24]
    mov [rdx+24], rax
    mov rax, [rdi+32]
    sbb rax, [rsi+32]
    mov [rdx+32], rax
    mov rax, [rdi+40]
    sbb rax, [rsi+40]
    mov [rdx+40], rax
    jnc .done                         ; no borrow: already reduced
    ; borrow: add p back
    mov rax, [rdx+0]
    add rax, [p384_p+0]
    mov [rdx+0], rax
    mov rax, [rdx+8]
    adc rax, [p384_p+8]
    mov [rdx+8], rax
    mov rax, [rdx+16]
    adc rax, [p384_p+16]
    mov [rdx+16], rax
    mov rax, [rdx+24]
    adc rax, [p384_p+24]
    mov [rdx+24], rax
    mov rax, [rdx+32]
    adc rax, [p384_p+32]
    mov [rdx+32], rax
    mov rax, [rdx+40]
    adc rax, [p384_p+40]
    mov [rdx+40], rax
.done:
    ret

; ----------------------------------------------------------------------------
; p384_fe_mul(rdi = a, rsi = b, rdx = out): out = a*b*2^-384 mod p
; Montgomery multiplication (CIOS, 8-limb accumulator). out may alias a/b.
; ----------------------------------------------------------------------------
; Stack layout (128 bytes):
;   [rsp+0..63]   T[0..7]  running accumulator (8 limbs)
;   [rsp+64..111] U[0..5]  candidate T - p
p384_fe_mul:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 128
    mov r12, rdi                      ; a
    mov r13, rsi                      ; b
    mov r14, rdx                      ; out
    lea rbp, [p384_p]                 ; modulus base (RIP-relative)
    xor eax, eax
    mov [rsp+0], rax
    mov [rsp+8], rax
    mov [rsp+16], rax
    mov [rsp+24], rax
    mov [rsp+32], rax
    mov [rsp+40], rax
    mov [rsp+48], rax
    mov [rsp+56], rax
    xor ebx, ebx                      ; i = 0
.outer:
    mov r15, [r12+rbx*8]              ; a[i]
    ; ---- T += a[i] * b ----
    xor r8, r8                        ; carry
    xor ecx, ecx                      ; j = 0
.inner1:
    mov rax, r15
    mul qword [r13+rcx*8]
    add rax, [rsp+rcx*8]
    adc rdx, 0
    add rax, r8
    adc rdx, 0
    mov [rsp+rcx*8], rax
    mov r8, rdx
    inc rcx
    cmp rcx, 6
    jb .inner1
    ; propagate carry into T[6], T[7]
    mov rax, [rsp+48]
    add rax, r8
    mov [rsp+48], rax
    mov eax, 0
    adc eax, 0
    add [rsp+56], rax
    ; ---- m = T[0] * n0inv mod 2^64 ----
    mov rax, [rsp+0]
    mov rcx, 0x100000001
    mul rcx
    mov r15, rax                      ; m
    ; ---- T += m * p ----
    xor r8, r8
    xor ecx, ecx
.inner2:
    mov rax, r15
    mul qword [rbp+rcx*8]
    add rax, [rsp+rcx*8]
    adc rdx, 0
    add rax, r8
    adc rdx, 0
    mov [rsp+rcx*8], rax
    mov r8, rdx
    inc rcx
    cmp rcx, 6
    jb .inner2
    mov rax, [rsp+48]
    add rax, r8
    mov [rsp+48], rax
    mov eax, 0
    adc eax, 0
    add [rsp+56], rax
    ; ---- shift right by one limb ----
    mov rax, [rsp+8]
    mov [rsp+0], rax
    mov rax, [rsp+16]
    mov [rsp+8], rax
    mov rax, [rsp+24]
    mov [rsp+16], rax
    mov rax, [rsp+32]
    mov [rsp+24], rax
    mov rax, [rsp+40]
    mov [rsp+32], rax
    mov rax, [rsp+48]
    mov [rsp+40], rax
    mov rax, [rsp+56]
    mov [rsp+48], rax
    mov qword [rsp+56], 0
    inc rbx
    cmp rbx, 6
    jb .outer
    ; ---- conditional subtraction: result in T[0..6]; U = T[0..5] - p ----
    mov rax, [rsp+0]
    sub rax, [rbp+0]
    mov [rsp+64], rax
    mov rax, [rsp+8]
    sbb rax, [rbp+8]
    mov [rsp+72], rax
    mov rax, [rsp+16]
    sbb rax, [rbp+16]
    mov [rsp+80], rax
    mov rax, [rsp+24]
    sbb rax, [rbp+24]
    mov [rsp+88], rax
    mov rax, [rsp+32]
    sbb rax, [rbp+32]
    mov [rsp+96], rax
    mov rax, [rsp+40]
    sbb rax, [rbp+40]
    mov [rsp+104], rax
    ; CF = borrow from U = T[0..5] - p. Choose U if T[6] != 0 or borrow == 0.
    jc .have_borrow
    jmp .use_u
.have_borrow:
    mov rax, [rsp+48]                 ; T[6]
    test rax, rax
    jz .use_t
.use_u:
    mov rax, [rsp+64]
    mov [r14+0], rax
    mov rax, [rsp+72]
    mov [r14+8], rax
    mov rax, [rsp+80]
    mov [r14+16], rax
    mov rax, [rsp+88]
    mov [r14+24], rax
    mov rax, [rsp+96]
    mov [r14+32], rax
    mov rax, [rsp+104]
    mov [r14+40], rax
    jmp .done
.use_t:
    mov rax, [rsp+0]
    mov [r14+0], rax
    mov rax, [rsp+8]
    mov [r14+8], rax
    mov rax, [rsp+16]
    mov [r14+16], rax
    mov rax, [rsp+24]
    mov [r14+24], rax
    mov rax, [rsp+32]
    mov [r14+32], rax
    mov rax, [rsp+40]
    mov [r14+40], rax
.done:
    add rsp, 128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; p384_fe_sqr(rdi = a, rsi = out): out = a^2 (Montgomery)
; ----------------------------------------------------------------------------
p384_fe_sqr:
    mov rdx, rsi
    mov rsi, rdi
    jmp p384_fe_mul

; ----------------------------------------------------------------------------
; p384_fe_inv(rdi = a, rsi = out): out = a^(p-2) mod p (Montgomery domain)
; Square-and-multiply over the 384-bit exponent p-2 (MSB first).
; ----------------------------------------------------------------------------
; Stack layout (144 bytes):
;   [rsp+0..47]   base  = a (Montgomery)
;   [rsp+48..95]  result (Montgomery)
;   [rsp+96..143] scratch
p384_fe_inv:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 144
    mov r12, rsi                      ; save out pointer
    ; copy a -> base [rsp+0]
    mov rax, [rdi+0]
    mov [rsp+0], rax
    mov rax, [rdi+8]
    mov [rsp+8], rax
    mov rax, [rdi+16]
    mov [rsp+16], rax
    mov rax, [rdi+24]
    mov [rsp+24], rax
    mov rax, [rdi+32]
    mov [rsp+32], rax
    mov rax, [rdi+40]
    mov [rsp+40], rax
    ; result = ONE_MONT [rsp+48]
    lea rsi,[p384_one_m]
    mov rax, [rsi+0]
    mov [rsp+48], rax
    mov rax, [rsi+8]
    mov [rsp+56], rax
    mov rax, [rsi+16]
    mov [rsp+64], rax
    mov rax, [rsi+24]
    mov [rsp+72], rax
    mov rax, [rsi+32]
    mov [rsp+80], rax
    mov rax, [rsi+40]
    mov [rsp+88], rax
    mov rbx, 383                      ; bit index, MSB first
.bitloop:
    ; result = result^2
    lea rdi,[rsp+48]
    lea rsi,[rsp+48]
    lea rdx,[rsp+48]
    call p384_fe_mul
    ; test bit rbx of p-2
    mov rax, rbx
    shr rax, 6                        ; limb index
    mov rcx, rbx
    and rcx, 63                       ; bit within limb
    lea rsi,[p384_pm2]
    mov rax, [rsi+rax*8]
    bt rax, rcx
    jnc .nextbit
    ; result = result * base
    lea rdi,[rsp+48]
    lea rsi,[rsp+0]
    lea rdx,[rsp+48]
    call p384_fe_mul
.nextbit:
    dec rbx
    jns .bitloop
    ; copy result -> out
    mov rax, [rsp+48]
    mov [r12+0], rax
    mov rax, [rsp+56]
    mov [r12+8], rax
    mov rax, [rsp+64]
    mov [r12+16], rax
    mov rax, [rsp+72]
    mov [r12+24], rax
    mov rax, [rsp+80]
    mov [r12+32], rax
    mov rax, [rsp+88]
    mov [r12+40], rax
    add rsp, 144
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; p384_fe_tobytes(rdi = fe (Montgomery), rsi = out48 BE)
; Convert from Montgomery to raw and store big-endian 48 bytes.
; ----------------------------------------------------------------------------
p384_fe_tobytes:
    push rbx
    push r12
    sub rsp, 112                      ; [rsp+0..47] raw; [rsp+48..95] one(6 limbs)
    mov r12, rsi                      ; out
    ; one = 1 (raw, 6 limbs)
    mov qword [rsp+48], 1
    mov qword [rsp+56], 0
    mov qword [rsp+64], 0
    mov qword [rsp+72], 0
    mov qword [rsp+80], 0
    mov qword [rsp+88], 0
    ; raw = fe_mul(a, one)
    lea rdx,[rsp+0]
    lea rsi,[rsp+48]
    call p384_fe_mul                  ; rdi already = a
    ; store 6 limbs LE -> 48 bytes BE
    mov rax, [rsp+40]                 ; limb5 (MSW)
    bswap rax
    mov [r12+0], rax
    mov rax, [rsp+32]                 ; limb4
    bswap rax
    mov [r12+8], rax
    mov rax, [rsp+24]                 ; limb3
    bswap rax
    mov [r12+16], rax
    mov rax, [rsp+16]                 ; limb2
    bswap rax
    mov [r12+24], rax
    mov rax, [rsp+8]                  ; limb1
    bswap rax
    mov [r12+32], rax
    mov rax, [rsp+0]                  ; limb0 (LSW)
    bswap rax
    mov [r12+40], rax
    add rsp, 112
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; p384_fe_frombytes(rdi = in48 BE, rsi = out (Montgomery))
; Load 48 big-endian bytes into limbs and convert to Montgomery form.
; ----------------------------------------------------------------------------
p384_fe_frombytes:
    push rbx
    push r12
    sub rsp, 56                       ; [rsp+0..47] raw limbs
    mov r12, rsi                      ; out
    ; load BE bytes -> LE limbs
    mov rax, [rdi+0]
    bswap rax
    mov [rsp+40], rax                 ; limb5
    mov rax, [rdi+8]
    bswap rax
    mov [rsp+32], rax                 ; limb4
    mov rax, [rdi+16]
    bswap rax
    mov [rsp+24], rax                 ; limb3
    mov rax, [rdi+24]
    bswap rax
    mov [rsp+16], rax                 ; limb2
    mov rax, [rdi+32]
    bswap rax
    mov [rsp+8], rax                  ; limb1
    mov rax, [rdi+40]
    bswap rax
    mov [rsp+0], rax                  ; limb0
    ; out = fe_mul(raw, R2)
    lea rdi,[rsp+0]
    lea rsi,[p384_r2]
    mov rdx,r12
    call p384_fe_mul
    add rsp, 56
    pop r12
    pop rbx
    ret


; ============================================================================
; Jacobian point arithmetic. A point is 144 bytes: X[48] Y[48] Z[48], each a
; Montgomery field element. Z == 0 encodes the point at infinity.
; ============================================================================

; ----------------------------------------------------------------------------
; p384_pt_double(rdi = P, rsi = R): R = 2*P  (dbl-2001-b, a = -3)
; R may alias P.
; ----------------------------------------------------------------------------
; Stack layout (480 bytes):
;   [rsp+0]    delta   [rsp+48]  gamma   [rsp+96]  beta
;   [rsp+144]  alpha   [rsp+192] t4      [rsp+240] t5
;   [rsp+288]  X3      [rsp+336] Y3      [rsp+384] Z3
;   [rsp+432]  t6 (4*beta)
p384_pt_double:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 480
    mov r12, rdi                      ; P
    mov r13, rsi                      ; R
    ; delta = Z^2
    lea rdi,[r12+96]
    lea rsi,[rsp+0]
    call p384_fe_sqr
    ; gamma = Y^2
    lea rdi,[r12+48]
    lea rsi,[rsp+48]
    call p384_fe_sqr
    ; beta = X * gamma
    lea rdi,[r12+0]
    lea rsi,[rsp+48]
    lea rdx,[rsp+96]
    call p384_fe_mul
    ; t4 = X - delta ; t5 = X + delta ; alpha = t4*t5
    lea rdi,[r12+0]
    lea rsi,[rsp+0]
    lea rdx,[rsp+192]
    call p384_fe_sub
    lea rdi,[r12+0]
    lea rsi,[rsp+0]
    lea rdx,[rsp+240]
    call p384_fe_add
    lea rdi,[rsp+192]
    lea rsi,[rsp+240]
    lea rdx,[rsp+144]
    call p384_fe_mul
    ; alpha = 3*alpha
    lea rdi,[rsp+144]
    lea rsi,[rsp+144]
    lea rdx,[rsp+192]
    call p384_fe_add
    lea rdi,[rsp+192]
    lea rsi,[rsp+144]
    lea rdx,[rsp+144]
    call p384_fe_add
    ; t4 = alpha^2
    lea rdi,[rsp+144]
    lea rsi,[rsp+192]
    call p384_fe_sqr
    ; t5 = 2*beta ; t6 = 4*beta ; t5 = 8*beta
    lea rdi,[rsp+96]
    lea rsi,[rsp+96]
    lea rdx,[rsp+240]
    call p384_fe_add
    lea rdi,[rsp+240]
    lea rsi,[rsp+240]
    lea rdx,[rsp+432]
    call p384_fe_add
    lea rdi,[rsp+432]
    lea rsi,[rsp+432]
    lea rdx,[rsp+240]
    call p384_fe_add
    ; X3 = alpha^2 - 8*beta
    lea rdi,[rsp+192]
    lea rsi,[rsp+240]
    lea rdx,[rsp+288]
    call p384_fe_sub
    ; Z3 = (Y+Z)^2 - gamma - delta
    lea rdi,[r12+48]
    lea rsi,[r12+96]
    lea rdx,[rsp+192]
    call p384_fe_add
    lea rdi,[rsp+192]
    lea rsi,[rsp+192]
    call p384_fe_sqr
    lea rdi,[rsp+192]
    lea rsi,[rsp+48]
    lea rdx,[rsp+192]
    call p384_fe_sub
    lea rdi,[rsp+192]
    lea rsi,[rsp+0]
    lea rdx,[rsp+384]
    call p384_fe_sub
    ; Y3 = alpha*(4*beta - X3) - 8*gamma^2
    lea rdi,[rsp+432]
    lea rsi,[rsp+288]
    lea rdx,[rsp+192]
    call p384_fe_sub
    lea rdi,[rsp+144]
    lea rsi,[rsp+192]
    lea rdx,[rsp+192]
    call p384_fe_mul
    lea rdi,[rsp+48]
    lea rsi,[rsp+240]
    call p384_fe_sqr                  ; t5 = gamma^2
    lea rdi,[rsp+240]
    lea rsi,[rsp+240]
    lea rdx,[rsp+240]
    call p384_fe_add
    lea rdi,[rsp+240]
    lea rsi,[rsp+240]
    lea rdx,[rsp+240]
    call p384_fe_add
    lea rdi,[rsp+240]
    lea rsi,[rsp+240]
    lea rdx,[rsp+240]
    call p384_fe_add
    lea rdi,[rsp+192]
    lea rsi,[rsp+240]
    lea rdx,[rsp+336]
    call p384_fe_sub
    ; copy X3, Y3, Z3 -> R
    lea rsi,[rsp+288]
    mov rdi,r13
    mov ecx,48
    rep movsb
    lea rsi,[rsp+336]
    mov rdi,r13
    add rdi,48
    mov ecx,48
    rep movsb
    lea rsi,[rsp+384]
    mov rdi,r13
    add rdi,96
    mov ecx,48
    rep movsb
    add rsp, 480
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; p384_pt_add(rdi = P1, rsi = P2, rdx = R): R = P1 + P2  (add-2007-bl)
; Handles P1 == P2 (falls back to doubling) and P1 == -P2 (infinity).
; R may alias P1 or P2.
; ----------------------------------------------------------------------------
; Stack layout (768 bytes):
;   [rsp+0]   Z1Z1   [rsp+48]  Z2Z2   [rsp+96]  U1   [rsp+144] U2
;   [rsp+192] S1     [rsp+240] S2     [rsp+288] H    [rsp+336] I
;   [rsp+384] J      [rsp+432] r      [rsp+480] V    [rsp+528] X3
;   [rsp+576] Y3     [rsp+624] Z3     [rsp+672] tmp  [rsp+720] tmp2
p384_pt_add:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 768
    mov r12, rdi                      ; P1
    mov r13, rsi                      ; P2
    mov r14, rdx                      ; R
    ; Z1Z1 = Z1^2
    lea rdi,[r12+96]
    lea rsi,[rsp+0]
    call p384_fe_sqr
    ; Z2Z2 = Z2^2
    lea rdi,[r13+96]
    lea rsi,[rsp+48]
    call p384_fe_sqr
    ; U1 = X1 * Z2Z2
    lea rdi,[r12+0]
    lea rsi,[rsp+48]
    lea rdx,[rsp+96]
    call p384_fe_mul
    ; U2 = X2 * Z1Z1
    lea rdi,[r13+0]
    lea rsi,[rsp+0]
    lea rdx,[rsp+144]
    call p384_fe_mul
    ; S1 = Y1 * Z2 * Z2Z2
    lea rdi,[r12+48]
    lea rsi,[r13+96]
    lea rdx,[rsp+672]
    call p384_fe_mul
    lea rdi,[rsp+672]
    lea rsi,[rsp+48]
    lea rdx,[rsp+192]
    call p384_fe_mul
    ; S2 = Y2 * Z1 * Z1Z1
    lea rdi,[r13+48]
    lea rsi,[r12+96]
    lea rdx,[rsp+672]
    call p384_fe_mul
    lea rdi,[rsp+672]
    lea rsi,[rsp+0]
    lea rdx,[rsp+240]
    call p384_fe_mul
    ; H = U2 - U1
    lea rdi,[rsp+144]
    lea rsi,[rsp+96]
    lea rdx,[rsp+288]
    call p384_fe_sub
    ; check H == 0
    mov rax, [rsp+288]
    or rax, [rsp+296]
    or rax, [rsp+304]
    or rax, [rsp+312]
    or rax, [rsp+320]
    or rax, [rsp+328]
    jz .h_zero
    ; I = (2H)^2
    lea rdi,[rsp+288]
    lea rsi,[rsp+288]
    lea rdx,[rsp+672]
    call p384_fe_add
    lea rdi,[rsp+672]
    lea rsi,[rsp+336]
    call p384_fe_sqr
    ; J = H * I
    lea rdi,[rsp+288]
    lea rsi,[rsp+336]
    lea rdx,[rsp+384]
    call p384_fe_mul
    ; r = 2*(S2 - S1)
    lea rdi,[rsp+240]
    lea rsi,[rsp+192]
    lea rdx,[rsp+432]
    call p384_fe_sub
    lea rdi,[rsp+432]
    lea rsi,[rsp+432]
    lea rdx,[rsp+432]
    call p384_fe_add
    ; V = U1 * I
    lea rdi,[rsp+96]
    lea rsi,[rsp+336]
    lea rdx,[rsp+480]
    call p384_fe_mul
    ; X3 = r^2 - J - 2V
    lea rdi,[rsp+432]
    lea rsi,[rsp+528]
    call p384_fe_sqr
    lea rdi,[rsp+528]
    lea rsi,[rsp+384]
    lea rdx,[rsp+528]
    call p384_fe_sub
    lea rdi,[rsp+480]
    lea rsi,[rsp+480]
    lea rdx,[rsp+672]
    call p384_fe_add
    lea rdi,[rsp+528]
    lea rsi,[rsp+672]
    lea rdx,[rsp+528]
    call p384_fe_sub
    ; Y3 = r*(V - X3) - 2*S1*J
    lea rdi,[rsp+480]
    lea rsi,[rsp+528]
    lea rdx,[rsp+672]
    call p384_fe_sub
    lea rdi,[rsp+432]
    lea rsi,[rsp+672]
    lea rdx,[rsp+672]
    call p384_fe_mul
    lea rdi,[rsp+192]
    lea rsi,[rsp+384]
    lea rdx,[rsp+720]
    call p384_fe_mul
    lea rdi,[rsp+720]
    lea rsi,[rsp+720]
    lea rdx,[rsp+720]
    call p384_fe_add
    lea rdi,[rsp+672]
    lea rsi,[rsp+720]
    lea rdx,[rsp+576]
    call p384_fe_sub
    ; Z3 = ((Z1+Z2)^2 - Z1Z1 - Z2Z2) * H
    lea rdi,[r12+96]
    lea rsi,[r13+96]
    lea rdx,[rsp+624]
    call p384_fe_add
    lea rdi,[rsp+624]
    lea rsi,[rsp+624]
    call p384_fe_sqr
    lea rdi,[rsp+624]
    lea rsi,[rsp+0]
    lea rdx,[rsp+624]
    call p384_fe_sub
    lea rdi,[rsp+624]
    lea rsi,[rsp+48]
    lea rdx,[rsp+624]
    call p384_fe_sub
    lea rdi,[rsp+624]
    lea rsi,[rsp+288]
    lea rdx,[rsp+624]
    call p384_fe_mul
    ; copy X3, Y3, Z3 -> R
    lea rsi,[rsp+528]
    mov rdi,r14
    mov ecx,48
    rep movsb
    lea rsi,[rsp+576]
    mov rdi,r14
    add rdi,48
    mov ecx,48
    rep movsb
    lea rsi,[rsp+624]
    mov rdi,r14
    add rdi,96
    mov ecx,48
    rep movsb
    jmp .done
.h_zero:
    ; H == 0: either P1 == P2 (r == 0 -> double) or P1 == -P2 (infinity)
    lea rdi,[rsp+240]
    lea rsi,[rsp+192]
    lea rdx,[rsp+432]
    call p384_fe_sub
    mov rax, [rsp+432]
    or rax, [rsp+440]
    or rax, [rsp+448]
    or rax, [rsp+456]
    or rax, [rsp+464]
    or rax, [rsp+472]
    jnz .infinity
    ; P1 == P2 -> double P1
    mov rdi, r12
    mov rsi, r14
    call p384_pt_double
    jmp .done
.infinity:
    ; R = infinity (Z = 0)
    mov rdi, r14
    xor eax, eax
    mov ecx, 144/8
    rep stosq
.done:
    add rsp, 768
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; p384_scalarmul(rdi = scalar48 BE, rsi = point97 (0x04||x||y), rdx = out96)
; out = scalar * point in affine form (x||y, 48-byte BE each).
; Uses double-and-add over the scalar's bits (MSB first), starting from P.
; ----------------------------------------------------------------------------
; Stack layout (592 bytes):
;   [rsp+0]    scalar limbs (6, LE)
;   [rsp+48]   P (Jacobian, 144)
;   [rsp+192]  R (Jacobian, 144)
;   [rsp+336]  zi   [rsp+384] zi2   [rsp+432] zi3
;   [rsp+480]  xa   [rsp+528] ya
p384_scalarmul:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 592
    mov r12, rdi                      ; scalar
    mov r13, rsi                      ; point97
    mov r14, rdx                      ; out96
    ; ---- load scalar BE -> 6 limbs LE ----
    mov rax, [r12+40]
    bswap rax
    mov [rsp+0], rax
    mov rax, [r12+32]
    bswap rax
    mov [rsp+8], rax
    mov rax, [r12+24]
    bswap rax
    mov [rsp+16], rax
    mov rax, [r12+16]
    bswap rax
    mov [rsp+24], rax
    mov rax, [r12+8]
    bswap rax
    mov [rsp+32], rax
    mov rax, [r12+0]
    bswap rax
    mov [rsp+40], rax
    ; ---- P = (x, y, 1) in Montgomery Jacobian ----
    lea rdi,[r13+1]
    lea rsi,[rsp+48]
    call p384_fe_frombytes
    lea rdi,[r13+49]
    lea rsi,[rsp+96]
    call p384_fe_frombytes
    lea rsi,[p384_one_m]
    lea rdi,[rsp+144]
    mov ecx,48
    rep movsb
    ; ---- find MSB of scalar ----
    mov rbx, 383
.findmsb:
    mov rax, rbx
    shr rax, 6
    mov rcx, rbx
    and rcx, 63
    mov rdx, [rsp+rax*8]
    bt rdx, rcx
    jc .foundmsb
    dec rbx
    jns .findmsb
    ; scalar == 0: output zeros
    mov rdi, r14
    xor eax, eax
    mov ecx, 96/8
    rep stosq
    jmp .done
.foundmsb:
    ; R = P (copy 144 bytes)
    lea rsi,[rsp+48]
    lea rdi,[rsp+192]
    mov ecx,144
    rep movsb
    dec rbx
    js .convert                       ; only bit 0 was set
.bitloop:
    ; R = 2R
    lea rdi,[rsp+192]
    lea rsi,[rsp+192]
    call p384_pt_double
    ; test bit rbx
    mov rax, rbx
    shr rax, 6
    mov rcx, rbx
    and rcx, 63
    mov rdx, [rsp+rax*8]
    bt rdx, rcx
    jnc .nobit
    ; R = R + P
    lea rdi,[rsp+192]
    lea rsi,[rsp+48]
    lea rdx,[rsp+192]
    call p384_pt_add
.nobit:
    dec rbx
    jns .bitloop
.convert:
    ; zi = 1/Z
    lea rdi,[rsp+192+96]
    lea rsi,[rsp+336]
    call p384_fe_inv
    ; zi2 = zi^2 ; zi3 = zi2*zi
    lea rdi,[rsp+336]
    lea rsi,[rsp+384]
    call p384_fe_sqr
    lea rdi,[rsp+384]
    lea rsi,[rsp+336]
    lea rdx,[rsp+432]
    call p384_fe_mul
    ; xa = X * zi2 ; ya = Y * zi3
    lea rdi,[rsp+192]
    lea rsi,[rsp+384]
    lea rdx,[rsp+480]
    call p384_fe_mul
    lea rdi,[rsp+192+48]
    lea rsi,[rsp+432]
    lea rdx,[rsp+528]
    call p384_fe_mul
    ; tobytes
    lea rdi,[rsp+480]
    mov rsi,r14
    call p384_fe_tobytes
    lea rdi,[rsp+528]
    lea rsi,[r14+48]
    call p384_fe_tobytes
.done:
    add rsp, 592
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; p384_keygen(rdi = priv48 BE, rsi = out96): out = priv * G (affine x||y)
; ----------------------------------------------------------------------------
p384_keygen:
    mov rdx, rsi
    lea rsi, [p384_g97]
    jmp p384_scalarmul

; ----------------------------------------------------------------------------
; p384_ecdh(rdi = priv48 BE, rsi = peer97, rdx = out48): shared secret x
; ----------------------------------------------------------------------------
p384_ecdh:
    push r12
    sub rsp, 96
    mov r12, rdx                      ; out48
    lea rdx, [rsp+0]                  ; tmp x||y
    call p384_scalarmul
    ; copy x (first 48 bytes) to out
    lea rsi,[rsp+0]
    mov rdi,r12
    mov ecx,48
    rep movsb
    add rsp, 96
    pop r12
    ret

%endif ; CRYPTO_P384

