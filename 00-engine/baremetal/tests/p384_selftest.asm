; ============================================================================
; tests/p384_selftest.asm - loadable module image for tests/test_p384.py
; ============================================================================
; Flat binary containing the P-384 (secp384r1) ECDH module plus a symbol
; table at the end. The Python harness maps it into a Unicorn x86-64 VM,
; calls each entry point, and compares against a pure-Python P-384 oracle.
; ============================================================================
bits 64
default rel
org 0

%include "net/crypto_p384_data.inc"
%include "net/crypto_p384.inc"

align 16, db 0
P384_SYMTAB_MAGIC equ 0x5359544142435250
p384_symtab:
    dq P384_SYMTAB_MAGIC
    dq p384_fe_add, p384_fe_sub, p384_fe_mul, p384_fe_sqr, p384_fe_inv
    dq p384_fe_tobytes, p384_fe_frombytes
    dq p384_pt_double, p384_pt_add, p384_scalarmul
    dq p384_keygen, p384_ecdh
p384_symtab_end:
