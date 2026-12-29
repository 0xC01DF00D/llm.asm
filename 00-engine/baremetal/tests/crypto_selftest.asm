; ============================================================================
; tests/crypto_selftest.asm - loadable module image for tests/test_crypto.py
; ============================================================================
; Flat binary containing the Phase-1 QUIC/TLS crypto modules plus a symbol
; table at the end. The Python harness maps it into a Unicorn x86-64 VM,
; calls each entry point directly (sentinel return address on the stack),
; and compares results against Python/HMAC/hashlib/RFC oracle values.
; The trailing bytes are mutable scratch: sha256.inc's state (mirrors what
; bmload.asm defines in its bss) - the harness maps the image RW.
; ============================================================================
bits 64
default rel
org 0

%include "load/sha256_data.inc"
%include "load/sha256.inc"
%include "net/crypto_hkdf.inc"
%include "net/crypto_aesgcm_data.inc"
%include "net/crypto_aesgcm.inc"
%include "net/crypto_p384_data.inc"
%include "net/crypto_p384.inc"
%include "net/crypto_x25519_data.inc"
%include "net/crypto_x25519.inc"

align 16, db 0
sha256_use_ni: times 1 db 0
align 16, db 0
sha256_pad: times 128 db 0
align 16, db 0
crypto_selftest_scratch: times 65536 db 0

align 16, db 0
CRYPTO_SYMTAB_MAGIC equ 0x5359544142435250      ; 'PRTCBATS'-ish unique tag
crypto_symtab:
    dq CRYPTO_SYMTAB_MAGIC
    dq sha256_detect, sha256_init, sha256_blocks, sha256_final
    dq hmac_sha256, hkdf_extract, hkdf_expand, hkdf_expand_label
    dq aesgcm_detect, aesgcm_init, aesgcm_encrypt, aesgcm_decrypt, agc_ecb_block
    dq x25519_base, x25519_shared, fe_mul, fe_invert, fe_tobytes
    dq fe_add, fe_sub, fe_frombytes, fe_cswap, fe_reduce_at
    dq agc_ghash_block, agc_ghash_data, agc_ghash_len
crypto_symtab_end:
