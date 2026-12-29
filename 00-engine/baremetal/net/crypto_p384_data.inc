; ============================================================================
; net/crypto_p384_data.inc - NIST P-384 (secp384r1) constants
; ============================================================================
; Curve: y^2 = x^3 - 3x + b over GF(p), p = 2^384 - 2^128 - 2^96 + 2^32 - 1
; Field elements are 6 x 64-bit little-endian limbs (48 bytes), stored
; in Montgomery form (value * 2^384 mod p).
;
; Montgomery parameters:
;   R        = 2^384
;   n0inv    = -p^-1 mod 2^64 = 0x100000001 (2^32 + 1)
;   ONE_MONT = R mod p = 2^128 + 2^96 - 2^32 + 1
;   R2       = R^2 mod p (for conversion into Montgomery form)
; ============================================================================

%ifndef CRYPTO_P384_DATA
%define CRYPTO_P384_DATA

; p = 2^384 - 2^128 - 2^96 + 2^32 - 1
p384_p:
    dq 0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff

; D = 2^384 mod p = 2^128 + 2^96 - 2^32 + 1 (3 limbs suffice for add-carry path)
p384_d:
    dq 0xffffffff00000001, 0x00000000ffffffff, 0x0000000000000001

; ONE in Montgomery form (= R mod p)
p384_one_m:
    dq 0xffffffff00000001, 0x00000000ffffffff, 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000

; R^2 mod p (convert raw -> Montgomery: fe_mul(raw, R2))
p384_r2:
    dq 0xfffffffe00000001, 0x0000000200000000, 0xfffffffe00000000, 0x0000000200000000, 0x0000000000000001, 0x0000000000000000

; curve constant b * R mod p
p384_b_m:
    dq 0x081188719d412dcc, 0xf729add87a4c32ec, 0x77f2209b1920022e, 0xe3374bee94938ae2, 0xb62b21f41f022094, 0xcd08114b604fbff9

; generator Gx * R mod p, Gy * R mod p
p384_gx_m:
    dq 0x3dd0756649c0b528, 0x20e378e2a0d6ce38, 0x879c3afc541b4d6e, 0x6454868459a30eff, 0x812ff723614ede2b, 0x4d3aadc2299e1513
p384_gy_m:
    dq 0x23043dad4b03a4fe, 0xa1bfa8bf7bb4a9ac, 0x8bade7562e83b050, 0xc6c3521968f4ffd9, 0xdd8002263969a840, 0x2b78abc25a15c5e9

; generator (raw, big-endian bytes) for reference / tests
p384_gx_raw:
    dq 0x3a545e3872760ab7, 0x5502f25dbf55296c, 0x59f741e082542a38, 0x6e1d3b628ba79b98, 0x8eb1c71ef320ad74, 0xaa87ca22be8b0537
p384_gy_raw:
    dq 0x7a431d7c90ea0e5f, 0x0a60b1ce1d7e819d, 0xe9da3113b5f0b8c0, 0xf8f41dbd289a147c, 0x5d9e98bf9292dc29, 0x3617de4a96262c6f

; order n
p384_n:
    dq 0xecec196accc52973, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff

; p - 2 (exponent for Fermat inversion), 6 limbs little-endian
p384_pm2:
    dq 0x00000000fffffffd, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff


; uncompressed generator point: 0x04 || Gx(48 BE) || Gy(48 BE)  (97 bytes)
p384_g97:
    db 0x04,0xaa,0x87,0xca,0x22,0xbe,0x8b,0x05,0x37,0x8e,0xb1,0xc7,0x1e,0xf3,0x20,0xad
    db 0x74,0x6e,0x1d,0x3b,0x62,0x8b,0xa7,0x9b,0x98,0x59,0xf7,0x41,0xe0,0x82,0x54,0x2a
    db 0x38,0x55,0x02,0xf2,0x5d,0xbf,0x55,0x29,0x6c,0x3a,0x54,0x5e,0x38,0x72,0x76,0x0a
    db 0xb7,0x36,0x17,0xde,0x4a,0x96,0x26,0x2c,0x6f,0x5d,0x9e,0x98,0xbf,0x92,0x92,0xdc
    db 0x29,0xf8,0xf4,0x1d,0xbd,0x28,0x9a,0x14,0x7c,0xe9,0xda,0x31,0x13,0xb5,0xf0,0xb8
    db 0xc0,0x0a,0x60,0xb1,0xce,0x1d,0x7e,0x81,0x9d,0x7a,0x43,0x1d,0x7c,0x90,0xea,0x0e
    db 0x5f

%endif ; CRYPTO_P384_DATA
