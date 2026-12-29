; net/crypto_x25519_data.inc - X25519 (RFC 7748) constants.
; x25519_p16: 16 * (2^255 - 19) in radix-2^51 limbs, the subtraction bias.
; x25519_a24: 121665 ((A-2)/4 on Curve25519) as a field element.
; x25519_base_u: the u = 9 basepoint, little-endian 32 bytes.
align 16, db 0
x25519_p16:
    dq 0x7ffffffffffed0, 0x7ffffffffffff0, 0x7ffffffffffff0, 0x7ffffffffffff0, 0x7ffffffffffff0
align 16, db 0
x25519_a24:
    dq 121665, 0, 0, 0, 0
align 16, db 0
x25519_base_u:
    db 9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
