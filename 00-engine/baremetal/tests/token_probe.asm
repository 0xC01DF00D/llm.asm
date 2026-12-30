; ============================================================================
; tests/token_probe.asm - loadable module image for tests/test_token.py
; ============================================================================
bits 64
default rel
org 0
%include "net/tunnel_token.inc"
token_symtab:
    dq 0x5359544142435250
    dq tunnel_b64_decode, tunnel_token_parse, tunnel_json_str, tunnel_uuid_parse
token_symtab_end:
