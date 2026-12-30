; ============================================================================
; tests/tunnel_probe.asm - loadable module image for tests/test_tunnel.py
; ============================================================================
; Flat binary with the QUIC v1 + TLS 1.3 + P-384 modules and a symbol table
; at the end. The Python harness maps it into a Unicorn x86-64 VM and drives
; the Cloudflare tunnel (argotunnel) handshake and capnp registration flow.
; ============================================================================
bits 64
default rel
org 0
%include "load/sha256_data.inc"
%include "load/sha256.inc"
%include "net/crypto_hkdf.inc"
%include "net/crypto_aesgcm_data.inc"
%include "net/crypto_aesgcm.inc"
%include "net/crypto_x25519_data.inc"
%include "net/crypto_x25519.inc"
%include "net/crypto_p384_data.inc"
%include "net/crypto_p384.inc"
%include "net/tls13_client.inc"
%include "net/quic.inc"
align 16, db 0
sha256_use_ni: times 1 db 0
align 16, db 0
sha256_pad: times 128 db 0
tunnel_symtab:
    dq 0x5359544142435250
    dq quic_init, quic_build_initial, quic_process_packet, quic_build_handshake
    dq quic_build_1rtt, quic_capnp_register_call, quic_append_crypto_tx
    dq tls13_build_fin_crypto, quic_off, tls13_off
    dq p384_keygen, p384_ecdh
    dq tunnel_token_parse, tunnel_b64_decode
    dq quic_build_connect_response, quic_service_data_stream
    dq quic_service_edge_rpc, quic_off2, quic_capnp_unregister_call
    dq quic_connect_request_size, quic_build_connect_response_meta
tunnel_symtab_end:
