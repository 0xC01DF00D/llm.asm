; ============================================================================
; tests/tunnel_bm_probe.asm - loadable image for tests/test_tunnel_bm.py
; ============================================================================
; net/quic.inc + net/tunnel_bm.inc with stubbed UDP / HTTP handler so the
; bare-metal tunnel state machine can be driven under Unicorn.
; ============================================================================
bits 64
default rel
org 0
%include "load/sha256_data.inc"
%include "load/sha256.inc"
align 16, db 0
sha256_use_ni: times 1 db 0
align 16, db 0
sha256_pad: times 128 db 0
%include "net/crypto_hkdf.inc"
%include "net/crypto_aesgcm_data.inc"
%include "net/crypto_aesgcm.inc"
%include "net/crypto_x25519_data.inc"
%include "net/crypto_x25519.inc"
%include "net/crypto_p384_data.inc"
%include "net/crypto_p384.inc"
%include "net/tls13_client.inc"
%include "net/quic.inc"
%include "net/tunnel_bm.inc"

; ---------------------------------------------------------------------------
; stubs
; ---------------------------------------------------------------------------
net_up: db 1
net_ip: dd 0x7f000001

; net_udp_send(edi=dst_ip, esi=src_port, edx=dst_port, rcx=payload, r8d=len, r9)
; appends to a 16-slot tx queue (idx@0, len@8, data@16)
%define TXQ_SLOTS   16
%define TXQ_STRIDE  2064
net_udp_send:
    push rbx
    push r12
    push r13
    mov r12,rcx
    mov r13d,r8d
    mov rax,[txq_w]
    inc qword [txq_w]
    and eax,TXQ_SLOTS-1
    imul eax,TXQ_STRIDE
    lea rbx,[txq_buf]
    add rbx,rax
    mov eax,esi
    sub eax,TBM_PORT_BASE
    mov [rbx],rax
    mov [rbx+8],r13
    lea rdi,[rbx+16]
    mov rsi,r12
    mov ecx,r13d
    rep movsb
    mov eax,1
    pop r13
    pop r12
    pop rbx
    ret

net_now_ms:
    mov rax,[fake_ms]
    ret

; net_fmt_ip(rdi=dst, esi=ip) -> rax = end ptr  (stub: "10.0.0.2")
net_fmt_ip:
    mov dword [rdi],0x302e3031
    mov dword [rdi+4],0x322e302e
    lea rax,[rdi+8]
    ret

; http_try_handle(rdi=fake tcb) - canned response through tbm_capture_send
http_try_handle:
    mov eax,[rdi+24]
    mov [probe_req_len],eax
    lea rsi,[probe_resp]
    mov edx,probe_resp_len
    xor edi,edi
    jmp tbm_capture_send

align 16
%imacro reserve_align 1
    resb (-($-$$)) & (%1-1)
%endmacro
reserve_align 64
%include "net/tunnel_state.inc"

align 8
txq_w:    dq 0
txq_buf:  times 16*2064 db 0
fake_ms:  dq 0
probe_req_len: dd 0
probe_resp:
    db "HTTP/1.1 200 OK",13,10
    db "Content-Type: application/json",13,10
    db "Connection: close",13,10
    db "Content-Length: 11",13,10,13,10
    db '{"ok":true}'
probe_resp_len equ $ - probe_resp

align 8
tbm_symtab:
    dq 0x5359544142435250
    dq tunnel_bm_poll, tunnel_bm_udp_rx, tbm_state, tbm_ready, tbm_busy
    dq tbm_cap_on, tbm_quic, tbm_tls, tbm_opts, txq_w, txq_buf
    dq fake_ms, tbm_req, tbm_reqlen, tbm_cap_len, tbm_resp, probe_req_len
tbm_symtab_end:
