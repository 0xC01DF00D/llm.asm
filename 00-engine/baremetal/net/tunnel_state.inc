; ============================================================================
; net/tunnel_state.inc - bare-metal Cloudflare tunnel connector state
; ============================================================================
; Included from state.inc (absolute / BSS area after the image).
; Needs TBM_NCONN from net/tunnel_bm.inc (defined before state.inc is
; included) and QUIC_CTX_size / TLS13_CTX_size from net/quic.inc.

reserve_align 64
tbm_quic:       resb TBM_NCONN * QUIC_CTX_size
tbm_tls:        resb TBM_NCONN * TLS13_CTX_size
reserve_align 64
tbm_state:      resb TBM_NCONN          ; per-connection state (TBM_S_*)
tbm_ready:      resb 1                  ; contexts initialised
tbm_disabled:   resb 1                  ; 1 = /tun down (connector stopped)
tbm_busy:       resb 1                  ; proxy in progress (drop rx)
tbm_cap_on:     resb 1                  ; capture mode for tcp_send
reserve_align 8
tbm_ping_ms:    resd TBM_NCONN          ; last keepalive timestamp
tbm_rx_ms:      resd TBM_NCONN          ; last UDP datagram from the edge
tbm_cap_len:    resd 1                  ; captured HTTP response length
tbm_out:        resb 2048               ; outgoing packet buffer
tbm_fin:        resb 512                ; tls13_build_fin_crypto output
tbm_boot:       resb 64                 ; capnp bootstrap message (48 bytes)
tbm_call:       resb 1024               ; capnp registerConnection call
tbm_creds:      resb 296                ; TUNNEL_CREDS
tbm_rng:        resb 64                 ; 56 random bytes (+ padding)
tbm_opts:       resb 64                 ; QUIC_OPTS
tbm_req:        resb 16384              ; synthesised HTTP request
tbm_resp:       resb 32768              ; captured HTTP response
tbm_capmsg:     resb 256                ; ConnectResponse message buffer
tbm_tcb:        resb 64                 ; fake TCB for http_try_handle
tbm_reqlen:     resd 1
tbm_wptr:       resq 1
tbm_rs_status:  resd 1
tbm_rs_ctype:   resq 1
tbm_rs_ctlen:   resd 1
tbm_rs_body:    resq 1
tbm_rs_blen:    resd 1
