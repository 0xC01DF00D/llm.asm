; ============================================================================
; net/tunnel_bm.inc - bare-metal Cloudflare tunnel connector glue
; ============================================================================
; Drives TBM_NCONN (4) QUIC/TLS connections (connIndex 0..3) through
; net/quic.inc over the loader's UDP stack (net_udp_send / net_udp_rx) and
; proxies tunneled HTTP requests into the local OpenAI-compatible server
; (net/http_openai.inc) by capturing its TCP output (tcp_send / close).
;
;   tunnel_bm_poll()      state machine tick (call from the idle loops)
;   tunnel_bm_udp_rx()    called from net_udp_rx for our QUIC ports
; ============================================================================
%ifndef TUNNEL_BM_INC
%define TUNNEL_BM_INC 1

%include "net/tunnel_defs.inc"

; per-connection states
%define TBM_S_IDLE      0
%define TBM_S_INITIAL   1
%define TBM_S_TLS       2
%define TBM_S_FIN       3
%define TBM_S_BOOT      4
%define TBM_S_REG       5
%define TBM_S_SERVE     6

%ifndef TBM_TOKEN_STR
%define TBM_TOKEN_STR "eyJhIjoiZjZiZTI1YmIyNDNkZDQ2Y2VmNTFkZTUwZWE4NDQ3NGMiLCJ0IjoiODNlNzU1NzItMjFlNy00YWU5LTkxYWItY2I2M2ZhZDM4MGQ1IiwicyI6Ik9URTRPREUxTldRdFpXTTNPUzAwTVRnMkxXSTJOREV0TUdWaU5qSmtZakZrWlRrMiJ9"
%endif

tbm_token_str:  db TBM_TOKEN_STR,0
tbm_sni_str:    db "quic.cftunnel.com",0
tbm_alpn_str:   db "argotunnel",0
tbm_k_method:   db "HttpMethod",0
tbm_k_host:     db "HttpHost",0
tbm_k_ctype:    db "HttpHeader:Content-Type",0
tbm_k_auth:     db "HttpHeader:Authorization",0
tbm_ct_json:    db "application/json"
tbm_ct_hdr:     db "Content-Type: "
tbm_m_get:      db "GET"
tbm_sp:         db " "
tbm_http11:     db " HTTP/1.1",13,10
tbm_host_hdr:   db "Host: "
tbm_clen_hdr:   db "Content-Length: "
tbm_ct_hdr2:    db "Content-Type: "
tbm_auth_hdr:   db "Authorization: "
tbm_conn_close: db "Connection: close",13,10
tbm_crlf:       db 13,10

align 8
; capnp RPC Bootstrap message (question 0) on the control stream
tbm_boot_msg:
    dd 0, 5
    dq 0x0001000100000000
    dq 0x0000000000000008
    dq 0x0001000100000000
    dq 0
    dq 0

; ---------------------------------------------------------------------------
; tunnel_bm_serving_count() -> eax = number of connections in serving state
; ---------------------------------------------------------------------------
tunnel_bm_serving_count:
    xor eax,eax
    xor ecx,ecx
    lea rdx,[tbm_state]
.lp:
    cmp byte [rdx+rcx],TBM_S_SERVE
    jne .n
    inc eax
.n:
    inc ecx
    cmp ecx,TBM_NCONN
    jb .lp
    ret

; ---------------------------------------------------------------------------
; tbm_send(rdi=buf, esi=len, edx=idx) - send a UDP datagram to the edge
; ---------------------------------------------------------------------------
tbm_send:
    mov r9,0
    mov r8d,esi
    mov rcx,rdi
    mov eax,edx
    add eax,TBM_PORT_BASE
    mov esi,eax
    mov edx,TBM_EDGE_PORT
    mov edi,TBM_EDGE_IP
    jmp net_udp_send

; ---------------------------------------------------------------------------
; tbm_capture_send(rdi=tcb, rsi=buf, edx=len) -> eax = 1
; Called from tcp_send while tbm_cap_on is set (http_try_handle capture).
; ---------------------------------------------------------------------------
tbm_capture_send:
    mov eax,[tbm_cap_len]
    mov ecx,edx
    mov r8d,eax
    add r8d,ecx
    cmp r8d,32768
    ja .full
    lea rdi,[tbm_resp]
    add rdi,rax
    rep movsb
    mov [tbm_cap_len],r8d
.full:
    mov eax,1
    ret

; ---------------------------------------------------------------------------
; tbm_strlen(rdi=cstr) -> rax = len
; ---------------------------------------------------------------------------
tbm_strlen:
    xor eax,eax
.l:
    cmp byte [rdi+rax],0
    je .done
    inc rax
    jmp .l
.done:
    ret

; ---------------------------------------------------------------------------
; tbm_random(rdi=buf, ecx=qwords) -> eax = 1 ok / 0 no entropy
; ---------------------------------------------------------------------------
tbm_random:
    push rbx
    push r12
    mov rbx,rdi
    mov r12d,ecx
.lp:
    test r12d,r12d
    jz .ok
    mov ecx,10
.rt:
    rdrand rax
    jc .got
    pause
    loop .rt
    xor eax,eax
    pop r12
    pop rbx
    ret
.got:
    mov [rbx],rax
    add rbx,8
    dec r12d
    jmp .lp
.ok:
    mov eax,1
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tunnel_bm_init() -> eax = 1 ok / 0 fail
; Parse the tunnel token and initialise the 4 QUIC/TLS contexts.
; ---------------------------------------------------------------------------
tunnel_bm_init:
    push rbx
    push r12
    push r13
    lea rdi,[tbm_token_str]
    call tbm_strlen
    mov rsi,rax
    lea rdi,[tbm_token_str]
    lea rdx,[tbm_creds]
    call tunnel_token_parse
    test eax,eax
    jz .fail
    xor ebx,ebx
.conn_loop:
    lea rdi,[tbm_rng]
    mov ecx,7
    call tbm_random
    test eax,eax
    jz .fail
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea r12,[tbm_quic]
    add r12,rax
    mov rax,TLS13_CTX_size
    imul rax,rbx
    lea r13,[tbm_tls]
    add r13,rax
    mov rdi,r13
    xor eax,eax
    mov ecx,TLS13_CTX_size
    rep stosb
    lea rdi,[tbm_opts]
    lea rax,[tbm_rng]
    mov [rdi+0],rax
    lea rax,[tbm_sni_str]
    mov [rdi+8],rax
    mov qword [rdi+16],17
    lea rax,[tbm_alpn_str]
    mov [rdi+24],rax
    mov qword [rdi+32],10
    mov qword [rdi+40],0
    mov [rdi+48],r13
    mov qword [rdi+56],1
    ; quic_init only clears the context header and a few lengths; a restart
    ; (/tun down + up) must start from a clean slate or the edge never
    ; finishes the registration RPC.
    mov rdi,r12
    xor eax,eax
    mov ecx,QUIC_CTX_size
    rep stosb
    mov rdi,r12
    lea rsi,[tbm_opts]
    call quic_init
    test eax,eax
    jz .fail
    inc ebx
    cmp ebx,TBM_NCONN
    jb .conn_loop
    mov byte [tbm_ready],1
%ifdef DBG_NET_TRACE
    mov eax,0x2a
    call dbg_mark
%endif
    mov eax,1
    jmp .out
.fail:
    xor eax,eax
.out:
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tunnel_bm_down() - /tun down: stop the connector, reset its state machines.
; The NIC and the HTTP server stay up. tunnel_bm_up() resumes it (the idle
; loop's tunnel_bm_poll re-inits the QUIC/TLS contexts and reconnects).
; ---------------------------------------------------------------------------
tunnel_bm_down:
    mov byte [tbm_disabled],1
    jmp tbm_reset_state

tunnel_bm_up:
    mov byte [tbm_disabled],0
tbm_reset_state:
    mov byte [tbm_ready],0
    mov byte [tbm_busy],0
    mov byte [tbm_cap_on],0
    lea rdx,[tbm_state]
    mov dword [rdx],0
    lea rdi,[tbm_ping_ms]
    xor eax,eax
    mov ecx,TBM_NCONN*2
    rep stosd
    ret

%ifdef QWEN35_ENGINE
; ---------------------------------------------------------------------------
; tunnel_bm_print_status() - one status line into the TUI chat log (/tun)
;   TUN  : <serving>/4 serving  state=[..]  quic=[..]  err=[..]  ready=N busy=N
; ---------------------------------------------------------------------------
tunnel_bm_print_status:
    push rbx
    push r12
    lea rdi,[k_tbm_st0]
    call wm_chat_puts
    call tunnel_bm_serving_count
    mov rdi,rax
    call wm_chat_print_u64
    lea rdi,[k_tbm_st1]
    call wm_chat_puts
    xor ebx,ebx
.s1:
    test ebx,ebx
    jz .s1n
    lea rdi,[k_tbm_sep]
    call wm_chat_puts
.s1n:
    lea rdx,[tbm_state]
    movzx eax,byte [rdx+rbx]
    mov rdi,rax
    call wm_chat_print_u64
    inc ebx
    cmp ebx,TBM_NCONN
    jb .s1
    lea rdi,[k_tbm_st2]
    call wm_chat_puts
    xor ebx,ebx
.s2:
    test ebx,ebx
    jz .s2n
    lea rdi,[k_tbm_sep]
    call wm_chat_puts
.s2n:
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea rdx,[tbm_quic]
    add rax,rdx
    mov edi,[rax+QUIC_CTX.state]
    call wm_chat_print_u64
    inc ebx
    cmp ebx,TBM_NCONN
    jb .s2
    lea rdi,[k_tbm_st3]
    call wm_chat_puts
    xor ebx,ebx
.s3:
    test ebx,ebx
    jz .s3n
    lea rdi,[k_tbm_sep]
    call wm_chat_puts
.s3n:
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea rdx,[tbm_quic]
    add rax,rdx
    mov edi,[rax+QUIC_CTX.err]
    call wm_chat_print_u64
    inc ebx
    cmp ebx,TBM_NCONN
    jb .s3
    lea rdi,[k_tbm_st4]
    call wm_chat_puts
    movzx edi,byte [tbm_ready]
    call wm_chat_print_u64
    lea rdi,[k_tbm_st5]
    call wm_chat_puts
    movzx edi,byte [tbm_busy]
    call wm_chat_print_u64
    lea rdi,[k_tbm_st6]
    call wm_chat_puts
    call net_now_ms
    mov r12,rax
    xor ebx,ebx
.s6:
    test ebx,ebx
    jz .s6n
    lea rdi,[k_tbm_sep]
    call wm_chat_puts
.s6n:
    mov eax,r12d
    lea rdx,[tbm_rx_ms]
    mov ecx,ebx
    sub eax,[rdx+rcx*4]
    mov edi,eax
    call wm_chat_print_u64
    inc ebx
    cmp ebx,TBM_NCONN
    jb .s6
    lea rdi,[k_tbm_nl]
    call wm_chat_puts
    pop r12
    pop rbx
    ret
%endif

; ---------------------------------------------------------------------------
; tbm_send_initial(rdi=idx)
; ---------------------------------------------------------------------------
tbm_send_initial:
    push rbx
    mov rbx,rdi
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea rdi,[tbm_quic]
    add rdi,rax
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    call quic_build_initial
    test rax,rax
    jz .done
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
.done:
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tunnel_bm_poll() - state machine tick (call from the idle loops)
; ---------------------------------------------------------------------------
tunnel_bm_poll:
    cmp byte [tbm_disabled],0
    jne .ret
    cmp byte [net_up],0
    je .ret
    cmp byte [tbm_ready],0
    jne .ready
    call tunnel_bm_init
    test eax,eax
    jz .ret
.ready:
    cmp byte [tbm_busy],0
    jne .ret
    push rbx
    xor ebx,ebx
.loop:
    lea rdx,[tbm_state]
    movzx eax,byte [rdx+rbx]
    cmp eax,TBM_S_IDLE
    jne .not_idle
    mov rdi,rbx
%ifdef DBG_NET_TRACE
    mov eax,0x22
    call dbg_mark
%endif
    call tbm_send_initial
%ifdef DBG_NET_TRACE
    mov eax,0x23
    call dbg_mark
%endif
    lea rdx,[tbm_state]
    mov byte [rdx+rbx],TBM_S_INITIAL
    jmp .next
.not_idle:
    cmp eax,TBM_S_SERVE
    jne .next
    mov rdi,rbx
%ifdef DBG_NET_TRACE
    mov eax,0x24
    call dbg_mark
%endif
    call tbm_service
%ifdef DBG_NET_TRACE
    mov eax,0x25
    call dbg_mark
%endif
.next:
    inc ebx
    cmp ebx,TBM_NCONN
    jb .loop
    pop rbx
.ret:
    ret

; ---------------------------------------------------------------------------
; tunnel_bm_udp_rx(edi=src_ip, esi=src_port, rdx=payload, ecx=len, r8d=idx)
; Called from net_udp_rx for datagrams addressed to our QUIC ports.
; ---------------------------------------------------------------------------
tunnel_bm_udp_rx:
    cmp byte [tbm_ready],0
    je .ret
    cmp r8d,TBM_NCONN
    jae .ret
    push rbx
    push r12
    push r13
    mov r12d,r8d
    mov rbx,rdx
    mov r13d,ecx
    call net_now_ms
    lea rdx,[tbm_rx_ms]
    mov ecx,r12d
    mov [rdx+rcx*4],eax
    mov rax,QUIC_CTX_size
    imul rax,r12
    lea rdi,[tbm_quic]
    add rdi,rax
    mov rsi,rbx
    mov edx,r13d
    call quic_process_packet
    mov rdi,r12
    mov esi,eax
    call tbm_advance
    ; keep servicing ACKs/RPC even while a proxy is in progress
    lea rdx,[tbm_state]
    cmp byte [rdx+r12],TBM_S_SERVE
    jne .out
    mov rdi,r12
    call tbm_service
.out:
    pop r13
    pop r12
    pop rbx
.ret:
    ret

; ---------------------------------------------------------------------------
; tbm_advance(rdi=idx, esi=rc) - advance the handshake/register state machine
; ---------------------------------------------------------------------------
tbm_advance:
    push rbx
    push r12
    push r13
    mov ebx,edi
    mov r12d,esi
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea r13,[tbm_quic]
    add r13,rax
    lea rdx,[tbm_state]
    movzx eax,byte [rdx+rbx]
    cmp eax,TBM_S_INITIAL
    je .initial
    cmp eax,TBM_S_TLS
    je .tls
    cmp eax,TBM_S_FIN
    je .fin
    cmp eax,TBM_S_BOOT
    je .boot
    cmp eax,TBM_S_REG
    je .reg
    jmp .done
.initial:
    cmp r12d,2
    jne .done
    mov rdi,rbx
    call tbm_send_initial
    lea rdx,[tbm_state]
    mov byte [rdx+rbx],TBM_S_TLS
    jmp .done
.tls:
    mov rax,[r13+QUIC_CTX.tls_ptr]
    cmp dword [rax+TLS13_CTX.state],TLS13_S_DONE
    jne .done
    mov rdi,rax
    lea rsi,[tbm_fin]
    mov edx,256
    call tls13_build_fin_crypto
    mov rdx,rax
    mov rdi,r13
    lea rsi,[tbm_fin]
    call quic_append_crypto_tx
    mov rdi,r13
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    call quic_build_handshake
    test rax,rax
    jz .done
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
    lea rdx,[tbm_state]
    mov byte [rdx+rbx],TBM_S_FIN
    jmp .done
.fin:
    cmp dword [r13+QUIC_CTX.state],QUIC_S_ESTABLISHED
    jne .done
    mov rdi,r13
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    lea rcx,[tbm_boot_msg]
    mov r8d,48
    xor r9d,r9d
    call quic_build_1rtt
    test rax,rax
    jz .done
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
    lea rdx,[tbm_state]
    mov byte [rdx+rbx],TBM_S_BOOT
    jmp .done
.boot:
    cmp qword [r13+QUIC_CTX.stream_rx_len],96
    jb .done
    lea rdi,[tbm_call]
    lea rsi,[tbm_creds]
    mov edx,ebx
    call quic_capnp_register_call
    test rax,rax
    jz .done
    mov r8,rax
    mov rdi,r13
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    lea rcx,[tbm_call]
    xor r9d,r9d
    call quic_build_1rtt
    test rax,rax
    jz .done
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
    lea rdx,[tbm_state]
    mov byte [rdx+rbx],TBM_S_REG
    jmp .done
.reg:
    cmp qword [r13+QUIC_CTX.stream_rx_len],96
    jbe .done
    lea rdx,[tbm_state]
    mov byte [rdx+rbx],TBM_S_SERVE
.done:
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tbm_service(rdi=idx) - serving: edge RPC replies, data stream, keepalive
; ---------------------------------------------------------------------------
tbm_service:
    push rbx
    push r12
    mov rbx,rdi
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea r12,[tbm_quic]
    add r12,rax
    mov rdi,r12
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    call quic_service_edge_rpc
    test rax,rax
    jz .no_rpc
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
.no_rpc:
    cmp qword [r12+QUIC_CTX.data_rx_len],0
    je .no_data
    cmp byte [tbm_busy],0
    jne .no_data                    ; proxy already running (re-entrant)
    cmp dword [r12+QUIC_CTX.data_replied],0
    jne .no_data
    cmp dword [r12+QUIC_CTX.data_stream_fin],0
    je .no_data
    mov rdi,r12
    call quic_connect_request_size
    test rax,rax
    jz .no_data
    mov rdi,rbx
    mov rsi,rax
    call tbm_proxy
.no_data:
    mov rdi,rbx
    call tbm_keepalive_one
.done:
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tbm_keepalive_one(rdi=idx) - send an ACK (if one is pending) or a PING
; keepalive when 1 s has passed since the last one. Safe to call from the
; token-generation loop: it never proxies an edge request.
; ---------------------------------------------------------------------------
tbm_keepalive_one:
    push rbx
    push r12
    mov rbx,rdi
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea r12,[tbm_quic]
    add r12,rax
    cmp dword [r12+QUIC_CTX.app_ack_pending],0
    jne .send_ka
    call net_now_ms
    mov rcx,rax
    lea rdx,[tbm_ping_ms]
    mov eax,[rdx+rbx*4]
    sub rcx,rax
    cmp rcx,1000
    jb .out
.send_ka:
    mov rdi,r12
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    xor ecx,ecx
    xor r8d,r8d
    xor r9d,r9d
    call quic_build_1rtt
    test rax,rax
    jz .out
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
    call net_now_ms
    lea rdx,[tbm_ping_ms]
    mov [rdx+rbx*4],eax
.out:
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tunnel_bm_keepalive() - tick the QUIC sessions of every serving connection
; while the engine is busy generating tokens (the idle loop is not running).
; ---------------------------------------------------------------------------
tunnel_bm_keepalive:
    cmp byte [tbm_disabled],0
    jne .ret
    cmp byte [tbm_ready],0
    je .ret
    cmp byte [net_up],0
    je .ret
    push rbx
    xor ebx,ebx
.lp:
    lea rdx,[tbm_state]
    cmp byte [rdx+rbx],TBM_S_SERVE
    jne .nx
    mov rdi,rbx
    call tbm_keepalive_one
.nx:
    inc ebx
    cmp ebx,TBM_NCONN
    jb .lp
    pop rbx
.ret:
    ret

; ---------------------------------------------------------------------------
; tbm_cap_struct(rdi=ptr word addr) -> rax=struct addr, ecx=data words,
;                                       edx=ptr count
; ---------------------------------------------------------------------------
tbm_cap_struct:
    mov rax,[rdi]
    mov rcx,rax
    and ecx,3
    jnz .bad
    mov rax,[rdi]
    shr rax,2
    and rax,0x3FFFFFFF
    shl rax,34
    sar rax,34
    lea rax,[rdi+8+rax*8]
    mov rcx,[rdi]
    shr rcx,32
    and ecx,0xFFFF
    mov rdx,[rdi]
    shr rdx,48
    and edx,0xFFFF
    ret
.bad:
    xor eax,eax
    xor ecx,ecx
    xor edx,edx
    ret

; ---------------------------------------------------------------------------
; tbm_cap_text(rdi=ptr word addr) -> rax=char ptr, rdx=len
; ---------------------------------------------------------------------------
tbm_cap_text:
    mov rcx,[rdi]
    test rcx,rcx
    jz .null
    mov rax,rcx
    and eax,3
    cmp eax,1
    jne .null
    mov rax,rcx
    shr rax,2
    and rax,0x3FFFFFFF
    shl rax,34
    sar rax,34
    lea rax,[rdi+8+rax*8]
    shr rcx,35
    lea rdx,[rcx-1]
    jns .ok
    xor edx,edx
.ok:
    ret
.null:
    xor eax,eax
    xor edx,edx
    ret

; ---------------------------------------------------------------------------
; tbm_memeq(rdi=a, rsi=b, ecx=n) -> eax = 1/0
; ---------------------------------------------------------------------------
tbm_memeq:
.lp:
    test ecx,ecx
    jz .ok
    mov al,[rdi]
    cmp al,[rsi]
    jne .no
    inc rdi
    inc rsi
    dec ecx
    jmp .lp
.ok:
    mov eax,1
    ret
.no:
    xor eax,eax
    ret

; ---------------------------------------------------------------------------
; tbm_streq(rdi=ptr, esi=len, rdx=cstr) -> eax = 1/0
; ---------------------------------------------------------------------------
tbm_streq:
    xor ecx,ecx
.lp:
    cmp ecx,esi
    jae .end
    mov al,[rdx+rcx]
    test al,al
    jz .no
    cmp al,[rdi+rcx]
    jne .no
    inc ecx
    jmp .lp
.end:
    cmp byte [rdx+rcx],0
    jne .no
    mov eax,1
    ret
.no:
    xor eax,eax
    ret

; ---------------------------------------------------------------------------
; tbm_find_meta(rdi=metadata list ptr word addr, rsi=key cstr)
;    -> rax = value ptr, rdx = value len (0 if not found)
; ---------------------------------------------------------------------------
tbm_find_meta:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx,rdi
    mov r12,rsi
    mov rax,[rbx]
    mov rcx,rax
    and ecx,3
    cmp ecx,1
    jne .notfound
    mov rcx,rax
    shr rcx,32
    and ecx,7
    cmp ecx,7
    jne .notfound
    mov rcx,rax
    shr rcx,2
    and rcx,0x3FFFFFFF
    shl rcx,34
    sar rcx,34
    lea r14,[rbx+8+rcx*8]
    mov rax,[r14]
    mov r15,rax
    shr r15,2
    and r15,0x3FFFFFFF
    mov rcx,rax
    shr rcx,32
    and ecx,0xFFFF
    mov rdx,rax
    shr rdx,48
    and edx,0xFFFF
    lea r8,[rcx+rdx]
    shl r8,3
    lea r9,[r14+8]
    shl rcx,3
    add r9,rcx
    xor r10d,r10d
.loop:
    cmp r10,r15
    jae .notfound
    mov rdi,r9
    call tbm_cap_text
    mov rdi,rax
    mov esi,edx
    mov rdx,r12
    call tbm_streq
    test eax,eax
    jnz .found
    add r9,r8
    inc r10
    jmp .loop
.found:
    mov rdi,r9
    add rdi,8
    call tbm_cap_text
    jmp .out
.notfound:
    xor eax,eax
    xor edx,edx
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tbm_put(rdi=src, rsi=len) - append to the request buffer
; ---------------------------------------------------------------------------
tbm_put:
    mov rcx,rsi
    mov rax,rdi
    mov rdi,[tbm_wptr]
    mov rsi,rax
    rep movsb
    mov [tbm_wptr],rdi
    ret

; tbm_put_cstr(rdi=cstr)
tbm_put_cstr:
    push rdi
    call tbm_strlen
    mov rsi,rax
    pop rdi
    jmp tbm_put

; tbm_put_u64(rax=value)
tbm_put_u64:
    push rbx
    sub rsp,32
    lea rbx,[rsp+31]
    mov byte [rbx],0
    mov ecx,10
.lp:
    xor edx,edx
    div rcx
    add dl,'0'
    dec rbx
    mov [rbx],dl
    test rax,rax
    jnz .lp
    lea rsi,[rsp+31]
    sub rsi,rbx
    mov rdi,rbx
    call tbm_put
    add rsp,32
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tbm_path_of(rdi=dest ptr, rsi=dest len) -> rax=path ptr, rdx=path len
; ---------------------------------------------------------------------------
tbm_path_of:
    xor rcx,rcx
.scan_colon:
    cmp rcx,rsi
    jae .root
    cmp byte [rdi+rcx],':'
    je .after_colon
    inc rcx
    jmp .scan_colon
.after_colon:
    add rcx,3
.scan_slash:
    cmp rcx,rsi
    jae .root
    cmp byte [rdi+rcx],'/'
    je .found
    inc rcx
    jmp .scan_slash
.found:
    lea rax,[rdi+rcx]
    mov rdx,rsi
    sub rdx,rcx
    ret
.root:
    lea rax,[tbm_sp+0]
    lea rax,[tbm_slash_root]
    mov rdx,1
    ret

tbm_slash_root: db "/"

; ---------------------------------------------------------------------------
; tbm_parse_resp(rdi=buf, esi=len) - parse the captured HTTP response
;   sets tbm_rs_status / tbm_rs_ctype / tbm_rs_ctlen / tbm_rs_body / tbm_rs_blen
; ---------------------------------------------------------------------------
tbm_parse_resp:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx,rdi
    mov r12d,esi
    mov dword [tbm_rs_status],502
    lea rax,[tbm_ct_json]
    mov [tbm_rs_ctype],rax
    mov dword [tbm_rs_ctlen],16
    mov qword [tbm_rs_body],0
    mov dword [tbm_rs_blen],0
    cmp r12d,12
    jb .out
    lea r14,[rbx+9]
    movzx eax,byte [r14]
    sub eax,'0'
    imul eax,eax,100
    movzx ecx,byte [r14+1]
    sub ecx,'0'
    imul ecx,ecx,10
    add eax,ecx
    movzx ecx,byte [r14+2]
    sub ecx,'0'
    add eax,ecx
    mov [tbm_rs_status],eax
    xor rcx,rcx
.find_end:
    lea rax,[rcx+4]
    cmp rax,r12
    ja .out
    cmp dword [rbx+rcx],0x0a0d0a0d
    je .found_end
    inc rcx
    jmp .find_end
.found_end:
    lea r15,[rbx+rcx]
    lea rax,[r15+4]
    mov [tbm_rs_body],rax
    mov rax,r12
    sub rax,rcx
    sub rax,4
    mov [tbm_rs_blen],eax
    mov r14,rbx
.ct_line:
    cmp r14,r15
    jae .out
    lea rax,[r14+14]
    cmp rax,r15
    ja .out
    mov rdi,r14
    lea rsi,[tbm_ct_hdr]
    mov ecx,14
    call tbm_memeq
    test eax,eax
    jz .ct_next
    lea rax,[r14+14]
    mov [tbm_rs_ctype],rax
    xor rcx,rcx
.ct_len:
    lea rdx,[r14+14+rcx]
    cmp rdx,r15
    jae .ct_len_done
    cmp word [rdx],0x0a0d
    je .ct_len_done
    inc rcx
    jmp .ct_len
.ct_len_done:
    mov [tbm_rs_ctlen],ecx
    jmp .out
.ct_next:
    cmp r14,r15
    jae .out
    cmp word [r14],0x0a0d
    je .ct_adv
    inc r14
    jmp .ct_next
.ct_adv:
    add r14,2
    jmp .ct_line
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; tbm_proxy(rdi=idx, rsi=body_offset) - proxy one tunneled HTTP request
; ---------------------------------------------------------------------------
tbm_proxy:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,128
    mov rbx,rdi
    mov [rsp+0],rsi
    mov rax,QUIC_CTX_size
    imul rax,rbx
    lea r12,[tbm_quic]
    add r12,rax
    lea r13,[r12+QUIC_CTX.data_rx]
    mov r14,[r12+QUIC_CTX.data_rx_len]
    ; ---- parse the ConnectRequest capnp message ----
    lea rdi,[r13+16]
    call tbm_cap_struct
    lea r15,[rax+rcx*8]             ; pointer section base (skip data words)
    mov rdi,r15
    call tbm_cap_text
    mov [rsp+8],rax
    mov [rsp+16],rdx
    lea rax,[r15+8]
    mov [rsp+88],rax
    mov rdi,[rsp+88]
    lea rsi,[tbm_k_method]
    call tbm_find_meta
    mov [rsp+24],rax
    mov [rsp+32],rdx
    mov rdi,[rsp+88]
    lea rsi,[tbm_k_host]
    call tbm_find_meta
    mov [rsp+40],rax
    mov [rsp+48],rdx
    mov rdi,[rsp+88]
    lea rsi,[tbm_k_ctype]
    call tbm_find_meta
    mov [rsp+56],rax
    mov [rsp+64],rdx
    mov rdi,[rsp+88]
    lea rsi,[tbm_k_auth]
    call tbm_find_meta
    mov [rsp+72],rax
    mov [rsp+80],rdx
    mov rax,[rsp+0]
    lea rcx,[r13+rax]
    mov [rsp+96],rcx
    mov rax,r14
    sub rax,[rsp+0]
    mov [rsp+104],rax
    ; ---- build the HTTP/1.1 request ----
    lea rax,[tbm_req]
    mov [tbm_wptr],rax
    mov rdi,[rsp+24]
    mov rsi,[rsp+32]
    test rdi,rdi
    jnz .have_method
    lea rdi,[tbm_m_get]
    mov esi,3
.have_method:
    call tbm_put
    lea rdi,[tbm_sp]
    mov esi,1
    call tbm_put
    mov rdi,[rsp+8]
    mov rsi,[rsp+16]
    call tbm_path_of
    mov rdi,rax
    mov rsi,rdx
    call tbm_put
    lea rdi,[tbm_http11]
    mov esi,11
    call tbm_put
    lea rdi,[tbm_host_hdr]
    mov esi,6
    call tbm_put
    ; http_try_handle requires Host == "<net_ip>:8080" (its DNS-rebinding
    ; check); the tunnel's own Host (asmtest.phurtivus.com) would be a 400.
    mov rdi,[tbm_wptr]
    mov esi,[net_ip]
    call net_fmt_ip
    mov dword [rax],':808'
    mov word [rax+4],'0'
    add rax,5
    mov [tbm_wptr],rax
    lea rdi,[tbm_crlf]
    mov esi,2
    call tbm_put
    ; Content-Type (if present)
    mov rdi,[rsp+56]
    test rdi,rdi
    jz .no_ct
    lea rdi,[tbm_ct_hdr2]
    mov esi,14
    call tbm_put
    mov rdi,[rsp+56]
    mov rsi,[rsp+64]
    call tbm_put
    lea rdi,[tbm_crlf]
    mov esi,2
    call tbm_put
.no_ct:
    ; Content-Length
    lea rdi,[tbm_clen_hdr]
    mov esi,16
    call tbm_put
    mov rax,[rsp+104]
    call tbm_put_u64
    lea rdi,[tbm_crlf]
    mov esi,2
    call tbm_put
    ; Authorization (if present)
    mov rdi,[rsp+72]
    test rdi,rdi
    jz .no_auth
    lea rdi,[tbm_auth_hdr]
    mov esi,15
    call tbm_put
    mov rdi,[rsp+72]
    mov rsi,[rsp+80]
    call tbm_put
    lea rdi,[tbm_crlf]
    mov esi,2
    call tbm_put
.no_auth:
    lea rdi,[tbm_conn_close]
    mov esi,19
    call tbm_put
    lea rdi,[tbm_crlf]
    mov esi,2
    call tbm_put
    ; body
    mov rdi,[rsp+96]
    mov rsi,[rsp+104]
    test rdi,rdi
    jz .no_body
    test rsi,rsi
    jz .no_body
    call tbm_put
.no_body:
    lea rax,[tbm_req]
    mov rcx,[tbm_wptr]
    sub rcx,rax
    mov [tbm_reqlen],ecx
    ; ---- fake TCB + capture mode ----
    lea rdi,[tbm_tcb]
    xor eax,eax
    mov ecx,64
    rep stosb
    lea rdi,[tbm_tcb]
    mov byte [rdi+0],2              ; TCB_STATE = TCP_ESTABLISHED
    lea rax,[tbm_req]
    mov [rdi+48],rax                ; TCB_RX_PTR
    mov eax,[tbm_reqlen]
    mov [rdi+24],eax                ; TCB_RX_LEN
    mov dword [tbm_cap_len],0
    mov byte [tbm_cap_on],1
    mov byte [tbm_busy],1
    lea rdi,[tbm_tcb]
    call http_try_handle
    mov byte [tbm_cap_on],0
    ; ---- parse the captured response ----
    lea rdi,[tbm_resp]
    mov esi,[tbm_cap_len]
    call tbm_parse_resp
    ; ---- send ConnectResponse + body chunks ----
    lea rdi,[tbm_capmsg]
    mov esi,[tbm_rs_status]
    mov rdx,[tbm_rs_ctype]
    mov ecx,[tbm_rs_ctlen]
    mov r8d,[tbm_rs_blen]
    call quic_build_connect_response_meta
    mov r15,[r12+QUIC_CTX.data_stream_id]
    mov eax,[tbm_rs_blen]
    test eax,eax
    jnz .no_fin0
    mov dword [r12+QUIC_CTX.data_fin_tx],1
    jmp .fin0_set
.no_fin0:
    mov dword [r12+QUIC_CTX.data_fin_tx],0
.fin0_set:
    mov rdi,r12
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    lea rcx,[tbm_capmsg]
    mov r8d,232
    mov r9,r15
    call quic_build_1rtt
    test rax,rax
    jz .done
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
    xor r14d,r14d
.chunk_loop:
    mov eax,[tbm_rs_blen]
    cmp r14d,eax
    jae .all_sent
    mov ecx,eax
    sub ecx,r14d
    cmp ecx,1000
    jbe .ch_ok
    mov ecx,1000
.ch_ok:
    mov [rsp+112],ecx
    mov edx,r14d
    add edx,ecx
    cmp edx,eax
    jb .not_last
    mov dword [r12+QUIC_CTX.data_fin_tx],1
    jmp .chunk_send
.not_last:
    mov dword [r12+QUIC_CTX.data_fin_tx],0
.chunk_send:
    mov rdi,r12
    lea rsi,[tbm_out]
    mov edx,TBM_CAP
    mov rax,[tbm_rs_body]
    add rax,r14
    mov rcx,rax
    mov r8d,[rsp+112]
    mov r9,r15
    call quic_build_1rtt
    test rax,rax
    jz .all_sent
    lea rdi,[tbm_out]
    mov esi,eax
    mov edx,ebx
    call tbm_send
    mov ecx,[rsp+112]
    add r14d,ecx
    jmp .chunk_loop
.all_sent:
    mov dword [r12+QUIC_CTX.data_replied],1
.done:
    mov byte [tbm_busy],0
    add rsp,128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

%endif ; TUNNEL_BM_INC
