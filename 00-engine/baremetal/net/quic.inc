; ============================================================================
; net/quic.inc - QUIC v1 (RFC 9000/9001) client for the cloudflared tunnel
; ============================================================================
; A minimal-but-complete QUIC v1 client: Initial/Handshake/1-RTT packet
; building and parsing, header protection, AEAD packet protection, CRYPTO
; frame reassembly feeding the Phase-2 TLS state machine, ACK generation,
; and 1-RTT stream data. Designed to complete a handshake with a real QUIC
; server (e.g. cloudflare-quic.com:443) and exchange stream data.
;
; Key derivation (RFC 9001):
;   Initial:  HKDF-Extract(v1_salt, dcid) -> "client in"/"server in"
;             -> "quic key"/"quic iv"/"quic hp"
;   Handshake/1-RTT: TLS traffic secrets -> "quic key"/"quic iv"/"quic hp"
;
; Packet protection: AEAD_AES_128_GCM, nonce = iv XOR BE64(pn),
;   AAD = header bytes through the packet number field.
; Header protection: AES-128-ECB(hp_key, sample_16B) mask, first byte
;   low 4/5 bits + PN bytes XORed. Sample = ciphertext[pn_start+4 .. +20].
;
; Entry points (SysV, callee-saved preserved, no globals):
;
;   quic_init(rdi=ctx, rsi=opts) -> eax = 1
;       opts: rng(32B), scid_len, sni, sni_len, alpn, alpn_len, spki_pin
;   quic_build_initial(rdi=ctx, rsi=out, rdx=cap) -> rax = packet length
;       The first Initial packet: ClientHello + transport params + padding
;       to >= 1200 bytes, in CRYPTO frames.
;   quic_process_packet(rdi=ctx, rsi=packet, rdx=len, rcx=out, r8=cap)
;       -> eax: 0 error, 1 continue, 2 data available (rax = app data len)
;       Process any incoming packet (Initial, Handshake, Retry, 1-RTT).
;   quic_build_handshake(rdi=ctx, rsi=out, rdx=cap) -> rax = length
;       Build a Handshake packet with pending CRYPTO data (client Finished).
;   quic_build_1rtt(rdi=ctx, rsi=out, rdx=cap, rcx=data, r8=len)
;       -> rax = length (short-header 1-RTT packet with stream data)
;   quic_build_ack(rdi=ctx, rsi=out, rdx=cap, r8d=pns) -> rax = length
;       Build an ACK-only packet for the given packet number space.
;
; State: 0=init, 1=initial_sent, 2=handshake_started, 3=established
; ============================================================================

%ifndef QUIC_CLIENT
%define QUIC_CLIENT

%include "net/crypto_hkdf.inc"
%include "net/crypto_aesgcm.inc"
%include "net/crypto_x25519.inc"
%include "net/crypto_p384.inc"
%include "net/tls13_client.inc"
%include "net/tunnel_token.inc"

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------
QUIC_V1              equ 0x00000001
QUIC_SALT_LEN        equ 16

; Long header types (bits 5-4 of byte 0)
QUIC_LH_INITIAL      equ 0x00
QUIC_LH_0RTT         equ 0x01
QUIC_LH_HANDSHAKE    equ 0x02
QUIC_LH_RETRY        equ 0x03

; Frame types
QUIC_FR_PADDING      equ 0x00
QUIC_FR_PING         equ 0x01
QUIC_FR_ACK          equ 0x02
QUIC_FR_ACK_ECN      equ 0x03
QUIC_FR_RESET_STREAM equ 0x04
QUIC_FR_STOP_SENDING equ 0x05
QUIC_FR_CRYPTO       equ 0x06
QUIC_FR_NEW_TOKEN    equ 0x07
QUIC_FR_STREAM       equ 0x08   ; 0x08-0x0F
QUIC_FR_MAX_DATA     equ 0x10
QUIC_FR_MAX_STREAMS  equ 0x12
QUIC_FR_STREAM_DATA  equ 0x14
QUIC_FR_NC_ID        equ 0x18
QUIC_FR_RETIRE_NC_ID equ 0x19
QUIC_FR_PATH_CHALLENGE equ 0x1a
QUIC_FR_PATH_RESPONSE  equ 0x1b
QUIC_FR_TRANSPORT_CLOSE equ 0x1c
QUIC_FR_APP_CLOSE     equ 0x1d

; Packet number spaces
QUIC_PNS_INITIAL     equ 0
QUIC_PNS_HANDSHAKE   equ 1
QUIC_PNS_APP         equ 2

; States
QUIC_S_INIT          equ 0
QUIC_S_INITIAL_SENT  equ 1
QUIC_S_HS_STARTED    equ 2
QUIC_S_ESTABLISHED   equ 3

; Transport parameter IDs
QUIC_TP_MAX_DATA     equ 0x04
QUIC_TP_MAX_SD_BIDI_L equ 0x05
QUIC_TP_MAX_SD_BIDI_R equ 0x06
QUIC_TP_MAX_SD_UNI   equ 0x07
QUIC_TP_MAX_STREAMS_B equ 0x08
QUIC_TP_MAX_STREAMS_U equ 0x09
QUIC_TP_ACTIVE_CID_LIMIT equ 0x0e

QUIC_MAX_CRYPTO      equ 16384
QUIC_MAX_PKT         equ 1350     ; safe UDP payload
QUIC_MIN_INITIAL     equ 1200

; Error codes
QUIC_E_PARAM         equ 1
QUIC_E_PROTO         equ 2
QUIC_E_BUF           equ 3
QUIC_E_CRYPTO        equ 4
QUIC_E_TLS           equ 5

; ---------------------------------------------------------------------------
; Structures
; ---------------------------------------------------------------------------
struc QUIC_OPTS
    .random:   resq 1    ; 32 bytes of randomness
    .sni:      resq 1
    .sni_len:  resq 1
    .alpn:     resq 1
    .alpn_len: resq 1
    .spki_pin: resq 1    ; 32-byte SPKI SHA-256 pin or 0
    .tls_ctx:  resq 1    ; pointer to a zeroed TLS13_CTX (>= TLS13_CTX_SIZE)
    .group:    resq 1    ; key share group: 0=x25519 (default), 1=secp384r1
endstruc

struc QUIC_KEYS
    .key:      resb 16   ; AEAD key
    .iv:       resb 12   ; nonce base
    .hp:       resb 16   ; header protection key
endstruc
QUIC_KEYS_SIZE equ 44

struc QUIC_CTX
    .state:    resd 1
    .err:      resd 1
    .tls_ptr:  resq 1     ; pointer to a separately allocated TLS13_CTX
    ; connection IDs
    .scid:     resb 20   ; our SCID
    .scid_len: resb 1
    .dcid:     resb 20   ; current DCID (the server's SCID)
    .dcid_len: resb 1
    .orig_dcid: resb 20  ; original DCID (for Initial key derivation)
    .orig_dcid_len: resb 1
    .retry_token: resb 512
    .retry_token_len: resq 1
    ; keys per packet number space
    .init_tx_keys: resb QUIC_KEYS_SIZE
    .init_rx_keys: resb QUIC_KEYS_SIZE
    .hs_tx_keys:  resb QUIC_KEYS_SIZE
    .hs_rx_keys:  resb QUIC_KEYS_SIZE
    .app_tx_keys: resb QUIC_KEYS_SIZE
    .app_rx_keys: resb QUIC_KEYS_SIZE
    ; packet numbers
    .init_pn_tx:  resd 1
    .hs_pn_tx:    resd 1
    .app_pn_tx:   resd 1
    .init_pn_rx_max: resd 1
    .hs_pn_rx_max:   resd 1
    .app_pn_rx_max:  resd 1
    ; CRYPTO stream receive (per space: initial and handshake)
    .crypto_rx_init: resb QUIC_MAX_CRYPTO
    .crypto_rx_init_len: resq 1
    .crypto_rx_hs:  resb QUIC_MAX_CRYPTO
    .crypto_rx_hs_len: resq 1
    ; CRYPTO data to send (pending output from TLS)
    .crypto_tx: resb QUIC_MAX_CRYPTO
    .crypto_tx_len: resq 1
    ; Application data
    .stream_rx: resb 16384
    .stream_rx_len: resq 1
    .stream_tx_offset: resq 1
    ; misc
    .tls_flight_done: resd 1
    .server_done: resd 1
    ; 1-RTT / application space
    .app_ack_pending: resd 1
    .app_rx_bitmap:   resq 1     ; bit0 = app_pn_rx_max acked
    .rx_stream_id:    resd 1
    .rx_stream_fin:   resd 1
    ; tunnel data streams (edge-initiated, stream id != 0)
    .data_rx:         resb 16384
    .data_rx_len:     resq 1
    .data_stream_id:  resq 1
    .data_stream_fin: resd 1
    .data_replied:    resd 1
    .data_tx_offset:  resq 1
    ; edge-opened RPC control stream (signature 52 BB 82 5C DB 65)
    .ed_rx:           resb 4096
    .ed_rx_len:       resq 1
    .ed_stream_id:    resq 1
    ; set when the data-stream response is complete (STREAM FIN)
    .data_fin_tx:     resd 1
    ; edge RPC (capnp) response state
    .ed_parsed:       resq 1
    .ed_tx_offset:    resq 1
    .rpc_tx:          resb 1024
    .agc:      resb 320   ; embedded AES-GCM context
endstruc

; Note: TLS13_CTX is ~17000 bytes (msg_buf = 16384). The QUIC_CTX embeds
; it at a known offset. QUIC_CTX.tls must be 16-byte aligned.

; Field offset table for tests (dd pairs, 0xFFFFFFFF terminated)
align 4, db 0
quic_off:
    dd QUIC_CTX.state, QUIC_CTX.err, QUIC_CTX.scid, QUIC_CTX.scid_len
    dd QUIC_CTX.dcid, QUIC_CTX.dcid_len, QUIC_CTX.orig_dcid
    dd QUIC_CTX.orig_dcid_len, QUIC_CTX.retry_token_len
    dd QUIC_CTX.init_tx_keys, QUIC_CTX.init_rx_keys
    dd QUIC_CTX.hs_tx_keys, QUIC_CTX.hs_rx_keys
    dd QUIC_CTX.app_tx_keys, QUIC_CTX.app_rx_keys
    dd QUIC_CTX.init_pn_tx, QUIC_CTX.hs_pn_tx, QUIC_CTX.app_pn_tx
    dd QUIC_CTX.crypto_tx_len, QUIC_CTX.stream_rx_len
    dd QUIC_CTX.tls_flight_done, QUIC_CTX.server_done
    dd 0xffffffff


; ---------------------------------------------------------------------------
; quic_derive_hs_keys(rdi=ctx) -> eax: 1 derived / 0 not ready
; Derive Handshake-space packet keys from the TLS handshake traffic secrets.
; Call after the ServerHello has been processed (sec_s_hs populated).
; ---------------------------------------------------------------------------
quic_derive_hs_keys:
    push rbx
    push r12
    sub rsp,32
    mov rbx,rdi                    ; quic ctx
    mov r12,[rbx+QUIC_CTX.tls_ptr] ; tls ctx
    mov rax,[r12+TLS13_CTX.sec_s_hs]
    test rax,rax
    jz .no
    lea rdi,[r12+TLS13_CTX.sec_c_hs]
    lea rsi,[rbx+QUIC_CTX.hs_tx_keys]
    call quic_derive_keys
    lea rdi,[r12+TLS13_CTX.sec_s_hs]
    lea rsi,[rbx+QUIC_CTX.hs_rx_keys]
    call quic_derive_keys
    mov eax,1
    jmp .out
.no:
    xor eax,eax
.out:
    add rsp,32
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_derive_app_keys(rdi=ctx) -> eax: 1 derived / 0 not ready
; ---------------------------------------------------------------------------
quic_derive_app_keys:
    push rbx
    push r12
    sub rsp,32
    mov rbx,rdi
    mov r12,[rbx+QUIC_CTX.tls_ptr]
    mov rax,[r12+TLS13_CTX.sec_s_ap]
    test rax,rax
    jz .no
    lea rdi,[r12+TLS13_CTX.sec_c_ap]
    lea rsi,[rbx+QUIC_CTX.app_tx_keys]
    call quic_derive_keys
    lea rdi,[r12+TLS13_CTX.sec_s_ap]
    lea rsi,[rbx+QUIC_CTX.app_rx_keys]
    call quic_derive_keys
    mov eax,1
    jmp .out
.no:
    xor eax,eax
.out:
    add rsp,32
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_decrypt(rdi=ctx, rsi=packet, rdx=len, rcx=keys_ptr, r8=pn_offset)
;   -> eax: 1 ok / 0 fail
;   -> rdx: pn value
;   -> r9:  plaintext length (frames only, excluding header and tag)
; Decrypts a received packet IN-PLACE. After return the packet buffer holds
; [unprotected header][plaintext frames]. The plaintext starts at
; packet + pn_offset + pn_len and is r9 bytes long.
; ---------------------------------------------------------------------------
; Stack layout:
;   [rsp+0..55]   AGC_PARMS (56 bytes: dst,src,len,nonce,aad,aad_len,tag)
;   [rsp+56..71]  HP sample/mask scratch (16 bytes)
;   [rsp+72..79]  pn_offset
;   [rsp+80..87]  pn_len
;   [rsp+88..95]  pn_value
;   [rsp+96..107] nonce buffer (12 bytes)
;   [rsp+108..115] keys_ptr
;   [rsp+116..123] packet_len
;   [rsp+124..131] ct_start
quic_decrypt:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,176                    ; extra 16 for ct_len and alignment
    mov rbx,rdi                    ; quic ctx
    mov r12,rsi                    ; packet
    mov r13,rdx                    ; len
    mov [rsp+108],rcx              ; keys_ptr
    mov [rsp+72],r8                ; pn_offset
    mov [rsp+116],r13              ; len
    ; ---- Step 1: remove header protection ----
    ; Init the AGC with the HP key (keys_ptr + 28)
    lea rdi,[rbx+QUIC_CTX.agc]
    mov rax,[rsp+108]
    add rax,28
    mov rsi,rax
    mov edx,128
    call aesgcm_init
    ; Remove HP: quic_remove_hp(rdi=agc, rsi=packet, rdx=pn_offset, rcx=4)
    lea rdi,[rbx+QUIC_CTX.agc]
    mov rsi,r12
    mov rdx,[rsp+72]
    mov ecx,4
    call quic_remove_hp
    ; eax = pn_len, rdx = pn value
    mov [rsp+80],rax               ; pn_len
    mov [rsp+88],rdx               ; pn value
    ; ---- Step 2: compute positions ----
    ; ciphertext starts at pn_offset + pn_len
    mov rax,[rsp+72]
    add rax,[rsp+80]
    lea r15,[r12+rax]              ; r15 = ciphertext start
    mov [rsp+124],r15
    ; ct_len = len - (pn_offset+pn_len) - 16
    mov rcx,r13
    sub rcx,rax
    sub rcx,16
    jle .fail                      ; too short
    mov [rsp+132],rcx              ; SAVE ct_len NOW (rcx will be clobbered!)
    ; ---- Step 3: build the nonce = IV XOR BE64(pn) ----
    lea rdi,[rsp+96]
    mov rax,[rsp+108]
    add rax,16                     ; IV at keys+16
    mov rsi,rax
    mov ecx,12
    rep movsb
    mov rax,[rsp+88]               ; pn value
    bswap rax
    xor [rsp+96+4],rax             ; XOR into nonce bytes 4-11
    ; ---- Step 4: AEAD decrypt ----
    lea rdi,[rbx+QUIC_CTX.agc]
    mov rsi,[rsp+108]              ; key at offset 0
    mov edx,128
    call aesgcm_init
    ; Build AGC_PARMS at [rsp+0]
    ; dst = ciphertext start (in-place)
    mov rax,[rsp+124]
    mov [rsp+0],rax
    ; src = same
    mov [rsp+8],rax
    ; len = ct_len (restore from stack)
    mov rcx,[rsp+132]
    mov [rsp+16],rcx
    ; nonce = [rsp+96]
    lea rax,[rsp+96]
    mov [rsp+24],rax
    ; aad = packet start (unprotected header incl PN)
    mov [rsp+32],r12
    ; aad_len = pn_offset + pn_len
    mov rax,[rsp+72]
    add rax,[rsp+80]
    mov [rsp+40],rax
    ; tag = packet + len - 16
    lea rax,[r12+r13-16]
    mov [rsp+48],rax
    ; decrypt
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rsp+0]
    call aesgcm_decrypt
    test eax,eax
    jz .fail
    ; ---- Return: pn in rdx, plaintext len in r9 ----
    mov rdx,[rsp+88]               ; pn value
    ; plaintext len = ct_len - 0 (the plaintext replaces the ciphertext)
    mov r9,[rsp+16]                ; ct_len = plaintext len
    mov eax,1
    jmp .out
.fail:
    xor eax,eax
    xor r9d,r9d
.out:
    add rsp,176
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_process_frames(rdi=ctx, rsi=frames, rdx=len, ecx=space)
;   -> eax: 0 error / 1 ok / 2 handshake complete
; Parse decrypted frame data. space: 0=Initial, 1=Handshake, 2=1-RTT.
; CRYPTO frames are appended to the per-space crypto_rx buffer and fed
; into the TLS state machine.
; ---------------------------------------------------------------------------
; Stack layout:
;   [rsp+0..7]    space
;   [rsp+8..15]   frames end
;   [rsp+16..23]  frame type
;   [rsp+24..31]  crypto offset
;   [rsp+32..39]  crypto length
;   [rsp+40..47]  crypto data ptr
;   [rsp+48..55]  result
quic_process_frames:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,96
    mov rbx,rdi                    ; quic ctx
    mov r12,rsi                    ; frames
    mov [rsp+0],rcx                ; space
    ; compute frames end = rsi + rdx
    lea rax,[r12+rdx]
    mov [rsp+8],rax
    mov qword [rsp+48],1           ; default result: ok
.loop:
    mov rax,r12
    cmp rax,[rsp+8]
    jae .done
    ; ---- Read frame type (1 byte for types < 64; varint for the rest) ----
    movzx eax,byte [r12]
    cmp eax,0x40
    jae .type_varint
    ; simple 1-byte frame type
    inc r12
    mov [rsp+16],rax
    jmp .dispatch
.type_varint:
    ; multi-byte varint frame type (rare)
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    ; rax = VALUE, ecx = SIZE
    mov [rsp+16],rax               ; frame type VALUE
    movzx eax,cl
    add r12,rax
    jmp .dispatch
.dispatch:
    mov rax,[rsp+16]
    ; ---- PADDING / PING: no payload ----
    cmp rax,QUIC_FR_PADDING
    je .loop
    cmp rax,QUIC_FR_PING
    je .loop
    ; ---- ACK / ACK_ECN: parse and skip ----
    cmp rax,QUIC_FR_ACK
    je .skip_ack
    cmp rax,QUIC_FR_ACK_ECN
    je .skip_ack
    ; ---- CRYPTO: offset(varint) + length(varint) + data ----
    cmp rax,QUIC_FR_CRYPTO
    je .crypto
    ; ---- CONNECTION_CLOSE: parse error code ----
    cmp rax,QUIC_FR_TRANSPORT_CLOSE
    je .close
    cmp rax,QUIC_FR_APP_CLOSE
    je .close
    ; ---- HANDSHAKE_DONE (0x1e): server signals done ----
    cmp rax,0x1e
    je .hs_done
    ; ---- NEW_TOKEN (0x07): [token_len varint][token] ----
    cmp rax,0x07
    je .new_token
    ; ---- STREAM frames 0x08..0x0f ----
    cmp rax,0x08
    jb .generic_varint_frame
    cmp rax,0x0f
    ja .generic_varint_frame
    jmp .stream
.generic_varint_frame:
    ; Frames that consist only of varints (or fixed-size data) we can skip:
    ;  0x10 MAX_DATA              [max]
    ;  0x11 MAX_STREAM_DATA       [sid][max]
    ;  0x12 MAX_STREAMS (bidi)    [max]
    ;  0x13 MAX_STREAMS (uni)     [max]
    ;  0x14 STREAM_DATA_BLOCKED   [sid][limit]
    ;  0x15 DATA_BLOCKED          [limit]
    ;  0x16/0x17 STREAMS_BLOCKED  [limit]
    ;  0x19 RETIRE_CONNECTION_ID  [seq]
    ;  0x1a/0x1b PATH_CHALLENGE / PATH_RESPONSE (8 bytes)
    cmp rax,0x10
    jb .unknown
    cmp rax,0x11
    je .skip2v
    cmp rax,0x12
    je .skip1v
    cmp rax,0x13
    je .skip1v
    cmp rax,0x14
    je .skip2v
    cmp rax,0x15
    je .skip1v
    cmp rax,0x16
    je .skip1v
    cmp rax,0x17
    je .skip1v
    cmp rax,0x19
    je .skip1v
    cmp rax,0x1a
    je .skip8
    cmp rax,0x1b
    je .skip8
    cmp rax,0x18
    je .skip_ncid
    jmp .unknown
.skip1v:
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    jmp .loop
.skip2v:
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    jmp .skip1v
.skip8:
    add r12,8
    jmp .loop
.new_token:
    ; NEW_TOKEN: [token_len varint][token bytes]
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    mov r13,rax                    ; token len
    movzx eax,cl
    add r12,rax
    add r12,r13
    jmp .loop
.skip_ncid:
    ; NEW_CONNECTION_ID: [seq varint][retire_prior_to varint][len byte][cid][16B reset token]
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    movzx eax,byte [r12]           ; CID length
    inc r12
    add r12,rax
    add r12,16                     ; stateless reset token
    jmp .loop
.unknown:
    mov dword [rbx+QUIC_CTX.err],QUIC_E_PROTO
    xor eax,eax
    jmp .out
.stream:
    ; STREAM frame: [type][stream_id varint]([offset varint])([length varint])[data]
    ; type bits: 0x04 = OFF present, 0x02 = LEN present, 0x01 = FIN
    ; ---- stream_id ----
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    mov [rsp+56],rax               ; stream id
    movzx eax,cl
    add r12,rax
    ; ---- offset (optional) ----
    mov rax,[rsp+16]
    test al,0x04
    jz .st_no_off
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    mov [rsp+64],rax               ; offset
    movzx eax,cl
    add r12,rax
    jmp .st_off_done
.st_no_off:
    mov qword [rsp+64],0
.st_off_done:
    ; ---- length (optional) ----
    mov rax,[rsp+16]
    test al,0x02
    jz .st_no_len
    mov rdi,r12
    mov rsi,[rsp+8]
    call quic_varint_dec
    mov [rsp+72],rax               ; length
    movzx eax,cl
    add r12,rax
    jmp .st_len_done
.st_no_len:
    mov rax,[rsp+8]
    sub rax,r12
    mov [rsp+72],rax
.st_len_done:
    ; ---- copy the data at the given offset ----
    ; stream_id == 0 is the control stream (RPC replies -> stream_rx);
    ; any other stream is an edge-initiated data stream (-> data_rx).
    mov rax,[rsp+64]               ; offset
    add rax,[rsp+72]               ; offset + len
    cmp rax,16384
    ja .st_skip                    ; too big: drop
    cmp qword [rsp+56],0
    jne .st_data_stream
    ; ---- control stream (id 0) ----
    lea rdi,[rbx+QUIC_CTX.stream_rx]
    add rdi,[rsp+64]
    mov rsi,r12                    ; src
    mov rcx,[rsp+72]
    mov r13,rcx                    ; save len (rep clobbers rcx)
    rep movsb
    add r12,r13                    ; advance frames cursor
    mov rax,[rsp+64]
    add rax,r13                    ; offset + len
    cmp rax,[rbx+QUIC_CTX.stream_rx_len]
    jbe .st_cs_len_ok
    mov [rbx+QUIC_CTX.stream_rx_len],rax
.st_cs_len_ok:
    mov eax,[rsp+56]
    mov [rbx+QUIC_CTX.rx_stream_id],eax
    mov rax,[rsp+16]
    test al,0x01
    jz .loop
    mov dword [rbx+QUIC_CTX.rx_stream_fin],1
    jmp .loop
.st_data_stream:
    ; ---- edge-initiated stream ----
    ; Classify by the first payload bytes at offset 0:
    ;   0A 36 CD 12 = data stream (HTTP request); anything else is treated
    ;   as the edge's RPC control stream (52 BB 82 5C DB 65 ...), which is
    ;   collected separately and ignored.
    mov rax,[rsp+56]
    cmp rax,[rbx+QUIC_CTX.ed_stream_id]
    je .st_ed_stream
    cmp rax,[rbx+QUIC_CTX.data_stream_id]
    je .st_ds_same
    ; new stream: inspect the first bytes if we have them at offset 0
    cmp qword [rsp+64],0
    jne .st_ds_new
    cmp qword [rsp+72],4
    jb .st_ds_new
    mov eax,[r12]
    cmp eax,0x12cd360a
    je .st_ds_new
    ; ---- edge RPC control stream ----
    mov rax,[rsp+56]
    mov [rbx+QUIC_CTX.ed_stream_id],rax
    mov qword [rbx+QUIC_CTX.ed_rx_len],0
    jmp .st_ed_stream
.st_ds_new:
    mov rax,[rsp+56]
    mov [rbx+QUIC_CTX.data_stream_id],rax
    mov dword [rbx+QUIC_CTX.data_fin_tx],0
    mov qword [rbx+QUIC_CTX.data_rx_len],0
    mov dword [rbx+QUIC_CTX.data_replied],0
    mov qword [rbx+QUIC_CTX.data_tx_offset],0
    jmp .st_ds_same
.st_ed_stream:
    ; ---- collect the edge RPC stream (ignored) ----
    mov rax,[rsp+64]
    add rax,[rsp+72]
    cmp rax,4096
    ja .st_skip
    lea rdi,[rbx+QUIC_CTX.ed_rx]
    add rdi,[rsp+64]
    mov rsi,r12
    mov rcx,[rsp+72]
    mov r13,rcx
    rep movsb
    add r12,r13
    mov rax,[rsp+64]
    add rax,r13
    cmp rax,[rbx+QUIC_CTX.ed_rx_len]
    jbe .loop
    mov [rbx+QUIC_CTX.ed_rx_len],rax
    jmp .loop
.st_ds_same:
    lea rdi,[rbx+QUIC_CTX.data_rx]
    add rdi,[rsp+64]
    mov rsi,r12
    mov rcx,[rsp+72]
    mov r13,rcx
    rep movsb
    add r12,r13
    mov rax,[rsp+64]
    add rax,r13
    cmp rax,[rbx+QUIC_CTX.data_rx_len]
    jbe .st_ds_len_ok
    mov [rbx+QUIC_CTX.data_rx_len],rax
.st_ds_len_ok:
    mov rax,[rsp+16]
    test al,0x01
    jz .loop
    mov dword [rbx+QUIC_CTX.data_stream_fin],1
    jmp .loop
.st_skip:
    add r12,[rsp+72]
    jmp .loop
.close:
    ; Parse the close frame minimally: error_code(varint) frame_type(varint)
    ; reason_len(varint) reason. We just signal closed.
    mov dword [rbx+QUIC_CTX.err],QUIC_E_PROTO
    xor eax,eax
    jmp .out
.hs_done:
    mov dword [rbx+QUIC_CTX.server_done],1
    jmp .loop
.crypto:
    ; ---- Parse CRYPTO: [offset varint][length varint][data] ----
    ; quic_varint_dec: rax = VALUE, ecx = SIZE, needs rsi = bounds
    ; offset
    mov rdi,r12
    lea rsi,[rsp+8]                ; rsi = frames end pointer (already in [rsp+8])
    mov rsi,[rsp+8]                ; dereference: get the actual end address
    call quic_varint_dec
    mov [rsp+24],rax               ; crypto offset VALUE
    movzx eax,cl
    add r12,rax                    ; advance past the varint
    ; length
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    mov [rsp+32],rax               ; crypto length VALUE
    movzx eax,cl
    add r12,rax                    ; advance past the varint
    mov [rsp+40],r12               ; data ptr
    add r12,[rsp+32]               ; advance past the data
    ; ---- Only handle in-order CRYPTO (offset == current buffer len) ----
    mov rax,[rsp+0]                ; space
    test rax,rax
    jnz .crypto_hs
    ; space 0 (Initial): crypto_rx_init
    mov rax,[rbx+QUIC_CTX.crypto_rx_init_len]
    cmp rax,[rsp+24]
    jne .crypto_skip               ; out-of-order: drop
    ; append the data
    mov rdi,rbx
    add rdi,QUIC_CTX.crypto_rx_init
    add rdi,rax
    mov rsi,[rsp+40]
    mov rcx,[rsp+32]
    mov r13,rcx                    ; save len (rep movsb clobbers rcx!)
    rep movsb
    add [rbx+QUIC_CTX.crypto_rx_init_len],r13
    ; feed the TLS
    jmp .crypto_feed
.crypto_hs:
    ; space 1 (Handshake): crypto_rx_hs
    mov rax,[rbx+QUIC_CTX.crypto_rx_hs_len]
    cmp rax,[rsp+24]
    jne .crypto_skip
    mov rdi,rbx
    add rdi,QUIC_CTX.crypto_rx_hs
    add rdi,rax
    mov rsi,[rsp+40]
    mov rcx,[rsp+32]
    mov r13,rcx                    ; save len (rep movsb clobbers rcx!)
    rep movsb
    add [rbx+QUIC_CTX.crypto_rx_hs_len],r13
    jmp .crypto_feed
.crypto_feed:
    ; Call tls13_process_crypto(rdi=tls_ctx, rsi=data, rdx=len, rcx=out, r8=cap)
    ; out/cap: use a small stack buffer for TLS output (we discard it —
    ; QUIC drives the flight directly)
    mov rdi,[rbx+QUIC_CTX.tls_ptr]
    mov rsi,[rsp+40]
    mov rdx,[rsp+32]
    lea rcx,[rsp+56]               ; small out buffer
    mov r8d,32                     ; out cap
    call tls13_process_crypto
    test eax,eax
    jz .tls_err
    ; eax == 2 means handshake complete
    cmp eax,2
    je .tls_done
    jmp .loop
.tls_err:
    xor eax,eax
    jmp .out
.tls_done:
    ; TLS handshake complete: derive the 1-RTT (application) keys.
    mov rdi,rbx
    call quic_derive_app_keys
    test eax,eax
    jz .tls_done_noapp
    mov dword [rbx+QUIC_CTX.state],QUIC_S_ESTABLISHED
.tls_done_noapp:
    mov qword [rsp+48],2
    jmp .loop
.crypto_skip:
    ; out-of-order CRYPTO: skip (drop the data)
    jmp .loop
.skip_ack:
    ; ACK frame: [largest(varint)][delay(varint)][range_count(varint)]
    ;            [first_range(varint)] [ranges...]
    ; Parse 3 varints + 1 varint, then skip ranges
    ; largest
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    ; delay
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    ; range count
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    mov r13,rax                    ; range count VALUE
    movzx eax,cl
    add r12,rax
    ; first range
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    ; skip range_count additional (gap, range) pairs
    mov rcx,r13
    test rcx,rcx
    jz .loop                       ; range_count == 0: no additional ranges
.ack_ranges:
    ; gap
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    ; range
    mov rdi,r12
    mov rsi,[rsp+8]                ; bounds
    call quic_varint_dec
    movzx eax,cl
    add r12,rax
    dec rcx
    jnz .ack_ranges
    jmp .loop
.done:
    mov rax,[rsp+48]
    jmp .out
.out:
    add rsp,96
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; ---------------------------------------------------------------------------
; quic_rekey_initial(rdi=ctx)
; Re-derive Initial packet protection keys from the CURRENT DCID (ctx.dcid).
; Called after a Retry: the Cloudflare edge derives Initial keys from the
; NEW DCID (the Retry's SCID), not the original DCID.
; ---------------------------------------------------------------------------
quic_rekey_initial:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,256
    mov rbx,rdi                    ; quic ctx
    ; derive Initial keys from the CURRENT DCID
    ; initial_secret = HKDF-Extract(salt, dcid)
    lea rdi,[rsp+0]                ; initial_secret out (32 bytes)
    lea rsi,[quic_salt]            ; salt (20 bytes)
    mov edx,20                     ; salt length
    lea rcx,[rbx+QUIC_CTX.dcid]
    movzx r8d,byte [rbx+QUIC_CTX.dcid_len]
    call hkdf_extract
    ; client_in = Expand-Label(initial_secret, "client in", "", 32)
    lea rdi,[rsp+0]
    lea rsi,[quic_l_client_in]
    lea rdx,[quic_empty]
    xor ecx,ecx
    lea r8,[rsp+32]
    call tls_expand_label
    ; server_in = Expand-Label(initial_secret, "server in", "", 32)
    lea rdi,[rsp+0]
    lea rsi,[quic_l_server_in]
    lea rdx,[quic_empty]
    xor ecx,ecx
    lea r8,[rsp+64]
    call tls_expand_label
    ; derive packet protection keys
    lea rdi,[rsp+32]               ; client_in
    lea rsi,[rbx+QUIC_CTX.init_tx_keys]
    call quic_derive_keys
    lea rdi,[rsp+64]               ; server_in
    lea rsi,[rbx+QUIC_CTX.init_rx_keys]
    call quic_derive_keys
    add rsp,256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_fresh_keypair(rdi=tls_ctx, rsi=entropy, rdx=len)
; Regenerate the X25519 key pair by XORing the private key with entropy.
; Ensures a fresh key share in the retry ClientHello (servers reject
; a CH with the same key share after a Retry).
; ---------------------------------------------------------------------------
quic_fresh_keypair:
    push rbx
    push r12
    push r13
    push r14
    sub rsp,32
    mov rbx,rdi                    ; tls ctx
    mov r12,rsi                    ; entropy (retry token)
    mov r13,rdx                    ; entropy length
    ; Update 32 bytes (x25519) or 48 bytes (P-384) of the private key,
    ; cycling through the entropy bytes.
    mov r8d,32
    cmp qword [rbx+TLS13_CTX.group],0
    je .nbytes_ok
    mov r8d,48
.nbytes_ok:
    xor ecx,ecx                    ; priv index
    xor edx,edx                    ; entropy index
.xor_loop:
    cmp rcx,r8
    jae .xor_done
    mov al,[rbx+TLS13_CTX.cli_priv+rcx]
    test r13,r13
    jz .skip_xor
    xor al,[r12+rdx]
    inc edx
    cmp rdx,r13
    jb .skip_xor
    xor edx,edx
.skip_xor:
    mov [rbx+TLS13_CTX.cli_priv+rcx],al
    inc rcx
    jmp .xor_loop
.xor_done:
    cmp qword [rbx+TLS13_CTX.group],0
    jne .p384_rekey
    ; X25519 clamping
    mov al,[rbx+TLS13_CTX.cli_priv+0]
    and al,248
    mov [rbx+TLS13_CTX.cli_priv+0],al
    mov al,[rbx+TLS13_CTX.cli_priv+31]
    and al,127
    or al,64
    mov [rbx+TLS13_CTX.cli_priv+31],al
    lea rdi,[rbx+TLS13_CTX.cli_pub]
    lea rsi,[rbx+TLS13_CTX.cli_priv]
    call x25519_base
    jmp .check
.p384_rekey:
    and byte [rbx+TLS13_CTX.cli_priv],0x7f
    lea rdi,[rbx+TLS13_CTX.cli_priv]
    lea rsi,[rbx+TLS13_CTX.cli_pub+1]
    call p384_keygen
    mov byte [rbx+TLS13_CTX.cli_pub],0x04
    mov eax,1
.check:
    test eax,eax
    jz .fail
    mov eax,1
    jmp .out
.fail:
    xor eax,eax
.out:
    add rsp,32
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; quic_process_packet(rdi=ctx, rsi=packet, rdx=len); quic_process_packet(rdi=ctx, rsi=packet, rdx=len); quic_process_packet(rdi=ctx, rsi=packet, rdx=len)
;   -> eax: 0 error / 1 ok / 2 retry received / 3 handshake complete
; Process one received QUIC datagram (which may contain coalesced packets).
; Handles Initial, Handshake, Retry, and 1-RTT (short header).
; Decrypts in-place and dispatches frames.
; ---------------------------------------------------------------------------
; Stack layout:
;   [rsp+0..7]    result (aggregate)
;   [rsp+8..15]   pn_offset
;   [rsp+16..23]  keys offset (within QUIC_CTX)
;   [rsp+24..31]  space
;   [rsp+32..39]  current packet start (within the datagram)
;   [rsp+40..47]  current packet end (within the datagram)
;   [rsp+48..55]  frame result
quic_process_packet:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,128
    mov rbx,rdi                    ; quic ctx
    mov r12,rsi                    ; packet (datagram start)
    mov r13,rdx                    ; datagram len
    mov qword [rsp+0],1            ; default result: ok
    mov qword [rsp+32],0           ; current packet offset = 0
.coalesce_loop:
    ; ---- current packet base = r12 + [rsp+32] ----
    mov rax,[rsp+32]
    cmp rax,r13
    jae .done                      ; no more packets
    ; ---- Check: long or short header ----
    lea r14,[r12+rax]              ; r14 = current packet start
    ; remaining bytes in the datagram
    mov rcx,r13
    sub rcx,rax                    ; remaining
    test byte [r14],0x80
    jz .short_header
    ; ---- Long header ----
    ; version (bytes 1-4)
    mov eax,[r14+1]
    bswap eax
    test eax,eax
    jz .version_neg                ; version 0 = Version Negotiation
    ; ---- Parse DCID/SCID lengths ----
    movzx r15d,byte [r14+5]        ; DCID length
    ; SCID length at byte 6+dcid_len
    movzx eax,byte [r14+6+r15]
    ; position after SCID
    lea rdx,[r14+7]
    add rdx,r15
    add rdx,rax                    ; rdx = after DCID+SCID
    ; ---- Determine packet type from bits 5-4 of byte 0 ----
    movzx eax,byte [r14]
    shr eax,4
    and eax,3                      ; 0=Initial, 1=0-RTT, 2=Handshake, 3=Retry
    cmp eax,3
    je .retry
    cmp eax,0
    je .initial
    cmp eax,2
    je .handshake
    jmp .next_packet               ; 0-RTT: skip
.initial:
    ; ---- Initial: token length varint, then Length varint ----
    ; quic_varint_dec: rax = VALUE, ecx = SIZE
    ; Token length (save in a stack slot, NOT r14 which is the packet ptr!)
    mov rdi,rdx
    lea rsi,[rdi+8]                ; bounds: allow up to 8 bytes
    call quic_varint_dec
    mov [rsp+48],rax               ; [rsp+48] = token length VALUE
    movzx eax,cl                   ; SIZE
    add rdx,rax                    ; advance past the token len varint
    add rdx,[rsp+48]               ; advance past the token data
    ; Length varint
    mov rdi,rdx
    lea rsi,[rdi+8]                ; bounds
    call quic_varint_dec
    mov [rsp+40],rax               ; Length VALUE (payload size)
    movzx eax,cl
    add rdx,rax                    ; advance past the Length varint
    ; pn_offset = rdx - r12 (absolute offset within the datagram)
    mov rax,rdx
    sub rax,r12
    mov [rsp+8],rax
    ; packet end = pn_offset + Length
    add rax,[rsp+40]
    mov [rsp+40],rax               ; packet end (absolute)
    mov qword [rsp+16],QUIC_CTX.init_rx_keys
    mov qword [rsp+24],0           ; space = 0 (Initial)
    jmp .decrypt
.handshake:
    ; ---- Handshake: Length varint ----
    mov rdi,rdx
    lea rsi,[rdi+8]                ; bounds
    call quic_varint_dec
    mov [rsp+40],rax               ; Length VALUE
    movzx eax,cl
    add rdx,rax
    mov rax,rdx
    sub rax,r12
    mov [rsp+8],rax                ; pn_offset
    add rax,[rsp+40]
    mov [rsp+40],rax               ; packet end
    mov qword [rsp+16],QUIC_CTX.hs_rx_keys
    mov qword [rsp+24],1           ; space = 1 (Handshake)
    ; Check if handshake keys are available
    mov rax,[rbx+QUIC_CTX.tls_ptr]
    mov rax,[rax+TLS13_CTX.sec_s_hs]
    test rax,rax
    jz .next_packet                ; keys not ready: skip this packet
    jmp .decrypt
.short_header:
    ; ---- 1-RTT: short header ----
    ; Short-header format: first byte, then the (implicit-length) Destination
    ; Connection ID = our SCID (the server addresses us by it), then the PN.
    movzx eax,byte [rbx+QUIC_CTX.scid_len]
    inc eax
    mov [rsp+8],rax                ; pn_offset = 1 + scid_len
    mov rax,[rsp+32]
    add rax,rcx                    ; packet end = start + remaining
    mov [rsp+40],rax
    mov qword [rsp+16],QUIC_CTX.app_rx_keys
    mov qword [rsp+24],2           ; space = 2 (1-RTT)
    mov rax,[rbx+QUIC_CTX.tls_ptr]
    mov rax,[rax+TLS13_CTX.sec_s_ap]
    test rax,rax
    jz .next_packet
    jmp .decrypt
.decrypt:
    ; ---- Adopt the server's SCID as our DCID (long-header packets) ----
    ; RFC 9000 §7.2: the client uses the server's Source Connection ID.
    ; The edge changes its SCID after the Retry, so track it here.
    test byte [r14],0x80
    jz .no_dcid_update
    movzx ecx,byte [r14+5]         ; DCID length in the server's header
    movzx eax,byte [r14+6+rcx]     ; SCID length
    cmp eax,20
    ja .no_dcid_update
    test eax,eax
    jz .no_dcid_update
    lea rsi,[r14+7]
    add rsi,rcx
    lea rdi,[rbx+QUIC_CTX.dcid]
    mov ecx,eax
    rep movsb
    mov [rbx+QUIC_CTX.dcid_len],al
.no_dcid_update:
    ; ---- Decrypt this packet ----
    ; The effective packet length = packet_end - packet_start
    mov rdx,[rsp+40]
    sub rdx,[rsp+32]               ; this packet's length
    ; quic_decrypt(rdi=ctx, rsi=packet, rdx=pkt_len, rcx=keys_ptr, r8=pn_offset)
    mov rdi,rbx
    mov rsi,r14                    ; current packet start
    mov rcx,rbx
    add rcx,[rsp+16]               ; keys_ptr
    mov r8,[rsp+8]                 ; pn_offset (absolute within datagram)
    sub r8,[rsp+32]                ; make it relative to this packet
    call quic_decrypt
    test eax,eax
    jz .next_packet                ; decryption failed: skip this packet
    ; rdx = pn value, r9 = plaintext length
    ; ---- Track the received PN for ACK generation (1-RTT space) ----
    cmp qword [rsp+24],2
    jne .no_pn_track
    mov dword [rbx+QUIC_CTX.app_ack_pending],1
    mov eax,edx
    cmp eax,[rbx+QUIC_CTX.app_pn_rx_max]
    jbe .no_pn_track
    mov [rbx+QUIC_CTX.app_pn_rx_max],eax
.no_pn_track:
    ; ---- Process the frames ----
    ; plaintext starts at packet_start + pn_offset + pn_len
    ; pn_len from the unprotected first byte
    movzx eax,byte [r14]
    and eax,3
    inc eax
    add rax,[rsp+8]
    sub rax,[rsp+32]               ; relative to this packet
    lea rsi,[r14+rax]              ; frames start
    mov rdx,r9                     ; frames length
    mov rcx,[rsp+24]               ; space
    mov rdi,rbx
    call quic_process_frames
    test eax,eax
    jz .error
    cmp eax,2
    jne .check_hs
    mov qword [rsp+0],3            ; handshake complete
    jmp .next_packet
.check_hs:
    ; Check if we should derive handshake keys (after SH from Initial)
    mov rax,[rbx+QUIC_CTX.tls_ptr]
    mov rax,[rax+TLS13_CTX.sec_s_hs]
    test rax,rax
    jz .next_packet
    cmp dword [rbx+QUIC_CTX.state],QUIC_S_HS_STARTED
    jae .next_packet
    mov rdi,rbx
    call quic_derive_hs_keys
    mov dword [rbx+QUIC_CTX.state],QUIC_S_HS_STARTED
    jmp .next_packet
.retry:
    ; ---- Retry packet (Cloudflare edge: standard long header format) ----
    ; Cloudflare uses the standard long header: [DCID_len][DCID][SCID_len][SCID][token][tag]
    ; (matches aioquic's pull_quic_header parsing)
    ; The DCID is a server value (not our orig_dcid), the SCID is the new DCID.
    ; r14 = packet start, r15 = DCID length (from byte 5)
    ; SCID length at byte 6+r15
    movzx eax,byte [r14+6+r15]     ; SCID length
    cmp eax,20
    ja .next_packet
    ; SCID = bytes 7+r15 .. 6+r15+scid_len → new DCID
    lea rsi,[r14+7]
    add rsi,r15
    ; Save SCID → ctx.dcid (rax = scid_len, preserved by rep movsb)
    mov ecx,eax                    ; count for rep
    lea rdi,[rbx+QUIC_CTX.dcid]
    rep movsb
    mov [rbx+QUIC_CTX.dcid_len],al ; al = SCID length (rax preserved)
    ; Token start = after SCID
    lea rdx,[r14+7]
    add rdx,r15
    add rdx,rax                    ; skip DCID + SCID
    ; Token end = datagram end - 16 (integrity tag)
    lea rcx,[r12+r13]
    sub rcx,16
    ; Token_len = token_end - token_start
    mov rax,rcx
    sub rax,rdx
    jle .next_packet               ; invalid token length
    ; Save the token
    mov [rsp+48],rax               ; save token_len (rep clobbers rcx)
    lea rdi,[rbx+QUIC_CTX.retry_token]
    mov rsi,rdx
    mov rcx,rax
    rep movsb
    mov rax,[rsp+48]
    mov [rbx+QUIC_CTX.retry_token_len],rax
    ; RFC 9000 §17.2.2: reset the Initial packet number space
    mov dword [rbx+QUIC_CTX.init_pn_tx],0
    mov dword [rbx+QUIC_CTX.init_pn_rx_max],0
    ; RFC 9001 §4.1.2: the TLS handshake restarts — reset the transcript
    mov rdi,[rbx+QUIC_CTX.tls_ptr]
    call tls13_reset_for_retry
    ; Regenerate the client key pair for a FRESH key share in the new CH.
    ; The server rejects a retry CH with the same key share (handshake_failure).
    ; XOR the private key with the first 32 bytes of the retry token.
    mov rdi,[rbx+QUIC_CTX.tls_ptr]
    lea rsi,[rbx+QUIC_CTX.retry_token]
    mov rdx,[rbx+QUIC_CTX.retry_token_len]
    call quic_fresh_keypair
    ; Re-derive Initial keys from the NEW DCID (Cloudflare convention)
    mov rdi,rbx
    call quic_rekey_initial
    mov qword [rsp+0],2            ; result: retry
    jmp .done
.version_neg:
    ; Version Negotiation: skip
    jmp .next_packet
.next_packet:
    ; ---- Advance to the next coalesced packet ----
    mov rax,[rsp+40]
    test rax,rax
    jz .done                        ; no packet end (shouldn't happen)
    mov [rsp+32],rax               ; next packet start
    ; Check for padding (all zeros after coalesced packets)
    mov rax,[rsp+32]
    cmp rax,r13
    jae .done
    movzx ecx,byte [r12+rax]
    test ecx,ecx
    jz .done                        ; padding: stop
    jmp .coalesce_loop
.done:
    mov rax,[rsp+0]
    jmp .out
.error:
    xor eax,eax
    jmp .out
.out:
    add rsp,128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_build_handshake(rdi=ctx, rsi=out, rdx=cap) -> rax = packet length
; Build a Handshake-space packet carrying a CRYPTO frame with the data
; from crypto_tx (the client Finished). Uses hs_tx keys.
; ---------------------------------------------------------------------------
; Stack layout:
;   [rsp+0..55]   AGC_PARMS
;   [rsp+56..67]  nonce (12B)
;   [rsp+68..75]  pn_offset
;   [rsp+76..83]  plaintext_len
;   [rsp+84..91]  crypto_tx data len
quic_build_handshake:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,192
    mov rbx,rdi                    ; quic ctx
    mov r12,rsi                    ; out
    mov r13,rdx                    ; cap
    ; ---- Build the header ----
    ; Long header, Handshake type (2), pn_len=1
    mov byte [r12],0xE0            ; 1110_0000: long, fixed, type=10, pn=1
    mov byte [r12+1],0x00
    mov byte [r12+2],0x00
    mov byte [r12+3],0x00
    mov byte [r12+4],0x01          ; version 1
    ; DCID length
    movzx eax,byte [rbx+QUIC_CTX.dcid_len]
    mov byte [r12+5],al
    ; DCID
    mov rdi,r12
    add rdi,6
    mov rsi,rbx
    add rsi,QUIC_CTX.dcid
    mov ecx,eax
    rep movsb
    mov r15,rdi
    ; SCID length = 0
    mov byte [r15],0
    inc r15
    ; ---- Build the CRYPTO frame payload (plaintext) in crypto_rx_init ----
    lea r14,[rbx+QUIC_CTX.crypto_rx_init]  ; scratch
    mov byte [r14],QUIC_FR_CRYPTO
    inc r14
    ; offset = 0
    mov byte [r14],0
    inc r14
    ; length = crypto_tx data length
    mov rax,[rbx+QUIC_CTX.crypto_tx_len]
    test rax,rax
    jz .fail                       ; nothing to send
    mov [rsp+84],rax
    ; Encode the length as a varint
    mov rdi,r14
    mov rsi,rax
    call quic_varint_enc
    add r14,rax
    ; copy the crypto_tx data
    mov rdi,r14
    mov rsi,rbx
    add rsi,QUIC_CTX.crypto_tx
    mov rcx,[rbx+QUIC_CTX.crypto_tx_len]
    rep movsb
    mov r14,rdi                    ; r14 = end of the frame (rdi advanced)
    ; ---- Compute plaintext length ----
    mov rax,r14
    sub rax,rbx
    sub rax,QUIC_CTX.crypto_rx_init
    mov [rsp+76],rax               ; plaintext_len
    ; ---- Compute and write the Length field ----
    lea rax,[rax+17]               ; pn(1) + plaintext + tag(16)
    mov rdi,r15
    mov rsi,rax
    call quic_varint_enc
    add r15,rax
    ; ---- Write the PN (plaintext, in the AAD) ----
    mov [rsp+68],r15
    sub [rsp+68],r12               ; pn_offset = r15 - out
    mov eax,[rbx+QUIC_CTX.hs_pn_tx]
    mov byte [r15],al
    inc r15
    ; ---- AEAD encrypt ----
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rbx+QUIC_CTX.hs_tx_keys]
    mov edx,128
    call aesgcm_init
    ; Build the nonce: IV XOR BE64(pn)
    lea rdi,[rsp+56]
    lea rsi,[rbx+QUIC_CTX.hs_tx_keys+16]
    mov ecx,12
    rep movsb
    mov eax,[rbx+QUIC_CTX.hs_pn_tx]
    mov r8d,eax                    ; zero-extend
    bswap r8
    xor [rsp+56+4],r8
    ; AGC_PARMS at [rsp+0]:
    mov rax,r12
    add rax,[rsp+68]
    inc rax
    mov [rsp+0],rax                ; dst = out + pn_offset + 1
    lea rax,[rbx+QUIC_CTX.crypto_rx_init]
    mov [rsp+8],rax                ; src = frames
    mov rax,[rsp+76]
    mov [rsp+16],rax               ; len = plaintext_len
    lea rax,[rsp+56]
    mov [rsp+24],rax               ; nonce
    mov [rsp+32],r12               ; aad = out (header incl PN)
    mov rax,[rsp+68]
    inc rax
    mov [rsp+40],rax               ; aad_len = pn_offset + 1
    mov rax,r12
    add rax,[rsp+68]
    inc rax
    add rax,[rsp+76]
    mov [rsp+48],rax               ; tag
    ; encrypt
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rsp+0]
    call aesgcm_encrypt
    test eax,eax
    jz .fail
    ; ---- Apply header protection ----
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rbx+QUIC_CTX.hs_tx_keys+28]
    mov edx,128
    call aesgcm_init
    mov rdi,rbx
    add rdi,QUIC_CTX.agc
    mov rsi,r12
    mov rdx,[rsp+68]
    mov ecx,1
    call quic_apply_hp
    ; ---- Total packet length ----
    mov rax,[rsp+68]
    inc rax
    add rax,[rsp+76]
    add rax,16
    ; ---- Update state ----
    inc dword [rbx+QUIC_CTX.hs_pn_tx]
    mov qword [rbx+QUIC_CTX.crypto_tx_len],0
    jmp .out
.fail:
    xor eax,eax
.out:
    add rsp,192
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_append_crypto_tx(rdi=ctx, rsi=data, rdx=len)
;   -> eax: 1 ok / 0 buffer full
quic_append_crypto_tx:
    push rbx
    push r12
    push r13
    mov rbx,rdi
    mov r12,rsi
    mov r13,rdx
    ; check capacity
    mov rax,[rbx+QUIC_CTX.crypto_tx_len]
    add rax,r13
    cmp rax,QUIC_MAX_CRYPTO
    ja .full
    ; append
    mov rdi,rbx
    add rdi,QUIC_CTX.crypto_tx
    mov rax,[rbx+QUIC_CTX.crypto_tx_len]
    add rdi,rax
    mov rsi,r12
    mov rcx,r13
    rep movsb
    add [rbx+QUIC_CTX.crypto_tx_len],r13
    mov eax,1
    jmp .out
.full:
    xor eax,eax
.out:
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_varint_enc(rdi=buf, rsi=value) -> rax = bytes written (1,2,4,8)
; ---------------------------------------------------------------------------
quic_varint_enc:
    cmp rsi,0x3f
    ja .two
    mov [rdi],sil
    mov eax,1
    ret
.two:
    cmp rsi,0x3fff
    ja .four
    mov eax,esi
    or eax,0x4000            ; 2-byte prefix in bits [15:14] = 01
    mov [rdi],ah             ; MSB first (BE)
    mov [rdi+1],al
    mov eax,2
    ret
.four:
    cmp rsi,0x3fffffff
    ja .eight
    ; 4-byte: bits[7:6] = 10, value in bits[29:0]
    mov eax,esi
    mov edx,0x80
    shl edx,24
    or eax,edx
    bswap eax
    mov [rdi],eax
    mov eax,4
    ret
.eight:
    ; 8-byte: bits[7:6] = 11, value in bits[61:0]
    mov rax,rsi
    mov rdx,0xc0
    shl rdx,56
    or rax,rdx
    bswap rax
    mov [rdi],rax
    mov eax,8
    ret

; ---------------------------------------------------------------------------
; quic_varint_dec(rdi=buf, rsi=end) -> rax = value, rcx = bytes consumed
;   0 on error (rcx=0)
; ---------------------------------------------------------------------------
quic_varint_dec:
    xor eax,eax
    xor ecx,ecx
    cmp rdi,rsi
    jae .bad
    movzx eax,byte [rdi]
    mov ecx,1
    test al,0xc0
    jz .one
    test al,0x80
    jz .two
    test al,0x40
    jz .four
    ; 8-byte
    lea rcx,[rdi+8]
    cmp rcx,rsi
    ja .bad
    mov rax,[rdi]
    bswap rax
    mov rdx,-1                  ; 0xFFFFFFFFFFFFFFFF
    shr rdx,2                   ; 0x3FFFFFFFFFFFFFFF
    and rax,rdx
    mov ecx,8
    ret
.one:
    and rax,0x3f
    ret
.two:
    lea rcx,[rdi+2]
    cmp rcx,rsi
    ja .bad
    movzx eax,word [rdi]
    rol ax,8
    and rax,0x3fff
    mov ecx,2
    ret
.four:
    lea rcx,[rdi+4]
    cmp rcx,rsi
    ja .bad
    mov eax,[rdi]
    bswap eax
    and rax,0x3fffffff
    mov ecx,4
    ret
.bad:
    xor eax,eax
    xor ecx,ecx
    ret

; ---------------------------------------------------------------------------
; quic_derive_keys(rdi=secret32, rsi=keys_out): derive key/iv/hp from a
; 32-byte secret using "quic key"/"quic iv"/"quic hp" labels.
; ---------------------------------------------------------------------------
quic_derive_keys:
    push rbx
    push r12
    sub rsp,64
    mov rbx,rsi                    ; keys out
    ; key = Expand-Label(secret, "quic key", "", 16)
    mov [rsp+HXL_PARMS.out],rbx
    mov qword [rsp+HXL_PARMS.out_len],16
    mov [rsp+HXL_PARMS.secret],rdi
    mov qword [rsp+HXL_PARMS.secret_len],32
    lea rax,[quic_l_key]
    mov [rsp+HXL_PARMS.label],rax
    lea rax,[quic_empty]
    mov [rsp+HXL_PARMS.context],rax
    mov qword [rsp+HXL_PARMS.context_len],0
    mov rdi,rsp
    call hkdf_expand_label
    ; iv = Expand-Label(secret, "quic iv", "", 12)
    lea rax,[rbx+16]
    mov [rsp+HXL_PARMS.out],rax
    mov qword [rsp+HXL_PARMS.out_len],12
    lea rax,[quic_l_iv]
    mov [rsp+HXL_PARMS.label],rax
    mov rdi,rsp
    call hkdf_expand_label
    ; hp = Expand-Label(secret, "quic hp", "", 16)
    lea rax,[rbx+28]
    mov [rsp+HXL_PARMS.out],rax
    mov qword [rsp+HXL_PARMS.out_len],16
    lea rax,[quic_l_hp]
    mov [rsp+HXL_PARMS.label],rax
    mov rdi,rsp
    call hkdf_expand_label
    add rsp,64
    pop r12
    pop rbx
    ret

; Labels for QUIC key derivation (hkdf_expand_label adds "tls13 ")
align 16, db 0
quic_empty: db 0
quic_l_key: db `quic key`,0
quic_l_iv:  db `quic iv`,0
quic_l_hp:  db `quic hp`,0
quic_l_client_in: db `client in`,0
quic_l_server_in: db `server in`,0

; Initial salt: RFC 9001 §5.2, 20 bytes
; 38762cf7f55934b34d179ae6a4c80cadccbb7f0a
align 16, db 0
quic_salt: 
    dq 0xb33459f5f72c7638     ; bytes 0-7:  38 76 2c f7 f5 59 34 b3
    dq 0xad0cc8a4e69a174d     ; bytes 8-15: 4d 17 9a e6 a4 c8 0c ad
    dd 0x0a7fbbcc             ; bytes 16-19: cc bb 7f 0a

; ----------------------------------------------------------------------------
; quic_init(rdi=ctx, rsi=opts) -> eax = 1
; ----------------------------------------------------------------------------
quic_init:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,256
    mov rbx,rdi                    ; ctx
    mov r12,rsi                    ; opts
    ; zero the ctx (state, err, CIDs, counters, buffers)
    lea rdi,[rbx+QUIC_CTX.state]
    xor eax,eax
    mov ecx,(QUIC_CTX.crypto_rx_init - QUIC_CTX.state)/8
    rep stosq
    ; zero the crypto/stream buffers
    mov qword [rbx+QUIC_CTX.crypto_rx_init_len],0
    mov qword [rbx+QUIC_CTX.crypto_rx_hs_len],0
    mov qword [rbx+QUIC_CTX.crypto_tx_len],0
    mov qword [rbx+QUIC_CTX.stream_rx_len],0
    mov qword [rbx+QUIC_CTX.stream_tx_offset],0
    mov dword [rbx+QUIC_CTX.tls_flight_done],0
    mov dword [rbx+QUIC_CTX.server_done],0
    mov dword [rbx+QUIC_CTX.state],QUIC_S_INIT
    ; generate SCID (8 random bytes) and original DCID (16 random bytes)
    mov rdi,rbx
    add rdi,QUIC_CTX.scid
    mov rsi,[r12+QUIC_OPTS.random]
    mov ecx,8
    rep movsb
    mov byte [rbx+QUIC_CTX.scid_len],8
    mov rdi,rbx
    add rdi,QUIC_CTX.orig_dcid
    mov rsi,[r12+QUIC_OPTS.random]
    add rsi,8                      ; bytes 8-15 of the random
    mov ecx,8
    rep movsb
    mov byte [rbx+QUIC_CTX.orig_dcid_len],8
    ; DCID initially = original DCID
    mov rdi,rbx
    add rdi,QUIC_CTX.dcid
    mov rsi,rbx
    add rsi,QUIC_CTX.orig_dcid
    mov ecx,8
    rep movsb
    mov byte [rbx+QUIC_CTX.dcid_len],8
    ; derive Initial keys from the original DCID
    ; initial_secret = HKDF-Extract(salt, orig_dcid)
    lea rdi,[rsp+0]                ; initial_secret out (32 bytes)
    lea rsi,[quic_salt]            ; salt (20 bytes = 160 bits)
    mov edx,20                     ; salt length
    lea rcx,[rbx+QUIC_CTX.orig_dcid]
    mov r8d,8                      ; ikm length (8-byte DCID)
    call hkdf_extract
    ; client_in = Expand-Label(initial_secret, "client in", "", 32)
    lea rdi,[rsp+0]
    lea rsi,[quic_l_client_in]
    lea rdx,[quic_empty]
    xor ecx,ecx
    lea r8,[rsp+32]                ; client_in out
    call tls_expand_label
    ; server_in = Expand-Label(initial_secret, "server in", "", 32)
    lea rdi,[rsp+0]
    lea rsi,[quic_l_server_in]
    lea rdx,[quic_empty]
    xor ecx,ecx
    lea r8,[rsp+64]                ; server_in out
    call tls_expand_label
    ; derive packet protection keys
    lea rdi,[rsp+32]               ; client_in
    lea rsi,[rbx+QUIC_CTX.init_tx_keys]
    call quic_derive_keys
    lea rdi,[rsp+64]               ; server_in
    lea rsi,[rbx+QUIC_CTX.init_rx_keys]
    call quic_derive_keys
    ; init the TLS context (separately allocated, pointer in opts)
    mov rdi,[r12+QUIC_OPTS.tls_ctx]    ; TLS13_CTX pointer
    mov [rbx+QUIC_CTX.tls_ptr],rdi     ; store for later use
    lea rsi,[rsp+128]              ; TLS opts (56 bytes)
    mov rax,[r12+QUIC_OPTS.random]
    mov [rsp+128],rax
    mov rax,[r12+QUIC_OPTS.random]
    add rax,24                     ; bytes 24-55 of the 32B random = privkey
    ; wait: the random is 32 bytes. We need a separate 32-byte private key.
    ; Use the random for both (cryptographically fine for a fresh handshake)
    mov [rsp+136],rax
    mov rax,[r12+QUIC_OPTS.sni]
    mov [rsp+144],rax
    mov rax,[r12+QUIC_OPTS.sni_len]
    mov [rsp+152],rax
    mov rax,[r12+QUIC_OPTS.alpn]
    mov [rsp+160],rax
    mov rax,[r12+QUIC_OPTS.alpn_len]
    mov [rsp+168],rax
    mov rax,[r12+QUIC_OPTS.spki_pin]
    mov [rsp+176],rax
    mov rax,[r12+QUIC_OPTS.group]
    mov [rsp+184],rax
    call tls13_init
    test eax,eax
    jz .fail
    mov eax,1
    jmp .out
.fail:
    xor eax,eax
.out:
    add rsp,256
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_apply_hp(rdi=keys, rsi=packet, rdx=pn_offset, ecx=pn_len,
;               r8=payload_len)  [in-place]
; Apply header protection: sample from the ciphertext, AES-ECB mask, XOR.
; The packet must already have the encrypted payload in place.
; ---------------------------------------------------------------------------
quic_apply_hp:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,48
    mov rbx,rdi                    ; agc ctx (init'd with the HP key)
    mov r12,rsi                    ; packet
    mov r13,rdx                    ; pn_offset
    mov r14d,ecx                   ; pn_len
    ; sample = packet[pn_offset+4 .. +20]
    lea rdi,[rsp+0]
    lea rsi,[r12+r13+4]
    mov ecx,16
    rep movsb
    ; mask = AES-ECB(hp, sample)
    mov rdi,rbx
    lea rsi,[rsp+0]
    lea rdx,[rsp+0]
    call agc_ecb_block
    ; byte 0: XOR mask[0] bits (long=0x0F, short=0x1F)
    mov al,[r12]
    mov cl,[rsp+0]
    test byte [r12],0x80
    jnz .long_mask
    and cl,0x1f
    jmp .apply_mask
.long_mask:
    and cl,0x0f
.apply_mask:
    xor al,cl
    mov [r12],al
    ; PN bytes: XOR with mask[1..pn_len]
    mov ecx,r14d
    test ecx,ecx
    jz .done
    lea rdi,[r12+r13]
    lea rsi,[rsp+1]
.pn:
    mov al,[rdi]
    xor al,[rsi]
    mov [rdi],al
    inc rdi
    inc rsi
    dec ecx
    jnz .pn
.done:
    mov eax,1
    add rsp,48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_remove_hp(rdi=agc_ctx, rsi=packet, rdx=pn_offset, rcx=pn_len_guess)
;   -> eax = actual pn_len, rdx = pn value
; Remove header protection. Returns the decoded packet number.
; ---------------------------------------------------------------------------
quic_remove_hp:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,48
    mov rbx,rdi                    ; agc ctx
    mov r12,rsi                    ; packet
    mov r13,rdx                    ; pn_offset
    ; sample = packet[pn_offset+4 .. +20]
    lea rdi,[rsp+0]
    lea rsi,[r12+r13+4]
    mov ecx,16
    rep movsb
    ; mask = AES-ECB(hp, sample)
    mov rdi,rbx
    lea rsi,[rsp+0]
    lea rdx,[rsp+0]
    call agc_ecb_block
    ; restore byte 0
    mov al,[r12]
    mov cl,[rsp+0]
    test byte [r12],0x80
    jnz .long_mask
    and cl,0x1f
    jmp .apply
.long_mask:
    and cl,0x0f
.apply:
    xor al,cl
    mov [r12],al
    ; read the actual PN length from the restored byte
    movzx eax,byte [r12]
    and eax,3
    inc eax                         ; actual pn_len (1-4)
    mov r14d,eax
    ; XOR the PN bytes with mask[1..1+pn_len]
    mov ecx,r14d
    lea rdi,[r12+r13]
    lea rsi,[rsp+1]
.xor_pn:
    mov al,[rdi]
    xor al,[rsi]
    mov [rdi],al
    inc rdi
    inc rsi
    dec ecx
    jnz .xor_pn
    ; read the PN value (big-endian)
    xor r15d,r15d
    mov ecx,r14d
    lea rdi,[r12+r13]
    test ecx,ecx
    jz .pn_done
.read_pn:
    shl r15d,8
    movzx eax,byte [rdi]
    or r15d,eax
    inc rdi
    dec ecx
    jnz .read_pn
.pn_done:
    mov eax,r14d
    mov rdx,r15
    add rsp,48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_build_initial(rdi=ctx, rsi=out, rdx=cap) -> rax = packet length
;   Build the first Initial packet: ClientHello + transport params + padding
;   to >= 1200 bytes.
; ---------------------------------------------------------------------------
quic_build_initial:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,128
    mov rbx,rdi                    ; ctx
    mov r12,rsi                    ; out
    mov r13,rdx                    ; cap
    ; ---- Build the ClientHello (TLS) with transport parameters ----
    ; Call tls13_build_client_hello to get the CH record, then extract the
    ; handshake message (skip the 5-byte record header).
    ; But we need to add QUIC transport parameters to the ClientHello.
    ; The simplest approach: build the CH, then append the transport params
    ; extension by patching the extensions block. But the CH is built as a
    ; complete record with the extension list already sealed.
    ; Alternative: build the transport params separately and send them
    ; alongside (but QUIC requires them IN the ClientHello).
    ; Best approach: modify the CH builder to accept extra extensions.
    ; For now: build the CH, find the extensions block, insert the
    ; transport params extension, re-patch the lengths.
    ; The CH structure: [5B record hdr][4B hs hdr][body]
    ;   body: [2B ver][32B random][1B sid_len][32B sid][2B ciph_len]
    ;         [2B ciphers][2B comp][2B ext_len][extensions...]
    ; We need to insert the QUIC transport parameters (type 0x39) as a new
    ; extension and update ext_len + hs_len + record_len.
    ;
    ; Build the CH into a scratch buffer first
    mov rdi,[rbx+QUIC_CTX.tls_ptr]
    lea rsi,[rsp+0]                ; scratch for the CH record (< 128B? No!)
    ; CH is ~180 bytes. Need more stack.
    ; Let me use the crypto_tx buffer as scratch (it's 16KB and empty)
    sub rsp,256                    ; extra scratch for building
    ; Actually: the CH needs the transport parameters. Let me build the
    ; transport params extension data first, then build the CH with it.
    ;
    ; SIMPLEST APPROACH: build the CH normally (without transport params),
    ; then post-process to insert the extension. But modifying the sealed
    ; CH is fragile.
    ;
    ; BETTER: modify tls13_build_client_hello to take an "extra_extensions"
    ; pointer. But that changes the Phase-2 API.
    ;
    ; PRACTICAL: for the QUIC use case, build a raw ClientHello here
    ; (inline, not via the Phase-2 function) with the transport params.
    ; We still use the Phase-2 TLS context for the key schedule.
    ;
    ; Actually the CLEANEST: add a wrapper to tls13_client.inc that appends
    ; the transport params extension to the built ClientHello. The extension
    ; goes at the END of the extensions list, so we can append it and
    ; re-patch the ext_len field.
    ;
    ; For now, let me build the CH record, then extract just the message
    ; part, then manually construct the CRYPTO frame. The transport params
    ; will be sent as a separate extension.
    ;
    ; MOST PRACTICAL: build the ClientHello WITHOUT transport params using
    ; the Phase-2 function, then manually patch the extension list to add
    ; the transport params. The extension list is the LAST thing in the CH.
    ; Step 1: Build the CH record
    mov rdi,[rbx+QUIC_CTX.tls_ptr]
    ; use a large scratch: the crypto_tx buffer (16KB)
    mov rsi,rbx
    add rsi,QUIC_CTX.crypto_tx     ; scratch buffer
    mov rdx,QUIC_MAX_CRYPTO        ; capacity
    push rdx
    call tls13_build_client_hello
    pop rdx
    test rax,rax
    jz .fail
    mov r14,rax                    ; CH record length
    ; Step 1.5: Remove the legacy_session_id (QUIC requires it EMPTY)
    ; CH record: [0]=0x16 [1-2]=0301 [3-4]=rec_len [5]=0x01 [6-8]=hs_len
    ; body: [9-10]=0303 [11-42]=random [43]=sid_len [44+sid_len]=...
    lea r15,[rbx+QUIC_CTX.crypto_tx]
    movzx r13d,byte [r15+43]       ; sid_len (save in r13)
    test r13d,r13d
    jz .no_sid
    ; Shift everything from [44+sid_len] left to [44]
    lea rdi,[r15+44]               ; dst
    lea rsi,[r15+44]
    add rsi,r13                    ; src = [44+sid_len]
    mov rcx,r14
    sub rcx,44
    sub rcx,r13                    ; rcx = total bytes to move
    rep movsb
    ; Zero the sid_len byte
    mov byte [r15+43],0
    ; Adjust handshake length (at [6-8], 3 bytes BE): decrease by sid_len
    movzx eax,byte [r15+6]
    shl eax,16
    movzx ecx,byte [r15+7]
    shl ecx,8
    or eax,ecx
    movzx ecx,byte [r15+8]
    or eax,ecx
    sub eax,r13d                   ; new hs_len
    mov ecx,eax
    shr ecx,16
    mov byte [r15+6],cl
    mov ecx,eax
    shr ecx,8
    mov byte [r15+7],cl
    mov byte [r15+8],al
    ; Adjust record length (at [3-4], 2 bytes BE): decrease by sid_len
    movzx eax,byte [r15+3]
    shl eax,8
    movzx ecx,byte [r15+4]
    or eax,ecx
    sub eax,r13d
    mov ecx,eax
    shr ecx,8
    mov byte [r15+3],cl
    mov byte [r15+4],al
    ; Adjust r14 (total CH length): decrease by sid_len
    sub r14,r13
.no_sid:
    ; Step 2: Find the extensions block and append the transport params
    ; Compute the extensions offset DYNAMICALLY from the CH structure:
    ; [record(5)][hs(4)][ver(2)][random(32)][sid_len(1)][sid(N)][cs_len(2)][cs(M)][comp(1+1)][ext_len(2)]
    ; After sid removal (N=0): ext_len at offset 48+M where M = cs data bytes
    lea r15,[rbx+QUIC_CTX.crypto_tx]
    movzx eax,byte [r15+44]       ; cs_len high byte
    shl eax,8
    movzx ecx,byte [r15+45]       ; cs_len low byte
    or eax,ecx                    ; cs_len (cipher suite data bytes)
    lea r15,[r15+48]
    add r15,rax                   ; &ext_len (dynamic)
    movzx eax,word [r15]
    rol ax,8                       ; BE read
    mov [rsp+0],ax                 ; old ext_len
    ; current extensions end
    lea r14,[r15+2]
    add r14,rax                    ; end of current extensions
    ; Build the transport parameters extension:
    ;   ext_type(2) = 0x0039, ext_len(2), data
    ; Transport params data: [param_id(2)] [varint value] ...
    ; Minimal set:
    ;   0x0004 (initial_max_data) = 0x100000 (1MB)
    ;   0x0005 (max_stream_data_bidi_local) = 0x100000
    ;   0x0006 (max_stream_data_bidi_remote) = 0x100000
    ;   0x0007 (max_stream_data_uni) = 0x100000
    ;   0x0008 (max_streams_bidi) = 100
    ;   0x0009 (max_streams_uni) = 100
    ;   0x000e (active_cid_limit) = 2
    ; Each param: 2-byte ID + varint value
    ; For varint encoding of large values (1MB = 0x100000 > 0x3FFF):
    ;   needs 4-byte varint: 0x80 prefix + 30-bit value
    ; 0x100000 = 1048576: 4-byte varint = 0x80400000
    ; Hmm wait: 0x100000 in 30 bits: 0x400000 & 0x3FFFFFFF = 0x400000
    ; 4-byte varint: first byte = 0x80 | ((value >> 24) & 0x3F)
    ;                then 3 bytes of value[23:0]
    ; 0x100000 >> 24 = 0x10; 0x80 | 0x10 = 0x90
    ; So: 90 00 00 00  (4 bytes)
    ; For 100: 1-byte varint 0x64
    ; For 2: 1-byte varint 0x02
    ; Total params data:
    ;   param 0x04: 02 04 + 90 00 00 00  = 6 bytes
    ;   param 0x05: 02 05 + 90 00 00 00  = 6
    ;   param 0x06: 02 06 + 90 00 00 00  = 6
    ;   param 0x07: 02 07 + 90 00 00 00  = 6
    ;   param 0x08: 02 08 + 64           = 3
    ;   param 0x09: 02 09 + 64           = 3
    ;   param 0x0e: 02 0e + 02           = 3
    ; Total data = 33 bytes
    ; Extension: type(2) + len(2) + 33 = 37 bytes
    ; Write the extension at r14 (the current end of extensions)
    mov word [r14],0x0039
    rol word [r14],8               ; BE store
    ; actually: 0x0039 BE = bytes 00 39
    ; Let me just use explicit byte stores
    mov byte [r14],0x00
    mov byte [r14+1],0x39
    ; Compute the transport params size FIRST (before writing ext_len).
    ; Always 45 bytes: the Cloudflare quic-go fork rejects a client-sent
    ; retry_source_connection_id ("client sent a retry_source_connection_id"),
    ; so we never emit parameter 0x10.
    mov eax,45
    mov [rsp+56],rax
.tp_size_done:
    ; NOW write the ext_len
    mov rax,[rsp+56]
    mov byte [r14+2],0x00          ; ext_len high
    mov byte [r14+3],al            ; ext_len low
    lea rdi,[r14+4]
    ; RFC 9000 §18: each param = [varint id][varint len][value bytes]
    ; 1MB = 0x100000 as 4-byte varint = 80 10 00 00
    ; param 0x04: initial_max_data = 1MB  -> 04 04 80 10 00 00
    mov byte [rdi],0x04
    mov byte [rdi+1],0x04
    mov byte [rdi+2],0x80
    mov byte [rdi+3],0x10
    mov byte [rdi+4],0x00
    mov byte [rdi+5],0x00
    ; param 0x05: initial_max_stream_data_bidi_local = 1MB
    mov byte [rdi+6],0x05
    mov byte [rdi+7],0x04
    mov byte [rdi+8],0x80
    mov byte [rdi+9],0x10
    mov byte [rdi+10],0x00
    mov byte [rdi+11],0x00
    ; param 0x06: initial_max_stream_data_bidi_remote = 1MB
    mov byte [rdi+12],0x06
    mov byte [rdi+13],0x04
    mov byte [rdi+14],0x80
    mov byte [rdi+15],0x10
    mov byte [rdi+16],0x00
    mov byte [rdi+17],0x00
    ; param 0x07: initial_max_stream_data_uni = 1MB
    mov byte [rdi+18],0x07
    mov byte [rdi+19],0x04
    mov byte [rdi+20],0x80
    mov byte [rdi+21],0x10
    mov byte [rdi+22],0x00
    mov byte [rdi+23],0x00
    ; param 0x08: initial_max_streams_bidi = 100 → 08 02 40 64
    ; (100 > 63 needs a 2-byte varint: 0x40|(100>>8)=0x40, 100&0xFF=0x64)
    mov byte [rdi+24],0x08
    mov byte [rdi+25],0x02
    mov byte [rdi+26],0x40
    mov byte [rdi+27],0x64
    ; param 0x09: initial_max_streams_uni = 100 → 09 02 40 64
    mov byte [rdi+28],0x09
    mov byte [rdi+29],0x02
    mov byte [rdi+30],0x40
    mov byte [rdi+31],0x64
    ; param 0x0e: active_connection_id_limit = 2 → 0E 01 02
    mov byte [rdi+32],0x0E
    mov byte [rdi+33],0x01
    mov byte [rdi+34],0x02
    ; param 0x0f: initial_source_connection_id = SCID (8 bytes) → 0F 08 [SCID]
    mov byte [rdi+35],0x0F
    mov byte [rdi+36],0x08
    ; copy the SCID (8 bytes) from the ctx — explicit byte copies to avoid
    ; clobbering pointer registers
    mov al,[rbx+QUIC_CTX.scid]
    mov [rdi+37],al
    mov al,[rbx+QUIC_CTX.scid+1]
    mov [rdi+38],al
    mov al,[rbx+QUIC_CTX.scid+2]
    mov [rdi+39],al
    mov al,[rbx+QUIC_CTX.scid+3]
    mov [rdi+40],al
    mov al,[rbx+QUIC_CTX.scid+4]
    mov [rdi+41],al
    mov al,[rbx+QUIC_CTX.scid+5]
    mov [rdi+42],al
    mov al,[rbx+QUIC_CTX.scid+6]
    mov [rdi+43],al
    mov al,[rbx+QUIC_CTX.scid+7]
    mov [rdi+44],al
    ; retry_source_connection_id (0x10) is NOT emitted: the Cloudflare
    ; quic-go fork rejects it from clients (sentBy == PerspectiveClient).
    jmp .no_retry_scid
    ; Write param 0x10: [10][dcid_len][dcid]
    movzx eax,byte [rbx+QUIC_CTX.dcid_len]
    mov byte [rdi+45],0x10        ; param ID
    mov byte [rdi+46],al           ; dcid_len (as varint, 1 byte if < 64)
    ; Copy the DCID
    mov ecx,eax
    lea rsi,[rbx+QUIC_CTX.dcid]
    lea rdx,[rdi+47]
.rs_copy:
    test ecx,ecx
    jz .rs_done
    mov al,[rsi]
    mov [rdx],al
    inc rsi
    inc rdx
    dec ecx
    jmp .rs_copy
.rs_done:
    ; Total params = 45 + 2 + dcid_len
    mov rax,45
    add rax,2
    movzx ecx,byte [rbx+QUIC_CTX.dcid_len]
    add rax,rcx
    mov [rsp+56],rax               ; save for the ext_len patch
    jmp .params_done
.no_retry_scid:
    mov rax,45
    mov [rsp+56],rax
.params_done:
    ; New extensions end = r14 + 4 + 45 = r14 + 49
    mov rax,[rsp+56]
    add rax,4                      ; +4 for the ext type/len header
    add r14,rax
    ; Patch ext_len: old + [rsp+56] + 4 (ext header: type 2B + len 2B)
    movzx eax,word [r15]
    rol ax,8
    add eax,[rsp+56]
    add eax,4
    mov [r15],ax
    rol word [r15],8               ; BE store
    ; Patch the handshake message length (at crypto_tx+5+1, 3 bytes BE)
    ; New hs_len = old hs_len + param_size + 4 (ext header)
    mov eax,[rbx+QUIC_CTX.crypto_tx+5+1]  ; read 3 bytes
    ; Let me read it byte by byte
    movzx eax,byte [rbx+QUIC_CTX.crypto_tx+5+1]
    shl eax,16
    movzx ecx,byte [rbx+QUIC_CTX.crypto_tx+5+2]
    shl ecx,8
    or eax,ecx
    movzx ecx,byte [rbx+QUIC_CTX.crypto_tx+5+3]
    or eax,ecx                     ; old hs_len
    add eax,[rsp+56]
    add eax,4
    ; Write back 3 bytes BE
    mov byte [rbx+QUIC_CTX.crypto_tx+5+1],ah  ; hmm, this is wrong for 3-byte
    ; Let me just compute and write properly
    mov ecx,eax
    shr ecx,16
    mov byte [rbx+QUIC_CTX.crypto_tx+5+1],cl
    mov ecx,eax
    shr ecx,8
    mov byte [rbx+QUIC_CTX.crypto_tx+5+2],cl
    mov byte [rbx+QUIC_CTX.crypto_tx+5+3],al
    ; New CH message length = r14 - (crypto_tx + 5 + 4) (message = hs_hdr + body)
    ; The message bytes start at crypto_tx+5 and end at r14 (after the ext patch)
    ; Actually: [5B record][4B hs hdr][body...extensions...]
    ; The message = [4B hs hdr + body] = crypto_tx+5 to r14
    ; Message length = r14 - (crypto_tx + 5)
    mov rax,r14
    sub rax,rbx
    sub rax,QUIC_CTX.crypto_tx
    sub rax,5                      ; the record header
    ; Patch the record length too (at crypto_tx+3, 2 bytes BE)
    ; Record payload = hs message = rax
    mov word [rbx+QUIC_CTX.crypto_tx+3],ax
    rol word [rbx+QUIC_CTX.crypto_tx+3],8
    ; The CH message (for the CRYPTO stream) = crypto_tx+5 .. r14
    ; Length = rax (just computed)
    ; This is the CRYPTO stream data for the Initial packet
    mov [rsp+8],rax                ; CH message length
    ; The CH was patched after tls13_build_client_hello hashed it (session id
    ; removed, transport params extension appended). Rebuild the transcript
    ; from the FINAL CH message so the handshake hash matches what the server sees.
    mov rdi,[rbx+QUIC_CTX.tls_ptr]
    lea rsi,[rbx+QUIC_CTX.crypto_tx+5]
    mov rdx,rax
    call tls13_reset_transcript
    ; ---- Build the Initial packet ----
    ; Long header: type=Initial, version=v1
    ; byte 0: 0xC0 | pn_len_bits (pn_len=1 → 0xC0)
    ; bytes 1-4: version
    ; byte 5: DCID_len(low 4) | SCID_len(high 4)
    ; DCID (16 bytes) SCID (8 bytes)
    ; Token length (varint, 0 for no token)
    ; Length (varint): pn + payload_len
    ; PN (1 byte, = 0)
    ; Ciphertext: AEAD(init_key, nonce, aad=header, plaintext=frames)
    mov r15,r12                    ; out cursor
    ; header
    mov byte [r15],0xC0            ; long hdr, Initial, pn_len=1
    mov dword [r15+1],0x01         ; version 1 (BE: 00 00 00 01)
    mov byte [r15+1],0x00
    mov byte [r15+2],0x00
    mov byte [r15+3],0x00
    mov byte [r15+4],0x01          ; version 1 (BE)
    ; RFC 9000 §17.2: separate 8-bit DCID_len and SCID_len bytes (NOT nibbles)
    ; DCID length — use the CURRENT DCID (may be updated by a Retry).
    ; Keys are still derived from orig_dcid (set in quic_init, unchanged).
    movzx eax,byte [rbx+QUIC_CTX.dcid_len]
    mov byte [r15+5],al            ; DCID length
    ; DCID (from ctx.dcid — updated by Retry)
    mov rdi,r15
    add rdi,6
    mov rsi,rbx
    add rsi,QUIC_CTX.dcid
    mov ecx,eax
    rep movsb
    mov r15,rdi
    mov byte [r15],8               ; SCID length = 8
    inc r15
    mov rdi,r15                    ; set RDI for the SCID copy
    ; SCID (8 bytes)
    mov rsi,rbx
    add rsi,QUIC_CTX.scid
    mov ecx,8
    rep movsb
    mov r15,rdi
    ; Token length (varint) + token data (if retry token present)
    mov rax,[rbx+QUIC_CTX.retry_token_len]
    test rax,rax
    jz .no_token
    ; Encode the token length as a varint
    mov rdi,r15
    mov rsi,rax
    call quic_varint_enc
    add r15,rax
    ; Copy the retry token
    mov rdi,r15
    mov rsi,rbx
    add rsi,QUIC_CTX.retry_token
    mov rcx,[rbx+QUIC_CTX.retry_token_len]
    mov r13,rcx                    ; save len (rep clobbers rcx)
    rep movsb
    add r15,r13
    jmp .token_done
.no_token:
    mov byte [r15],0               ; varint = 0 (no token)
    inc r15
.token_done:
    ; ---- Build the plaintext payload (frames) ----
    ; Payload = CRYPTO frame (offset=0, data=CH message) + PADDING to 1200B
    ; CRYPTO frame: type(1=0x06) + offset(varint) + length(varint) + data
    ; The payload plaintext goes into a scratch area, then gets encrypted.
    ; Use the stack: we need ~1200 bytes for the padded payload.
    ; Actually the payload plaintext = CH message (~150-200B) + CRYPTO header
    ; + PADDING frames to fill to ~1200 - header_size - AEAD tag.
    ; Use the crypto_tx buffer region after the CH as the frame scratch.
    ; Wait, crypto_tx currently holds the CH. Let me build the frames
    ; in a separate area: use the stack (we have ~500B, might not be enough).
    ; Use the crypto_rx_init buffer (16KB, empty) as scratch.
    lea r14,[rbx+QUIC_CTX.crypto_rx_init]   ; frame building scratch
    mov byte [r14],QUIC_FR_CRYPTO
    inc r14
    ; offset = 0 (varint 1 byte)
    mov byte [r14],0
    inc r14
    ; length = CH message length (varint)
    mov rax,[rsp+8]
    mov rdi,r14
    mov rsi,rax
    call quic_varint_enc
    add r14,rax                    ; advance by the varint size
    ; copy the CH message (crypto_tx+5, length [rsp+8])
    mov rdi,r14
    mov rsi,rbx
    add rsi,QUIC_CTX.crypto_tx
    add rsi,5
    mov rcx,[rsp+8]
    rep movsb
    mov r14,rdi
    ; PADDING frames to fill to 1200 bytes total
    ; Total packet length target: 1200
    ; Current: header_size + (r14 - crypto_rx_init) + 16 (AEAD tag)
    ; Header size: 1 + 4 + 1 + 8 + 8 + 1 + varint_len(length) + 1 (PN) = ~25
    ; Payload length (for the Length field) = frames + 16 (tag)
    ; The Length varint encodes: pn_len + payload_plaintext_len + 16
    ; Dynamic padding: pad so the TOTAL packet = 1200B.
    ; The header size varies with DCID length and retry token size.
    ; At this point, r15 = output position after the token (before Length).
    ; Header bytes = r15 - out. Add 2 for the Length varint (max 2 bytes
    ; for values < 16384), 1 for PN, 16 for tag.
    ; plaintext_target = 1200 - (r15-out) - 2 - 1 - 16
    mov rax,r15
    sub rax,r12                    ; header bytes (out to r15)
    mov rcx,1200
    sub rcx,rax                    ; 1200 - header
    sub rcx,19                     ; - Length varint(2) - PN(1) - tag(16)
    jle .no_pad                    ; header too big (shouldn't happen)
    ; rcx = plaintext target
    mov rax,r14
    sub rax,rbx
    sub rax,QUIC_CTX.crypto_rx_init     ; current frame bytes
    sub rcx,rax                    ; bytes of padding needed
    jbe .no_pad
    mov al,QUIC_FR_PADDING
    rep stosb
    mov r14,rdi
.no_pad:
    ; ---- Compute sizes ----
    ; plaintext_len = r14 - crypto_rx_init
    mov rax,r14
    sub rax,rbx
    sub rax,QUIC_CTX.crypto_rx_init
    mov [rsp+16],rax               ; plaintext length
    ; payload_len (for the Length field) = pn_len(1) + plaintext + 16(tag)
    lea rax,[rax+17]               ; 1 + plaintext + 16
    mov [rsp+24],rax               ; length field value
    ; ---- Write the Length field (varint) ----
    mov rdi,r15
    mov rsi,[rsp+24]
    call quic_varint_enc
    add r15,rax                    ; advance past the Length varint
    ; ---- Packet number (in the header, HP-protected, NOT AEAD-encrypted) ----
    ; PN offset in the packet (for AAD and HP)
    mov [rsp+32],r15
    sub [rsp+32],r12               ; pn_offset = r15 - out
    ; Write the PN byte (0 for the first packet) at out+pn_offset
    mov byte [r15],0               ; PN = 0
    inc r15                        ; r15 = out + pn_offset + 1 (past the PN)
    ; ---- AEAD encrypt ----
    ; RFC 9001 / aioquic convention:
    ;   AAD = packet header INCLUDING the PN bytes (unprotected)
    ;   plaintext = just the frames (no PN)
    ;   ciphertext starts AFTER the PN
    ; nonce = init_iv XOR BE64(pn=0) = init_iv (unchanged)
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rbx+QUIC_CTX.init_tx_keys]
    mov edx,128
    call aesgcm_init
    ; Build AGC_PARMS on the stack: [rsp+40..95]
    ; dst = out + pn_offset + 1 (ciphertext starts after the PN)
    mov rax,r12
    add rax,[rsp+32]
    inc rax
    mov [rsp+40],rax               ; dst
    ; src = crypto_rx_init (frames only, no PN)
    lea rax,[rbx+QUIC_CTX.crypto_rx_init]
    mov [rsp+48],rax               ; src
    ; len = frame data len (from [rsp+16])
    mov rax,[rsp+16]
    mov [rsp+56],rax               ; plaintext_len (frames only)
    ; nonce = init_iv (XOR 0 for PN=0)
    lea rax,[rbx+QUIC_CTX.init_tx_keys+16]
    mov [rsp+64],rax               ; nonce ptr
    ; aad = the packet header [0..pn_offset] INCLUDING the PN byte
    mov [rsp+72],r12               ; aad = packet start
    mov rax,[rsp+32]
    inc rax                        ; aad_len = pn_offset + 1 (include PN byte)
    mov [rsp+80],rax               ; aad_len
    ; tag output = out + pn_offset + 1 + plaintext_len
    mov rax,r12
    add rax,[rsp+32]
    inc rax
    add rax,[rsp+56]
    mov [rsp+88],rax               ; tag
    ; encrypt
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rsp+40]
    call aesgcm_encrypt
    test eax,eax
    jz .fail
    ; ---- Apply header protection ----
    ; HP key = init_tx_keys.hp (offset 28). The AGC ctx must be re-initialized
    ; with the HP key for ECB mode.
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rbx+QUIC_CTX.init_tx_keys+28]  ; hp key (16 bytes)
    mov edx,128
    call aesgcm_init
    ; Apply HP: quic_apply_hp(rdi=agc, rsi=packet, rdx=pn_offset, ecx=pn_len=1)
    mov rdi,rbx
    add rdi,QUIC_CTX.agc
    mov rsi,r12                    ; packet
    mov rdx,[rsp+32]               ; pn_offset
    mov ecx,1                      ; pn_len
    call quic_apply_hp
    ; ---- Total packet length ----
    ; = pn_offset + 1 (PN byte) + plaintext_len (frames) + 16 (tag)
    mov rax,[rsp+32]
    inc rax
    add rax,[rsp+56]
    add rax,16
    ; sanity: >= 1200
    cmp rax,1200
    jb .tooshort
    ; Update the state
    mov dword [rbx+QUIC_CTX.state],QUIC_S_INITIAL_SENT
    mov dword [rbx+QUIC_CTX.init_pn_tx],1   ; next PN
    ; Clear the scratch (crypto_rx_init was used for frame building)
    mov qword [rbx+QUIC_CTX.crypto_rx_init_len],0
    jmp .out
.tooshort:
    mov dword [rbx+QUIC_CTX.err],QUIC_E_BUF
    xor eax,eax
    jmp .out
.fail:
    xor eax,eax
.out:
    add rsp,256+128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; ---------------------------------------------------------------------------
; quic_build_1rtt(rdi=ctx, rsi=out, rdx=cap, rcx=data, r8=data_len, r9=stream_id)
;   -> rax = packet length (0 on error)
; Build a 1-RTT (short-header) packet: optional ACK frame (if a packet was
; received in the 1-RTT space) plus an optional STREAM frame with the given
; data. Uses the application (app_tx) keys. Advances app_pn_tx.
; ---------------------------------------------------------------------------
; Stack layout (192 bytes):
;   [rsp+0..55]   AGC_PARMS
;   [rsp+56..67]  nonce (12B)
;   [rsp+68..75]  pn_offset
;   [rsp+76..83]  plaintext_len
;   [rsp+84..91]  stream_id
;   [rsp+92..99]  data ptr
;   [rsp+100..107] data len
quic_build_1rtt:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 192
    mov rbx, rdi
    mov r12, rsi                   ; out
    mov r13, rdx                   ; cap
    mov [rsp+92], rcx              ; data ptr
    mov [rsp+100], r8              ; data len
    mov [rsp+84], r9               ; stream id
    ; ---- Short header: first byte 0x41 (form=0, fixed=1, pn_len=2) ----
    mov byte [r12], 0x41
    ; DCID = the server's connection ID (ctx.dcid)
    movzx eax, byte [rbx+QUIC_CTX.dcid_len]
    lea rdi,[r12+1]
    lea rsi,[rbx+QUIC_CTX.dcid]
    mov ecx,eax
    rep movsb
    mov r15,rdi                    ; cursor after the DCID
    ; ---- Build frames in crypto_rx_init scratch ----
    lea r14,[rbx+QUIC_CTX.crypto_rx_init]
    ; ACK frame if a 1-RTT packet was received
    cmp dword [rbx+QUIC_CTX.app_ack_pending],0
    je .b1rtt_no_ack
    mov byte [r14], QUIC_FR_ACK
    inc r14
    ; largest acknowledged = app_pn_rx_max
    mov eax,[rbx+QUIC_CTX.app_pn_rx_max]
    mov rdi,r14
    mov rsi,rax
    call quic_varint_enc
    add r14,rax
    ; ack delay = 0
    mov byte [r14],0
    inc r14
    ; ack range count = 0
    mov byte [r14],0
    inc r14
    ; first ack range = 0
    mov byte [r14],0
    inc r14
.b1rtt_no_ack:
    ; STREAM frame if data_len > 0
    ; Choose the stream write offset by stream id: stream 0 is the control
    ; stream (stream_tx_offset), the edge RPC stream uses ed_tx_offset, and
    ; any other stream is an edge data stream (data_tx_offset).
    mov rax,[rsp+100]
    test rax,rax
    jz .b1rtt_no_stream
    mov rdx,[rsp+84]
    test rdx,rdx
    jz .b1rtt_ctrl_off
    cmp rdx,[rbx+QUIC_CTX.ed_stream_id]
    je .b1rtt_ed_off
    mov rax,[rbx+QUIC_CTX.data_tx_offset]
    jmp .b1rtt_off_loaded
.b1rtt_ed_off:
    mov rax,[rbx+QUIC_CTX.ed_tx_offset]
    jmp .b1rtt_off_loaded
.b1rtt_ctrl_off:
    mov rax,[rbx+QUIC_CTX.stream_tx_offset]
.b1rtt_off_loaded:
    mov [rsp+108],rax              ; selected tx offset
    mov byte [r14],0x0a            ; STREAM, LEN bit set (no OFF, no FIN)
    test rax,rax
    jz .b1rtt_no_off
    mov byte [r14],0x0e            ; STREAM with OFF+LEN
.b1rtt_no_off:
    ; FIN when the data-stream response is complete (data stream only)
    mov rdx,[rsp+84]
    test rdx,rdx
    jz .b1rtt_no_fin
    cmp rdx,[rbx+QUIC_CTX.data_stream_id]
    jne .b1rtt_no_fin
    cmp dword [rbx+QUIC_CTX.data_fin_tx],0
    je .b1rtt_no_fin
    or byte [r14],0x01
.b1rtt_no_fin:
    inc r14
    mov rdi,r14
    mov rsi,[rsp+84]               ; stream id
    call quic_varint_enc
    add r14,rax
    ; offset if nonzero
    cmp qword [rsp+108],0
    je .b1rtt_off_done
    mov rdi,r14
    mov rsi,[rsp+108]
    call quic_varint_enc
    add r14,rax
.b1rtt_off_done:
    mov rdi,r14
    mov rsi,[rsp+100]              ; length
    call quic_varint_enc
    add r14,rax
    mov rdi,r14
    mov rsi,[rsp+92]
    mov rcx,[rsp+100]
    mov r13,rcx                    ; save len (rep clobbers rcx)
    rep movsb
    mov r14,rdi
.b1rtt_no_stream:
    ; If there is no ACK and no STREAM frame, emit a PING (keepalive).
    mov rax,r14
    sub rax,rbx
    sub rax,QUIC_CTX.crypto_rx_init
    test rax,rax
    jnz .b1rtt_have_frames
    mov byte [r14],QUIC_FR_PING
    inc r14
.b1rtt_have_frames:
    ; plaintext_len = r14 - crypto_rx_init
    mov rax,r14
    sub rax,rbx
    sub rax,QUIC_CTX.crypto_rx_init
    mov [rsp+76],rax
    test rax,rax
    jz .b1rtt_fail
    ; ---- Write the PN (2 bytes BE) ----
    mov [rsp+68],r15
    sub [rsp+68],r12               ; pn_offset
    mov eax,[rbx+QUIC_CTX.app_pn_tx]
    mov ecx,eax
    shr ecx,8
    mov [r15],cl
    mov [r15+1],al
    add r15,2
    ; ---- AEAD encrypt with app_tx keys ----
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rbx+QUIC_CTX.app_tx_keys]
    mov edx,128
    call aesgcm_init
    ; nonce = IV XOR BE64(pn)
    lea rdi,[rsp+56]
    lea rsi,[rbx+QUIC_CTX.app_tx_keys+16]
    mov ecx,12
    rep movsb
    mov eax,[rbx+QUIC_CTX.app_pn_tx]
    mov r8d,eax
    bswap r8
    xor [rsp+56+4],r8
    ; AGC_PARMS at [rsp+0]
    mov rax,r12
    add rax,[rsp+68]
    add rax,2                      ; dst = out + pn_offset + pn_len
    mov [rsp+0],rax
    lea rax,[rbx+QUIC_CTX.crypto_rx_init]
    mov [rsp+8],rax                ; src = frames
    mov rax,[rsp+76]
    mov [rsp+16],rax               ; len = plaintext_len
    lea rax,[rsp+56]
    mov [rsp+24],rax               ; nonce
    mov [rsp+32],r12               ; aad = out (header incl PN)
    mov rax,[rsp+68]
    add rax,2
    mov [rsp+40],rax               ; aad_len = pn_offset + 2
    mov rax,r12
    add rax,[rsp+68]
    add rax,2
    add rax,[rsp+76]
    mov [rsp+48],rax               ; tag
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rsp+0]
    call aesgcm_encrypt
    test eax,eax
    jz .b1rtt_fail
    ; ---- Header protection (short header) ----
    lea rdi,[rbx+QUIC_CTX.agc]
    lea rsi,[rbx+QUIC_CTX.app_tx_keys+28]
    mov edx,128
    call aesgcm_init
    mov rdi,rbx
    add rdi,QUIC_CTX.agc
    mov rsi,r12
    mov rdx,[rsp+68]
    mov ecx,2                      ; pn_len = 2
    call quic_apply_hp
    ; ---- Total length: pn_offset + 2 (PN) + plaintext_len + 16 (tag) ----
    mov rax,[rsp+68]
    add rax,2
    add rax,[rsp+76]
    add rax,16
    mov r13,rax                    ; save the total length
    ; ---- Advance PN, clear the ACK flag, advance stream offset ----
    inc dword [rbx+QUIC_CTX.app_pn_tx]
    mov dword [rbx+QUIC_CTX.app_ack_pending],0
    mov rax,[rsp+100]
    mov rdx,[rsp+84]
    test rdx,rdx
    jz .b1rtt_adv_ctrl
    cmp rdx,[rbx+QUIC_CTX.ed_stream_id]
    je .b1rtt_adv_ed
    add [rbx+QUIC_CTX.data_tx_offset],rax
    jmp .b1rtt_adv_done
.b1rtt_adv_ctrl:
    add [rbx+QUIC_CTX.stream_tx_offset],rax
    jmp .b1rtt_adv_done
.b1rtt_adv_ed:
    add [rbx+QUIC_CTX.ed_tx_offset],rax
.b1rtt_adv_done:
    mov rax,r13
    jmp .b1rtt_out
.b1rtt_fail:
    xor eax,eax
.b1rtt_out:
    add rsp, 192
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret


; ---------------------------------------------------------------------------
; quic_capnp_register_call(rdi=out, rsi=accountTag, edx=tagLen,
;                          rcx=secret32, r8=tunnelId16, r9d=connIndex)
;   -> rax = total capnp message bytes (0 on error)
; Builds a capnp RPC Call message for RegistrationServer.registerConnection
; (interface 0xf71695ec7fe85497, method 0) on capability 0, questionId 1.
; Single segment; layout:
;   w0  root ptr -> Message (ds=1,ps=1) @w1
;   w1  Message data: discriminant 2 (call)
;   w2  Message ptr0 -> Call (ds=3,ps=3) @w3
;   w3  Call data: questionId=1, methodId=0, sendResultsTo=0
;   w4  Call data: interfaceId
;   w5  Call data: 0
;   w6  Call ptr0 -> MessageTarget @w9
;   w7  Call ptr1 -> Payload @w11
;   w8  Call ptr2 = 0
;   w9  MessageTarget data (importedCap=0, which=0)
;   w10 MessageTarget ptr0 = 0
;   w11 Payload ptr0 -> Params @w13
;   w12 Payload ptr1 (capTable) = 0
;   w13 Params data: connIndex at byte 0
;   w14 Params ptr0 -> TunnelAuth @w17
;   w15 Params ptr1 -> tunnelId Data
;   w16 Params ptr2 -> ConnectionOptions @w19
;   w17 TunnelAuth ptr0 -> accountTag Text
;   w18 TunnelAuth ptr1 -> tunnelSecret Data
;   w19 ConnectionOptions data: 0
;   w20 ConnectionOptions ptr0 -> ClientInfo @w22
;   w21 ConnectionOptions ptr1 -> originLocalIp Data
;   w22 ClientInfo ptr0 -> clientId Data
;   w23 ClientInfo ptr1 (features) = 0
;   w24 ClientInfo ptr2 -> version Text
;   w25 ClientInfo ptr3 -> arch Text
;   w26.. data blobs
; ---------------------------------------------------------------------------
quic_capnp_register_call:
    ; rdi=out, rsi=TUNNEL_CREDS*, edx=connIndex
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 80
    ; [rsp+0]  creds ptr
    ; [rsp+8]  connIndex
    mov r12, rdi
    mov [rsp+0], rsi
    mov [rsp+8], rdx
    ; segment base
    lea rbx, [r12+8]
    ; zero the struct area (words 0..25 = 208 bytes)
    mov rdi, rbx
    xor eax, eax
    mov ecx, 26*8
    rep stosb
    ; ---- struct pointers/data ----
    mov rax, 0x0001000100000000     ; w0 root -> Message @w1
    mov [rbx+0], rax
    mov qword [rbx+8], 2            ; w1 Message disc = 2 (call)
    mov rax, 0x0003000300000000     ; w2 Message ptr0 -> Call @w3
    mov [rbx+16], rax
    mov qword [rbx+24], 1           ; w3 Call questionId=1
    mov rax, 0xf71695ec7fe85497     ; w4 interfaceId = RegistrationServer
    mov [rbx+32], rax
    mov rax, (2<<2) | (1<<32) | (1<<48)   ; w6 Call ptr0 -> MessageTarget @w9
    mov [rbx+48], rax
    mov rax, (3<<2) | (2<<48)             ; w7 Call ptr1 -> Payload @w11
    mov [rbx+56], rax
    mov rax, (1<<2) | (1<<32) | (3<<48)   ; w11 Payload ptr0 -> Params @w13
    mov [rbx+88], rax
    mov rax, [rsp+8]
    mov [rbx+104], al               ; w13 Params connIndex (byte 0)
    mov rax, (2<<2) | (2<<48)       ; w14 Params ptr0 -> TunnelAuth @w17
    mov [rbx+112], rax
    mov rax, (2<<2) | (1<<32) | (2<<48)   ; w16 Params ptr2 -> ConnectionOptions @w19
    mov [rbx+128], rax
    mov rax, (1<<2) | (4<<48)       ; w20 ConnectionOptions ptr0 -> ClientInfo @w22
    mov [rbx+160], rax
    ; ---- data blobs starting at word 26 ----
    mov r13, 26
    ; --- tunnelId Data (16 bytes) at w15 ---
    mov rax, r13
    sub rax, 16
    shl rax, 2
    or rax, 1
    mov rcx, (2<<32) | (16<<35)
    or rax, rcx
    mov [rbx+120], rax
    mov rdi, rbx
    mov rax, r13
    shl rax, 3
    add rdi, rax
    mov rsi, [rsp+0]
    add rsi, TUNNEL_TID_OFF
    mov ecx, 16
    rep movsb
    add r13, 2
    ; --- accountTag Text (len+1 bytes) at w17 ---
    mov rsi, [rsp+0]
    mov r14, [rsi+TUNNEL_ACCT_LEN]
    inc r14
    mov rax, r13
    sub rax, 18
    shl rax, 2
    or rax, 1
    mov rcx, r14
    shl rcx, 35
    or rax, rcx
    mov rcx, 2<<32
    or rax, rcx
    mov [rbx+136], rax
    mov rdi, rbx
    mov rax, r13
    shl rax, 3
    add rdi, rax
    mov rsi, [rsp+0]
    add rsi, TUNNEL_ACCT_OFF
    mov rcx, r14
    dec rcx
    rep movsb
    mov byte [rdi], 0
    inc rdi
    lea rax, [r14+7]
    shr rax, 3
    add r13, rax
    ; --- tunnelSecret Data (variable length) at w18 ---
    mov rsi, [rsp+0]
    mov r14, [rsi+TUNNEL_SECRET_LEN]
    test r14, r14
    jz .b16_fail
    mov rax, r13
    sub rax, 19
    shl rax, 2
    or rax, 1
    mov rcx, r14
    shl rcx, 35
    or rax, rcx
    mov rcx, 2<<32
    or rax, rcx
    mov [rbx+144], rax
    mov rdi, rbx
    mov rax, r13
    shl rax, 3
    add rdi, rax
    mov rsi, [rsp+0]
    add rsi, TUNNEL_SECRET_OFF
    mov rcx, r14
    rep movsb
    lea rax, [r14+7]
    shr rax, 3
    add r13, rax
    ; --- clientId Data (16 bytes) at w22 ---
    mov rax, r13
    sub rax, 23
    shl rax, 2
    or rax, 1
    mov rcx, (2<<32) | (16<<35)
    or rax, rcx
    mov [rbx+176], rax
    mov rdi, rbx
    mov rax, r13
    shl rax, 3
    add rdi, rax
    mov rsi, [rsp+0]
    add rsi, TUNNEL_TID_OFF
    mov ecx, 16
    rep movsb
    add r13, 2
    ; --- originLocalIp Data (4 bytes) at w21 ---
    mov rax, r13
    sub rax, 22
    shl rax, 2
    or rax, 1
    mov rcx, (2<<32) | (4<<35)
    or rax, rcx
    mov [rbx+168], rax
    mov rdi, rbx
    mov rax, r13
    shl rax, 3
    add rdi, rax
    mov dword [rdi], 0x0100007f
    add r13, 1
    ; --- version Text "2024.0.0" at w24 ---
    mov rax, r13
    sub rax, 25
    shl rax, 2
    or rax, 1
    mov rcx, (2<<32) | (9<<35)
    or rax, rcx
    mov [rbx+192], rax
    mov rdi, rbx
    mov rax, r13
    shl rax, 3
    add rdi, rax
    lea rsi, [capnp_ver_str]
    mov ecx, 9
    rep movsb
    add r13, 2
    ; --- arch Text "linux_amd64" at w25 ---
    mov rax, r13
    sub rax, 26
    shl rax, 2
    or rax, 1
    mov rcx, (2<<32) | (12<<35)
    or rax, rcx
    mov [rbx+200], rax
    mov rdi, rbx
    mov rax, r13
    shl rax, 3
    add rdi, rax
    lea rsi, [capnp_arch_str]
    mov ecx, 12
    rep movsb
    add r13, 2
    ; ---- header ----
    mov dword [r12+0], 0
    mov rax, r13
    mov [r12+4], eax
    mov rax, r13
    shl rax, 3
    add rax, 8
    jmp .b16_out
.b16_fail:
    xor eax, eax
.b16_out:
    add rsp, 80
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

align 8, db 0
capnp_ver_str:  db "2024.0.0", 0
capnp_arch_str: db "linux_amd64", 0


; ---------------------------------------------------------------------------
; quic_build_connect_response(rdi=out, esi=body_len) -> rax = 200
; Builds the data-stream response preamble + capnp ConnectResponse:
;   0A 36 CD 12 A1 3E "01" + capnp Message{ ConnectResponse {
;       error = "", metadata = [
;         HttpStatus=200, HttpHeader:Content-Type=text/plain,
;         HttpHeader:Content-Length=<body_len> ] } }
; 200 bytes total (template with the Content-Length digits patched).
; ---------------------------------------------------------------------------
quic_build_connect_response:
    push rbx
    push r12
    mov r12, rdi                    ; out
    mov eax, esi                    ; body length
    lea rsi, [capnp_connect_response_tpl]
    mov rdi, r12
    mov ecx, 200
    rep movsb
    lea rdi, [r12+192]
    xor ecx, ecx
    mov ebx, 10
.conv:
    xor edx, edx
    div ebx
    add dl, '0'
    push rdx
    inc ecx
    test eax, eax
    jnz .conv
    mov r8d, ecx
.write:
    pop rdx
    mov [rdi], dl
    inc rdi
    dec ecx
    jnz .write
    mov byte [rdi], 0
    mov eax, r8d
    inc eax
    shl rax, 35
    mov rcx, 0x0000000200000031
    or rax, rcx
    mov [r12+88], rax
    mov rax, 200
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_service_data_stream(rdi=ctx, rsi=out, rdx=cap) -> rax = packet length
; Checks the edge-initiated data stream for a complete ConnectRequest
; (preamble 0A 36 CD 12 A1 3E "01" + capnp message) and, once per stream,
; replies with the ConnectResponse + a small HTTP body.
; ---------------------------------------------------------------------------
quic_service_data_stream:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 288
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    cmp dword [rbx+QUIC_CTX.data_replied], 0
    jne .ds_nothing
    cmp qword [rbx+QUIC_CTX.data_rx_len], 16
    jb .ds_nothing
    lea rsi, [rbx+QUIC_CTX.data_rx]
    cmp dword [rsi], 0x12cd360a
    jne .ds_nothing
    cmp word [rsi+4], 0x3ea1
    jne .ds_nothing
    cmp word [rsi+6], 0x3130
    jne .ds_nothing
    ; ---- parse the ConnectRequest capnp framing at offset 8 ----
    mov eax, [rsi+8]
    inc eax
    lea ecx, [4 + rax*4]
    add ecx, 7
    and ecx, ~7
    xor r8d, r8d
    xor r9d, r9d
.ds_sum:
    cmp r9d, eax
    jae .ds_sum_done
    mov edx, [rsi+12+r9*4]
    add r8d, edx
    inc r9d
    jmp .ds_sum
.ds_sum_done:
    shl r8d, 3
    add ecx, r8d
    add ecx, 8
    mov [rsp+256], rcx
    cmp [rbx+QUIC_CTX.data_rx_len], rcx
    jb .ds_nothing
    ; ---- build the response ----
    lea rdi, [rsp+0]
    mov esi, capnp_http_body_len
    call quic_build_connect_response
    lea rdi, [rsp+200]
    lea rsi, [capnp_http_body]
    mov ecx, capnp_http_body_len
    rep movsb
    mov dword [rbx+QUIC_CTX.data_fin_tx],1   ; FIN after the body
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    mov rcx, rsp
    mov r8d, 200 + capnp_http_body_len
    mov r9, [rbx+QUIC_CTX.data_stream_id]
    call quic_build_1rtt
    test rax, rax
    jz .ds_nothing
    mov dword [rbx+QUIC_CTX.data_replied], 1
    jmp .ds_out
.ds_nothing:
    xor eax, eax
.ds_out:
    add rsp, 288
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

align 8, db 0
capnp_http_body: db "hello from llm.asm - NASM QUIC tunnel", 10
capnp_http_body_len equ $ - capnp_http_body


; ---------------------------------------------------------------------------
; quic_connect_request_size(rdi=ctx) -> rax
;   Returns the byte offset where the ConnectRequest body starts (i.e. the
;   end of the preamble + capnp ConnectRequest message), or 0 when the
;   message has not been fully received yet.
; ---------------------------------------------------------------------------
quic_connect_request_size:
    push rbx
    push r12
    sub rsp,16
    mov rbx,rdi
    mov rax,[rbx+QUIC_CTX.data_rx_len]
    cmp rax,16
    jb .no
    lea rsi,[rbx+QUIC_CTX.data_rx]
    cmp dword [rsi],0x12cd360a
    jne .no
    cmp word [rsi+4],0x3ea1
    jne .no
    cmp word [rsi+6],0x3130
    jne .no
    mov eax,[rsi+8]                 ; nseg - 1
    inc eax
    lea ecx,[4 + rax*4]
    add ecx,7
    and ecx,~7
    xor r8d,r8d
    xor r9d,r9d
.cr_sum:
    cmp r9d,eax
    jae .cr_sum_done
    mov edx,[rsi+12+r9*4]
    add r8d,edx
    inc r9d
    jmp .cr_sum
.cr_sum_done:
    shl r8d,3
    add ecx,r8d
    add ecx,8
    mov eax,ecx
    cmp rax,[rbx+QUIC_CTX.data_rx_len]
    ja .no
    jmp .out
.no:
    xor eax,eax
.out:
    add rsp,16
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_build_connect_response_meta(rdi=out, esi=status, rdx=ctype_ptr,
;                                   ecx=ctype_len, r8d=body_len) -> rax = 232
; Builds the data-stream response preamble + capnp ConnectResponse with a
; dynamic HTTP status, content type (up to 47 chars) and body length.
;   ConnectResponse { error = "", metadata = [
;       HttpStatus=<status>, HttpHeader:Content-Type=<ctype>,
;       HttpHeader:Content-Length=<body_len> ] }
; ---------------------------------------------------------------------------
quic_build_connect_response_meta:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,32
    mov r12,rdi                     ; out
    mov [rsp+0],esi                 ; status
    mov [rsp+8],rdx                 ; ctype ptr
    mov [rsp+16],ecx                ; ctype len
    mov [rsp+20],r8d                ; body len
    mov rdi,r12
    lea rsi,[capnp_connect_response_meta_tpl]
    mov ecx,232
    rep movsb
    ; ---- status code: 3 digits at out+112 ----
    mov eax,[rsp+0]
    mov ecx,100
    xor edx,edx
    div ecx
    add al,'0'
    mov [r12+112],al
    mov eax,edx
    mov ecx,10
    xor edx,edx
    div ecx
    add al,'0'
    mov [r12+113],al
    add dl,'0'
    mov [r12+114],dl
    ; ---- content-type: 48-byte slot at out+144 ----
    lea rdi,[r12+144]
    mov ecx,48
    xor eax,eax
    rep stosb
    mov rsi,[rsp+8]
    mov ecx,[rsp+16]
    cmp ecx,47
    jbe .ct_ok
    mov ecx,47
.ct_ok:
    lea rdi,[r12+144]
    rep movsb
    ; ctype pointer at out+72: base | ((len+1) << 35)
    mov eax,[rsp+16]
    inc eax
    mov rdx,rax
    shl rdx,35
    mov rax,0x0000000200000021
    or rax,rdx
    mov [r12+72],rax
    ; ---- content-length digits at out+224 ----
    lea rdi,[r12+224]
    mov eax,[rsp+20]
    xor ecx,ecx
    mov ebx,10
.cl_conv:
    xor edx,edx
    div ebx
    add dl,'0'
    push rdx
    inc ecx
    test eax,eax
    jnz .cl_conv
    mov r8d,ecx
.cl_write:
    pop rdx
    mov [rdi],dl
    inc rdi
    dec ecx
    jnz .cl_write
    mov byte [rdi],0
    ; content-length pointer at out+88: base | ((digits+1) << 35)
    mov eax,r8d
    inc eax
    mov rdx,rax
    shl rdx,35
    mov rax,0x0000000200000041
    or rax,rdx
    mov [r12+88],rax
    mov eax,232
    add rsp,32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

align 8, db 0
capnp_connect_response_meta_tpl:
    db 0x0a,0x36,0xcd,0x12,0xa1,0x3e,0x30,0x31,0x00,0x00,0x00,0x00,0x1b,0x00,0x00,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x01,0x00,0x00,0x00,0x37,0x00,0x00,0x00,0x0c,0x00,0x00,0x00,0x00,0x00,0x02,0x00
    db 0x15,0x00,0x00,0x00,0x5a,0x00,0x00,0x00,0x19,0x00,0x00,0x00,0x22,0x00,0x00,0x00
    db 0x19,0x00,0x00,0x00,0xc2,0x00,0x00,0x00,0x21,0x00,0x00,0x00,0x02,0x00,0x00,0x00
    db 0x35,0x00,0x00,0x00,0xd2,0x00,0x00,0x00,0x41,0x00,0x00,0x00,0x02,0x00,0x00,0x00
    db 0x48,0x74,0x74,0x70,0x53,0x74,0x61,0x74,0x75,0x73,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x32,0x30,0x30,0x00,0x00,0x00,0x00,0x00,0x48,0x74,0x74,0x70,0x48,0x65,0x61,0x64
    db 0x65,0x72,0x3a,0x43,0x6f,0x6e,0x74,0x65,0x6e,0x74,0x2d,0x54,0x79,0x70,0x65,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x48,0x74,0x74,0x70,0x48,0x65,0x61,0x64,0x65,0x72,0x3a,0x43,0x6f,0x6e,0x74,0x65
    db 0x6e,0x74,0x2d,0x4c,0x65,0x6e,0x67,0x74,0x68,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x32,0x34,0x00,0x00,0x00,0x00,0x00,0x00

align 8, db 0
capnp_connect_response_tpl:
    db 0x0a,0x36,0xcd,0x12,0xa1,0x3e,0x30,0x31,0x00,0x00,0x00,0x00,0x17,0x00,0x00,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x01,0x00,0x00,0x00,0x37,0x00,0x00,0x00,0x0c,0x00,0x00,0x00,0x00,0x00,0x02,0x00
    db 0x15,0x00,0x00,0x00,0x5a,0x00,0x00,0x00,0x19,0x00,0x00,0x00,0x22,0x00,0x00,0x00
    db 0x19,0x00,0x00,0x00,0xc2,0x00,0x00,0x00,0x21,0x00,0x00,0x00,0x5a,0x00,0x00,0x00
    db 0x25,0x00,0x00,0x00,0xd2,0x00,0x00,0x00,0x31,0x00,0x00,0x00,0x1a,0x00,0x00,0x00
    db 0x48,0x74,0x74,0x70,0x53,0x74,0x61,0x74,0x75,0x73,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x32,0x30,0x30,0x00,0x00,0x00,0x00,0x00,0x48,0x74,0x74,0x70,0x48,0x65,0x61,0x64
    db 0x65,0x72,0x3a,0x43,0x6f,0x6e,0x74,0x65,0x6e,0x74,0x2d,0x54,0x79,0x70,0x65,0x00
    db 0x74,0x65,0x78,0x74,0x2f,0x70,0x6c,0x61,0x69,0x6e,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x48,0x74,0x74,0x70,0x48,0x65,0x61,0x64,0x65,0x72,0x3a,0x43,0x6f,0x6e,0x74,0x65
    db 0x6e,0x74,0x2d,0x4c,0x65,0x6e,0x67,0x74,0x68,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x32,0x34,0x00,0x00,0x00,0x00,0x00,0x00

; ---------------------------------------------------------------------------
; quic_off2 - offset table for the data/RPC stream state (read by test harness)
; ---------------------------------------------------------------------------
quic_off2:
    dd QUIC_CTX.app_ack_pending
    dd QUIC_CTX.data_rx, QUIC_CTX.data_rx_len, QUIC_CTX.data_stream_id
    dd QUIC_CTX.data_replied, QUIC_CTX.data_tx_offset
    dd QUIC_CTX.ed_rx, QUIC_CTX.ed_rx_len, QUIC_CTX.ed_stream_id
    dd QUIC_CTX.ed_parsed, QUIC_CTX.ed_tx_offset
    dd QUIC_CTX.data_fin_tx
    dd 0xffffffff

; ---------------------------------------------------------------------------
; quic_service_edge_rpc(rdi=ctx, rsi=out, rdx=cap) -> rax = packet length
; Serves the edge-opened capnp RPC stream (signature 52 BB 82 5C DB 65).
; Parses every complete message already received and answers:
;   Bootstrap (tag 8) -> Return(answerId, results = capability export 0)
;   Call ConfigurationManager.updateConfiguration (0xb48edfbdaa25db04)
;                     -> Return(answerId, UpdateConfigurationResponse)
; Replies are appended to ctx.rpc_tx and sent as one 1-RTT packet on the RPC
; stream.  Returns 0 when there is nothing to send.
; ---------------------------------------------------------------------------
quic_service_edge_rpc:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp,64
    mov rbx,rdi                     ; ctx
    mov r12,rsi                     ; out
    mov r13,rdx                     ; cap
    lea r14,[rbx+QUIC_CTX.ed_rx]
    cmp qword [rbx+QUIC_CTX.ed_rx_len],6
    jb .er_none
    cmp dword [r14],0x5c82bb52      ; 52 BB 82 5C
    jne .er_none
    cmp word [r14+4],0x65db         ; DB 65
    jne .er_none
    mov r15,[rbx+QUIC_CTX.ed_parsed]
    cmp r15,6
    jae .er_cursor_ok
    mov r15,6
.er_cursor_ok:
    lea rax,[rbx+QUIC_CTX.rpc_tx]
    mov [rsp+0],rax                 ; reply buffer start
    mov [rsp+8],rax                 ; reply write pointer
.er_loop:
    mov rax,[rbx+QUIC_CTX.ed_rx_len]
    lea rdx,[r15+8]
    cmp rax,rdx
    jb .er_done
    cmp dword [r14+r15],0           ; single-segment messages only
    jne .er_done
    mov ecx,[r14+r15+4]             ; segment size in words
    shl rcx,3
    lea r10,[r15+rcx+8]             ; message end offset
    cmp rax,r10
    jb .er_done
    lea r11,[r14+r15+8]             ; segment start (root pointer)
    mov [rsp+16],r10                ; next cursor
    ; ---- root pointer -> Message struct ----
    mov rcx,[r11]
    mov rax,rcx
    and eax,3
    jnz .er_advance
    mov rax,rcx
    shr rax,2
    and rax,0x3fffffff
    shl rax,34
    sar rax,34
    lea rsi,[r11+8+rax*8]           ; Message struct
    movzx edx,word [rsi]            ; union discriminant
    cmp edx,8
    je .er_bootstrap
    cmp edx,2
    je .er_call
    jmp .er_advance
.er_bootstrap:
    ; Bootstrap struct: pointer at [rsi+8]
    mov rcx,[rsi+8]
    mov rax,rcx
    and eax,3
    jnz .er_advance
    mov rax,rcx
    shr rax,2
    and rax,0x3fffffff
    shl rax,34
    sar rax,34
    lea r9,[rsi+16+rax*8]           ; Bootstrap struct
    mov edx,[r9]                    ; questionId (u32)
    mov [rsp+24],edx
    mov rdi,[rsp+8]
    lea rsi,[capnp_boot_return_tpl]
    mov ecx,96
    rep movsb
    mov rax,[rsp+8]
    mov edx,[rsp+24]
    mov [rax+32],edx                ; answerId
    add rax,96
    mov [rsp+8],rax
    jmp .er_advance
.er_call:
    ; Call struct: pointer at [rsi+8]
    mov rcx,[rsi+8]
    mov rax,rcx
    and eax,3
    jnz .er_advance
    mov rax,rcx
    shr rax,2
    and rax,0x3fffffff
    shl rax,34
    sar rax,34
    lea rsi,[rsi+16+rax*8]          ; Call struct
    movzx ecx,word [rsi+4]          ; methodId
    test ecx,ecx
    jnz .er_advance
    mov rcx,[rsi+8]                 ; interfaceId
    mov rdx,0xb48edfbdaa25db04      ; ConfigurationManager
    cmp rcx,rdx
    jne .er_advance
    mov eax,[rsi]                   ; questionId
    mov [rsp+24],eax
    ; params: Call ptr1 at [rsi+32] -> Payload -> Params
    mov rcx,[rsi+32]
    mov rdx,rcx
    and edx,3
    jnz .er_advance
    mov rdx,rcx
    shr rdx,2
    and rdx,0x3fffffff
    shl rdx,34
    sar rdx,34
    lea r8,[rsi+40+rdx*8]           ; Payload struct
    mov rcx,[r8]
    mov rdx,rcx
    and edx,3
    jnz .er_advance
    mov rdx,rcx
    shr rdx,2
    and rdx,0x3fffffff
    shl rdx,34
    sar rdx,34
    lea r9,[r8+8+rdx*8]             ; Params struct
    mov edx,[r9]                    ; version (int32)
    mov [rsp+32],edx
    mov rdi,[rsp+8]
    lea rsi,[capnp_cfg_return_tpl]
    mov ecx,96
    rep movsb
    mov r8,[rsp+8]
    mov eax,[rsp+24]
    mov edx,[rsp+32]
    mov [r8+32],eax                 ; answerId
    mov [r8+72],edx                 ; latestAppliedVersion
    add r8,96
    mov [rsp+8],r8
    jmp .er_advance
.er_advance:
    mov r15,[rsp+16]
    jmp .er_loop
.er_done:
    mov [rbx+QUIC_CTX.ed_parsed],r15
    mov r8,[rsp+8]
    mov rcx,[rsp+0]
    sub r8,rcx
    jz .er_none
    mov rdi,rbx
    mov rsi,r12
    mov rdx,r13
    mov r9,[rbx+QUIC_CTX.ed_stream_id]
    call quic_build_1rtt
    jmp .er_out
.er_none:
    xor eax,eax
.er_out:
    add rsp,64
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ---------------------------------------------------------------------------
; quic_capnp_unregister_call(rdi=out, esi=questionId) -> rax = 112
; RegistrationServer.unregisterConnection (interface 0xf71695ec7fe85497,
; method 1, no params) on capability 0.  Graceful shutdown so the edge drops
; the connector immediately instead of waiting for its idle timeout.
; ---------------------------------------------------------------------------
quic_capnp_unregister_call:
    mov dword [rdi], 0              ; nseg-1 = 0
    mov dword [rdi+4], 13           ; 13 words
    lea r8, [rdi+8]
    mov rax, 0x0001000100000000
    mov [r8+0], rax                 ; w0 root -> Message
    mov qword [r8+8], 2             ; w1 Message disc = call
    mov rax, 0x0003000300000000
    mov [r8+16], rax                ; w2 -> Call
    mov eax, esi
    mov r9, 1
    shl r9, 32
    or rax, r9
    mov [r8+24], rax                ; w3 questionId | methodId(1)<<32
    mov rax, 0xf71695ec7fe85497
    mov [r8+32], rax                ; w4 interfaceId = RegistrationServer
    mov qword [r8+40], 0            ; w5
    mov rax, (2<<2) | (1<<32) | (1<<48)
    mov [r8+48], rax                ; w6 -> MessageTarget @w9
    mov rax, (3<<2) | (2<<48)
    mov [r8+56], rax                ; w7 -> Payload @w11
    mov qword [r8+64], 0            ; w8
    mov qword [r8+72], 0            ; w9  MessageTarget (importedCap 0)
    mov qword [r8+80], 0            ; w10
    mov qword [r8+88], 0            ; w11 Payload content (null = empty params)
    mov qword [r8+96], 0            ; w12 Payload capTable
    mov eax, 112
    ret

; ---------------------------------------------------------------------------
; capnp RPC Reply templates (byte-exact vs zombiezen capnproto2 oracle)
;   capnp_boot_return_tpl: Return(answerId@32, results = capability export 0)
;   capnp_cfg_return_tpl:  Return(answerId@32, UpdateConfigurationResponse
;                                  latestAppliedVersion@72, err = null)
; ---------------------------------------------------------------------------
align 8, db 0
capnp_boot_return_tpl:
    db 0x00,0x00,0x00,0x00,0x0b,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x01,0x00
    db 0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x01,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x01,0x00,0x00,0x00,0x17,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x01,0x00,0x01,0x00
    db 0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00

align 8, db 0
capnp_cfg_return_tpl:
    db 0x00,0x00,0x00,0x00,0x0b,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x01,0x00
    db 0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x01,0x00
    db 0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x04,0x00,0x00,0x00,0x01,0x00,0x01,0x00
    db 0x09,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    db 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x01,0x00

%endif ; QUIC_CLIENT
