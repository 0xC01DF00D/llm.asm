; ============================================================================
; drivers/net_rtl8125/rtl8125.inc - Realtek RTL8125 2.5GbE (Killer E3100G)
; ============================================================================
; Minimal polling driver in the hal/net_ops.inc ops shape (init / rx_poll /
; tx_send / link_status).  Register sequences follow the Linux r8169 driver's
; RTL8125 (VER_61/63/64/65/66) paths: MAC OCP writes via OCPDR(0xb0), EPHY
; writes via EPHYAR(0x80), classic 16-byte RX/TX descriptor rings.
; ============================================================================
%ifndef RTL8125_INC
%define RTL8125_INC

; --- registers ---
%define R8_IDR          0x00
%define R8_TX_RING_LO   0x20
%define R8_TX_RING_HI   0x24
%define R8_INT_CFG0     0x34
%define R8_CMD          0x37
%define R8_IMR_8125     0x38
%define R8_ISR_8125     0x3c
%define R8_TCR          0x40        ; TxConfig
%define R8_RCR          0x44        ; RxConfig
%define R8_CFG9346      0x50
%define R8_CONFIG1      0x52
%define R8_PHY_STATUS   0x6c
%define R8_INT_CFG1     0x7a
%define R8_EPHYAR       0x80
%define R8_TX_POLL      0x90        ; TxPoll_8125
%define R8_OCPDR        0xb0
%define R8_OCPAR        0xb4
%define R8_GPHY_OCP     0xb8
%define R8_MCU          0xd3
%define R8_RX_MAX_SIZE  0xda
%define R8_CPLUS_CMD    0xe0
%define R8_RX_RING_LO   0xe4
%define R8_RX_RING_HI   0xe8
%define R8_MISC         0xf0
%define R8_RSS_CTRL     0x4500
%define R8_Q_NUM_CTRL   0x4800

%define R8_CMD_RESET    0x10
%define R8_CMD_RX_TX    0x0c
%define R8_MISC_GATE    0x00080000      ; RXDV_GATED_EN (1 << 19)
%define R8_MCU_OOB      0x80
%define R8_MCU_LLRDY    0x02
%define R8_LINK_UP      0x02
%define R8_EPHY_WRITE   0x80000000
%define R8_OCP_FLAG     0x80000000
%define R8_OWN          0x80000000
%define R8_EOR          0x40000000
%define R8_SINGLE_FRAME 0x30000000      ; FirstFrag | LastFrag
%define R8_RX_ERRORS    0x00780000      ; CRC / RUNT / RES / RWT (0xf << 19)
%define R8_RX_LEN_MASK  0x3fff
%define R8_FRAME_CAP    1518
%define R8_FCS          4

; --- helpers ---------------------------------------------------------------

; rtl8125_ocp_write(rdi=mmio, esi=reg, edx=data)
rtl8125_ocp_write:
    mov eax,esi
    shl eax,15
    or eax,R8_OCP_FLAG
    mov ecx,edx
    and ecx,0xffff
    or eax,ecx
    mov [rdi+R8_OCPDR],eax
    ret

; rtl8125_ocp_read(rdi=mmio, esi=reg) -> eax = u16
rtl8125_ocp_read:
    mov eax,esi
    shl eax,15
    mov [rdi+R8_OCPDR],eax
    mov eax,[rdi+R8_OCPDR]
    and eax,0xffff
    ret

; rtl8125_ocp_modify(rdi=mmio, esi=reg, edx=mask, ecx=set)
rtl8125_ocp_modify:
    push rbx
    push r12
    push r13
    mov r12d,edx
    mov r13d,ecx
    mov eax,esi
    shl eax,15
    mov [rdi+R8_OCPDR],eax
    mov eax,[rdi+R8_OCPDR]
    and eax,0xffff
    mov ecx,eax
    mov eax,r12d
    not eax
    and ecx,eax
    or ecx,r13d
    and ecx,0xffff
    mov eax,esi
    shl eax,15
    or eax,R8_OCP_FLAG
    or eax,ecx
    mov [rdi+R8_OCPDR],eax
    pop r13
    pop r12
    pop rbx
    ret

; rtl8125_ephy_write(rdi=mmio, esi=reg, edx=val)
rtl8125_ephy_write:
    mov eax,esi
    and eax,0x1f
    shl eax,16
    or eax,R8_EPHY_WRITE
    mov ecx,edx
    and ecx,0xffff
    or eax,ecx
    mov [rdi+R8_EPHYAR],eax
    mov ecx,1000000
.w:
    test dword [rdi+R8_EPHYAR],R8_EPHY_WRITE
    jz .done
    pause
    dec ecx
    jnz .w
.done:
    ret

; rtl8125_ephy_read(rdi=mmio, esi=reg) -> eax = u16
rtl8125_ephy_read:
    mov eax,esi
    and eax,0x1f
    shl eax,16
    mov [rdi+R8_EPHYAR],eax
    mov ecx,1000000
.w:
    test dword [rdi+R8_EPHYAR],R8_EPHY_WRITE
    jnz .got
    pause
    dec ecx
    jnz .w
.got:
    mov eax,[rdi+R8_EPHYAR]
    and eax,0xffff
    ret

; rtl8125_delay_ms(edi=ms)
rtl8125_delay_ms:
    push rbx
    mov ebx,edi
    call net_now_ms
    lea r8,[rax+rbx]
.lp:
    call net_now_ms
    cmp rax,r8
    jb .lp
    pop rbx
    ret

; rtl8125_wait8(rdi=mmio, esi=offset, edx=mask, ecx=want) -> eax=1 ok / 0 timeout
rtl8125_wait8:
    mov r8d,0x4000000
.lp:
    movzx eax,byte [rdi+rsi]
    and eax,edx
    cmp eax,ecx
    je .ok
    pause
    dec r8d
    jnz .lp
    xor eax,eax
    ret
.ok:
    mov eax,1
    ret

; rtl8125_ephy_init(rdi=mmio, rsi=table, ecx=count)  entries: dw off, mask, bits
rtl8125_ephy_init:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx,rdi
    mov r12,rsi
    mov r13d,ecx
.lp:
    test r13d,r13d
    jz .done
    movzx r14d,word [r12]
    movzx r15d,word [r12+2]        ; mask
    mov rdi,rbx
    mov esi,r14d
    call rtl8125_ephy_read         ; eax = old
    mov ecx,eax
    mov eax,r15d
    not eax
    and ecx,eax
    movzx eax,word [r12+4]         ; bits
    or ecx,eax
    mov rdi,rbx
    mov esi,r14d
    mov edx,ecx
    call rtl8125_ephy_write
    add r12,6
    dec r13d
    jmp .lp
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; --- init ------------------------------------------------------------------

rtl8125_init:
    push rbx
    push r12
    push r13
    mov rbx,[net_mmio]

    ; MAC version via TxConfig XID (0x7cf mask). Read once and keep it:
    ; rtl_hw_start_8125 rewrites TxConfig bits 7..10, which overlap the XID
    ; mask, so a re-init (/net up) must reuse the first read.
    mov eax,[rtl8125_xid]
    test eax,eax
    jnz .have_xid
    mov eax,[rbx+R8_TCR]
    and eax,0x7cf
    mov [rtl8125_xid],eax
.have_xid:
    mov [net_xid],eax
    cmp byte [net_quiet],0
    jne .no_print
    lea rdi,[k_rtl8125_xid_val]
    call puts
    mov eax,[rtl8125_xid]
    call hex
    lea rdi,[k_rtl8125_nl]
    call puts
.no_print:
    mov eax,[rtl8125_xid]               ; puts/hex clobber eax: reload the XID
    cmp eax,0x609
    je .ver_ok                          ; RTL8125A (8125A ephy table)
    ; RTL8125B family (0x641, 0x64b, 0x681, 0x688..0x68b, 0x708, ...);
    ; every revision other than 0x609 uses the 8125B ephy init table.
    cmp eax,0x640
    jb .unsupported
    cmp eax,0x6ff
    jbe .ver_ok
    cmp eax,0x700
    jb .unsupported
    cmp eax,0x70f
    ja .unsupported
.ver_ok:

    ; ---- rtl_hw_init_8125 ----
    mov eax,[rbx+R8_MISC]
    or eax,R8_MISC_GATE
    mov [rbx+R8_MISC],eax
    mov edi,2
    call rtl8125_delay_ms
    and byte [rbx+R8_CMD],0xf3
    mov edi,1
    call rtl8125_delay_ms
    and byte [rbx+R8_MCU],0x7f
    mov rdi,rbx
    mov esi,0xe8de
    mov edx,0x4000
    xor ecx,ecx
    call rtl8125_ocp_modify
    mov rdi,rbx
    mov esi,R8_MCU
    mov edx,R8_MCU_LLRDY
    mov ecx,R8_MCU_LLRDY
    call rtl8125_wait8
    mov rdi,rbx
    mov esi,0xc0aa
    mov edx,0x07d0
    call rtl8125_ocp_write
    mov rdi,rbx
    mov esi,0xc0a6
    mov edx,0x0150
    call rtl8125_ocp_write
    mov rdi,rbx
    mov esi,0xc01e
    mov edx,0x5555
    call rtl8125_ocp_write
    mov rdi,rbx
    mov esi,R8_MCU
    mov edx,R8_MCU_LLRDY
    mov ecx,R8_MCU_LLRDY
    call rtl8125_wait8

    ; ---- rtl_hw_reset ----
    mov byte [rbx+R8_CMD],R8_CMD_RESET
    mov rdi,rbx
    mov esi,R8_CMD
    mov edx,R8_CMD_RESET
    xor ecx,ecx
    call rtl8125_wait8

    ; ---- station MAC ----
    mov eax,[rbx+R8_IDR]
    movzx ecx,word [rbx+R8_IDR+4]
    test al,1
    jnz .bad_mac
    mov r8d,eax
    or r8d,ecx
    jz .bad_mac
    mov [net_mac],eax
    mov [net_mac+4],cx

    ; ---- unlock config regs ----
    mov byte [rbx+R8_CFG9346],0xc0

    ; ---- rtl_hw_start_8125 ----
    mov byte [rbx+R8_INT_CFG0],0
    mov edi,0xa00
.clr_coal:
    mov dword [rbx+rdi],0
    add edi,4
    cmp edi,0xa80
    jb .clr_coal
    mov word [rbx+R8_INT_CFG1],0
    mov rdi,rbx
    mov esi,0xea84
    xor edx,edx
    mov ecx,3
    call rtl8125_ocp_modify

    ; ---- rtl_hw_start_8125b (ephy + common) ----
    mov rdi,rbx
    cmp dword [rtl8125_xid],0x609
    jne .e_8125b
    lea rsi,[rtl8125_e_8125a]
    mov ecx,12
    jmp .e_go
.e_8125b:
    lea rsi,[rtl8125_e_8125b]
    mov ecx,6
.e_go:
    call rtl8125_ephy_init

    mov word [rbx+0x382],0x221b
    mov dword [rbx+R8_RSS_CTRL],0
    mov word [rbx+R8_Q_NUM_CTRL],0
    mov rdi,rbx
    mov esi,0xd40a
    mov edx,0x0010
    xor ecx,ecx
    call rtl8125_ocp_modify
    and byte [rbx+R8_CONFIG1],0xef
    mov rdi,rbx
    mov esi,0xc140
    mov edx,0xffff
    call rtl8125_ocp_write
    mov rdi,rbx
    mov esi,0xc142
    mov edx,0xffff
    call rtl8125_ocp_write

    ; OCP modify list: (reg, mask, set) triples
    lea r13,[rtl8125_ocp_mods]
.ocp_lp:
    movzx esi,word [r13]
    test esi,esi
    jz .ocp_done
    movzx edx,word [r13+2]
    movzx ecx,word [r13+4]
    mov rdi,rbx
    call rtl8125_ocp_modify
    add r13,6
    jmp .ocp_lp
.ocp_done:
    ; 0xeb54: 0 -> 1, udelay, 1 -> 0
    mov rdi,rbx
    mov esi,0xeb54
    xor edx,edx
    mov ecx,1
    call rtl8125_ocp_modify
    mov rdi,rbx
    mov esi,0xeb54
    mov edx,1
    xor ecx,ecx
    call rtl8125_ocp_modify
    and word [rbx+0x1880],0xffcf
    mov rdi,rbx
    mov esi,0xe098
    mov edx,0xc302
    call rtl8125_ocp_write

    ; wait e00e bit 13 clear (timeout loop)
    mov r12d,100000
.e00e_wait:
    mov rdi,rbx
    mov esi,0xe00e
    call rtl8125_ocp_read
    test eax,0x2000
    jz .e00e_ok
    pause
    dec r12d
    jnz .e00e_wait
.e00e_ok:
    ; disable rxdv gate
    and dword [rbx+R8_MISC],~R8_MISC_GATE

    ; ---- rings ----
    lea rdi,[net_rx_ring]
    lea rsi,[net_rx_bufs]
    mov ecx,NET_RX_DESC_CNT
    mov r8d,R8_OWN | NET_PKT_BUF_STRIDE
    call rtl8125_ring_fill
    lea rdi,[net_tx_ring]
    lea rsi,[net_tx_bufs]
    mov ecx,NET_TX_DESC_CNT
    xor r8d,r8d
    call rtl8125_ring_fill
    mov dword [net_rx_cur],0
    mov dword [net_tx_cur],0
    sfence

    ; Tx/Rx descriptor base registers (high dword first)
    lea rax,[net_tx_ring]
    mov rcx,rax
    shr rcx,32
    mov [rbx+R8_TX_RING_HI],ecx
    mov [rbx+R8_TX_RING_LO],eax
    lea rax,[net_rx_ring]
    mov rcx,rax
    shr rcx,32
    mov [rbx+R8_RX_RING_HI],ecx
    mov [rbx+R8_RX_RING_LO],eax

    mov word [rbx+R8_RX_MAX_SIZE],R8_FRAME_CAP + R8_FCS
    mov dword [rbx+R8_RSS_CTRL],0
    mov byte [rbx+R8_CFG9346],0
    mov byte [rbx+R8_CMD],R8_CMD_RX_TX

    ; RxConfig: RX_FETCH_DFLT_8125 | RX_DMA_BURST | RX_PAUSE_SLOT_ON
    mov eax,(8 << 27) | (7 << 8) | (1 << 11)
    mov [rbx+R8_RCR],eax
    ; TxConfig: IFG=3, DMA burst=7, auto FIFO
    mov dword [rbx+R8_TCR],(3 << 24) | (7 << 8) | (1 << 7)
    ; RxConfig: clear accept-err mask + VLAN bits, accept broadcast/multicast/own
    mov eax,[rbx+R8_RCR]
    and eax,~(0x30 | (1 << 22) | (1 << 23))
    or eax,0x0e
    mov [rbx+R8_RCR],eax
    mov dword [rbx+R8_IMR_8125],0

    mov eax,1
    jmp .out
.unsupported:
    mov dword [net_diag],31
    lea rdi,[k_rtl8125_xid]
    jmp .fail
.bad_mac:
    mov dword [net_diag],32
    lea rdi,[k_rtl8125_mac]
.fail:
    call puts
    xor eax,eax
.out:
    pop r13
    pop r12
    pop rbx
    ret

; rdi=ring, rsi=bufs, ecx=count, r8d=initial opts1
rtl8125_ring_fill:
.next:
    mov [rdi+8],rsi
    mov dword [rdi+4],0
    mov [rdi],r8d
    add rdi,16
    add rsi,NET_PKT_BUF_STRIDE
    dec ecx
    jnz .next
    or dword [rdi-16],R8_EOR
    ret

; ---------------------------------------------------------------------------
; rtl8125_rx_poll(rdi=dst, esi=cap) -> eax = frame length (0 = none)
; ---------------------------------------------------------------------------
rtl8125_rx_poll:
    lea r8,[net_rx_ring]
    mov r10d,NET_RX_DESC_CNT
.next:
    mov r9d,[net_rx_cur]
    mov edx,r9d
    shl edx,4
    add rdx,r8
    mov eax,[rdx]
    test eax,R8_OWN
    jnz .empty
    lfence
    xor r11d,r11d
    mov ecx,eax
    and ecx,R8_SINGLE_FRAME | R8_RX_ERRORS
    cmp ecx,R8_SINGLE_FRAME
    jne .recycle
    and eax,R8_RX_LEN_MASK
    lea ecx,[eax-R8_FCS]
    cmp ecx,14
    jb .recycle
    cmp ecx,R8_FRAME_CAP
    ja .recycle
    cmp ecx,esi
    ja .recycle
    mov r11d,ecx
    mov rsi,[rdx+8]
    rep movsb
.recycle:
    mov dword [rdx+4],0
    mov eax,R8_OWN | NET_PKT_BUF_STRIDE
    cmp r9d,NET_RX_DESC_MASK
    jne .publish
    or eax,R8_EOR
.publish:
    sfence
    mov [rdx],eax
    inc r9d
    and r9d,NET_RX_DESC_MASK
    mov [net_rx_cur],r9d
    test r11d,r11d
    jnz .received
    dec r10d
    jnz .next
.empty:
    xor eax,eax
    ret
.received:
    inc qword [net_rx_pkts]
    mov eax,r11d
    ret

; ---------------------------------------------------------------------------
; rtl8125_tx_send(rdi=hdr, esi=len) -> eax = 1 ok / 0 busy
; ---------------------------------------------------------------------------
rtl8125_tx_send:
    cmp esi,14
    jb .busy
    cmp esi,R8_FRAME_CAP
    ja .busy
    mov r8d,[net_tx_cur]
    mov edx,r8d
    shl edx,4
    lea rax,[net_tx_ring]
    add rdx,rax
    test dword [rdx],R8_OWN
    jnz .busy
    mov ecx,esi
    mov r9d,esi
    mov rsi,rdi
    mov rdi,[rdx+8]
    rep movsb
    mov ecx,60
    sub ecx,r9d
    jbe .commit
    xor eax,eax
    rep stosb
    mov r9d,60
.commit:
    or r9d,R8_OWN | R8_SINGLE_FRAME
    cmp r8d,NET_TX_DESC_MASK
    jne .publish
    or r9d,R8_EOR
.publish:
    mov dword [rdx+4],0
    sfence
    mov [rdx],r9d
    sfence
    mov rax,[net_mmio]
    mov word [rax+R8_TX_POLL],1
    inc r8d
    and r8d,NET_TX_DESC_MASK
    mov [net_tx_cur],r8d
    inc qword [net_tx_pkts]
    mov eax,1
    ret
.busy:
    xor eax,eax
    ret

; ---------------------------------------------------------------------------
; rtl8125_link_status() -> eax = 1 link up
; ---------------------------------------------------------------------------
rtl8125_link_status:
    xor eax,eax
    mov rdx,[net_mmio]
    test byte [rdx+R8_PHY_STATUS],R8_LINK_UP
    setnz al
    ret

align 4, db 0
rtl8125_ops:
    dd rtl8125_init - rtl8125_ops, rtl8125_rx_poll - rtl8125_ops
    dd rtl8125_tx_send - rtl8125_ops, rtl8125_link_status - rtl8125_ops

; OCP modify table: (reg, mask, set) word triples, 0-terminated
align 2
rtl8125_ocp_mods:
    dw 0xd3e2, 0x0fff, 0x03a9
    dw 0xd3e4, 0x00ff, 0x0000
    dw 0xe860, 0x0000, 0x0080
    dw 0xeb58, 0x0001, 0x0000
    dw 0xe614, 0x0700, 0x0200
    dw 0xe63e, 0x0c30, 0x0000
    dw 0xc0b4, 0x0000, 0x000c
    dw 0xeb6a, 0x00ff, 0x0033
    dw 0xeb50, 0x03e0, 0x0040
    dw 0xe056, 0x00f0, 0x0000
    dw 0xe040, 0x1000, 0x0000
    dw 0xea1c, 0x0003, 0x0001
    dw 0xea1c, 0x0004, 0x0000
    dw 0xe0c0, 0x4f0f, 0x4403
    dw 0xe052, 0x0080, 0x0068
    dw 0xd430, 0x0fff, 0x047f
    dw 0xea1c, 0x0004, 0x0000
    dw 0, 0, 0

; ephy init tables: (offset, mask, bits) word triples
rtl8125_e_8125b:
    dw 0x0b, 0xffff, 0xa908
    dw 0x1e, 0xffff, 0x20eb
    dw 0x4b, 0xffff, 0xa908
    dw 0x5e, 0xffff, 0x20eb
    dw 0x22, 0x0030, 0x0020
    dw 0x62, 0x0030, 0x0020
rtl8125_e_8125a:
    dw 0x04, 0xffff, 0xd000
    dw 0x0a, 0xffff, 0x8653
    dw 0x23, 0xffff, 0xab66
    dw 0x20, 0xffff, 0x9455
    dw 0x21, 0xffff, 0x99ff
    dw 0x29, 0xffff, 0xfe04
    dw 0x44, 0xffff, 0xd000
    dw 0x4a, 0xffff, 0x8653
    dw 0x63, 0xffff, 0xab66
    dw 0x60, 0xffff, 0x9455
    dw 0x61, 0xffff, 0x99ff
    dw 0x69, 0xffff, 0xfe04

rtl8125_xid:      dd 0
k_rtl8125_xid:    db `NET: unsupported Realtek RTL8125 MAC revision\r\n`,0
k_rtl8125_xid_val: db `NET: RTL8125 xid=0x`,0
k_rtl8125_nl:     db 13,10,0
k_rtl8125_mac:    db `NET: RTL8125 has no valid station MAC\r\n`,0

%endif ; RTL8125_INC
