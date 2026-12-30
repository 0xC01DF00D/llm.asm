; ============================================================================
; gpu/ga10x_unlock.inc - M1b7u: V67 Booter transaction -> full-rate tensor cores
; ============================================================================
; GeForce GA10x/AD10x silicon issues FP16/BF16/TF32 tensor math with FP32
; accumulation at HALF rate. The rate is not a clock limit: two BAR0 speed
; selectors control it per pipe family, but their writes are gated by the
; FEAT_OVR privilege-level mask, which only the heavy-secure (L3) context of
; the GSP/SEC2 secure boot chain may open. This stage reuses the exact M1
; cold-boot sequence llm.asm already runs (FWSEC-FRTS -> Radix3 + WprMeta +
; patched BooterLoad) and swaps ONE thing for a single Booter launch: the
; GspFwWprMeta signature pointer (offsets 72/80) points at the V67 overflow
; image (ga10x_unlock_payload.inc) instead of .fwsignature_ga10x. The Booter
; authenticates it, the overflow hijacks its return into the write chain, and
; the privileged PLM writes land. Then:
;
;   1. restore the stock signature fields and the FWSEC WPR2/FRTS carve,
;   2. host-write SS0 <- 0x88888888 / SS1 <- 0x8 (full rate) and read back,
;   3. PCIe Function-Level Reset: the only proven way to hand the card back
;      to the stock boot flow (WPR2 must be down for _kgspBootGspRm), while
;      the selectors and PLM survive (only power loss resets them),
;   4. return "restart": ga102_run_fwsec_frts() re-runs M1a/M1b from the top
;      with the real signature, and the SM86 HMMA.16816.F32.* prefill kernels
;      now schedule at full tensor issue rate. Decode (DP4A/IMMA, memory
;      bound) is unaffected, as on Linux gpu_unlock systems.
;
; Gates (any failure skips the unlock and boots normally, never bricks):
;   - BAR0 alive, FEAT_OVR_PLM readable and closed (or already open: the
;     warm-reboot path just refreshes the selectors and continues),
;   - Booter blob identity: the V67 gadget offsets are pinned to the exact
;     610.43.03 BooterLoad image (size/patch_loc/data_off/dmem/imem/ucode_id
;     are compared against the extracted build constants),
;   - PCIe FLR capability present in DEVCAP,
;   - display ownership: an FLR resets the display engine, so when this GPU
;     owns the UEFI GOP scanout the unlock is skipped (build with
;     GPU_TENSOR_UNLOCK_FORCE=1 to accept a blank console), because nothing
;     in the post-ExitBootServices path re-programs the scanout.
;
; Included from ga10x_m1.inc (after its register defines and falcon helpers);
; the static V67 image is included from the loader data region.
; ============================================================================

%ifndef GA10X_UNLOCK
%define GA10X_UNLOCK

; ---------------------------------------------------------------------------
; FEAT_OVR aperture (GA10x and AD10x share these BAR0 offsets)
; ---------------------------------------------------------------------------
%define UNLK_FEAT_PLM          0x00823804   ; FEAT_OVR_PLM: write gate for SS0/SS1
%define UNLK_FEAT_SS0          0x0082381c   ; FEAT_OVR_SM_SPD   (eight 4-bit fields)
%define UNLK_FEAT_SS1          0x00823820   ; FEAT_OVR_SM_SPD_1 (one 4-bit field)
%define UNLK_SS0_UNLOCK        0x88888888   ; every field: override + full rate
%define UNLK_SS1_UNLOCK        0x00000008   ; IMLA4:    override + full rate
%define UNLK_PLM_OPEN          0xffffffff
%define UNLK_WPR_CFG_PLM       0x001fa7cc
%define UNLK_WPR_CFG_OPEN      0xfffff0ff
%define UNLK_WPR_PLM           0x001fa7c4   ; AD10x only
%define UNLK_FBPA_PLM          0x009a0148   ; AD10x only (optional in silicon)

; ---------------------------------------------------------------------------
; GFW (GPU firmware boot) and Falcon evidence registers
; ---------------------------------------------------------------------------
%define UNLK_GFW_PLM           0x00118128
%define UNLK_GFW_BOOT          0x00118234
%define UNLK_GFW_BOOT_DONE     0xff         ; GFW_BOOT[7:0] when boot complete
%define UNLK_GFW_PLM_L0        0x1          ; PLM bit0: L0 may read
%define UNLK_FALCON_HALTED     0x10         ; CPUCTL bit4
%define UNLK_FALCON_RESET_PLM  0x3c4        ; RESET_PLM, offset from FLCN base

; ---------------------------------------------------------------------------
; PCI configuration (ECAM) offsets and PCIe capability bits
; ---------------------------------------------------------------------------
%define UNLK_PCI_CMD           0x04
%define UNLK_PCI_CMD_MEM       0x0002
%define UNLK_PCI_CMD_BME       0x0004
%define UNLK_PCI_VENDOR        0x00
%define UNLK_PCI_BAR0          0x10
%define UNLK_PCI_CAPLIST       0x34
%define UNLK_CAP_ID_PCIE       0x10
%define UNLK_PCIE_DEVCAP       0x04
%define UNLK_PCIE_DEVCTL       0x08
%define UNLK_PCIE_DEVSTA       0x0a
%define UNLK_PCIE_DEVCAP_FLR   0x10000000   ; DEVCAP bit 28: FLR capable
%define UNLK_PCIE_DEVCTL_FLR   0x8000       ; DEVCTL bit 15: initiate FLR
%define UNLK_PCIE_DEVSTA_TRPND 0x0020       ; DEVSTA bit 5: transaction pending

; ---------------------------------------------------------------------------
; Booter blob layout the V67 gadget offsets were mined from (NVIDIA 610.43.03
; BooterLoad PROD image). Mismatch => skip the unlock, boot stock.
; ---------------------------------------------------------------------------
%ifdef GPU_TARGET_AD10X
%define UNLK_BLOB_SIZE         0xde00
%define UNLK_BLOB_PATCH        0x7e10
%define UNLK_BLOB_DATA_OFF     0x7e00
%define UNLK_BLOB_DMEM         0x6000
%define UNLK_BLOB_IMEM         0x7d00
%else
%define UNLK_BLOB_SIZE         60416
%define UNLK_BLOB_PATCH        35344
%define UNLK_BLOB_DATA_OFF     35328
%define UNLK_BLOB_DMEM         25088
%define UNLK_BLOB_IMEM         35072
%endif
%define UNLK_BLOB_UCODE        3

; TSC budgets (~2.5e9 ticks/s): TRPND 1 s, BAR0 return 1 s, GFW boot 2.2 s.
%define UNLK_TSC_1S            2500000000
%define UNLK_TSC_GFW           5500000000

; ---------------------------------------------------------------------------
; unlock_pcie_cap() -> eax = PCIe cap offset inside ECAM config space, or 0
; ---------------------------------------------------------------------------
unlock_pcie_cap:
    push rbx
    mov rbx,[gpu_ecam]
    test rbx,rbx
    jz .none
    movzx ecx,byte [rbx+UNLK_PCI_CAPLIST]
    and ecx,0xfc
.walk:
    test ecx,ecx
    jz .none
    cmp byte [rbx+rcx],UNLK_CAP_ID_PCIE
    je .found
    movzx ecx,byte [rbx+rcx+1]
    and ecx,0xfc
    jmp .walk
.found:
    mov eax,ecx
    pop rbx
    ret
.none:
    xor eax,eax
    pop rbx
    ret

; ---------------------------------------------------------------------------
; unlock_restore_meta() - put the stock signature fields and the FWSEC
; WPR2/FRTS carve back, as the Booter left them extended after the launch.
; Preserves everything except rax/rcx/rdx/rsi/rdi.
; ---------------------------------------------------------------------------
unlock_restore_meta:
    push r14
    mov r14,[gpu_bar0]
    lea rax,[gsp_sig_buf]
    mov [gsp_wpr_meta+R610_WPR.signature_dma],rax
    mov rax,[fw_ranges+40]
    mov [gsp_wpr_meta+R610_WPR.signature_size],rax
    mov eax,[gpu_unlock_wpr2_lo]
    mov [r14+NV_PFB_PRI_MMU_WPR2_ADDR_LO],eax
    mov eax,[gpu_unlock_wpr2_hi]
    mov [r14+NV_PFB_PRI_MMU_WPR2_ADDR_HI],eax
    mfence
    pop r14
    ret

; ---------------------------------------------------------------------------
; unlock_flr() -> eax=1 ok / 0 fail. r14 (BAR0) preserved.
; PCIe Function-Level Reset with the post-FLR containment waits, mirroring
; the proven gpu_unlock sequence: BME off -> FLR -> TRPND clear -> config
; back (MEM first, BME only after containment) -> BAR0 chip ID -> GFW boot
; complete -> WPR2 must be down.
; ---------------------------------------------------------------------------
unlock_flr:
    push rbx
    push rbp
    push r12
    push r13
    push r15
    mov rbx,[gpu_ecam]
    test rbx,rbx
    jz .fail

    ; Snapshot config state: command word, BAR0 assignment, BAR0 chip ID.
    movzx eax,word [rbx+UNLK_PCI_CMD]
    mov [gpu_unlock_cmd],eax
    mov eax,[rbx+UNLK_PCI_BAR0]
    mov [gpu_unlock_bar0cfg],eax
    mov eax,[r14+NV_PMC_BOOT_0]
    mov [gpu_unlock_chip],eax

    ; No bus-master traffic may be live across the reset.
    movzx eax,word [rbx+UNLK_PCI_CMD]
    and eax,~UNLK_PCI_CMD_BME
    mov [rbx+UNLK_PCI_CMD],ax

    call unlock_pcie_cap
    test eax,eax
    jz .fail
    mov r12d,eax
    mov edx,[rbx+r12+UNLK_PCIE_DEVCAP]
    test edx,UNLK_PCIE_DEVCAP_FLR
    jz .fail

    ; Initiate the FLR and wait for Transaction Pending to clear (~1 s).
    movzx eax,word [rbx+r12+UNLK_PCIE_DEVCTL]
    or eax,UNLK_PCIE_DEVCTL_FLR
    mov [rbx+r12+UNLK_PCIE_DEVCTL],ax
    mov r15,UNLK_TSC_1S
    rdtsc
    shl rdx,32
    or rax,rdx
    mov r13,rax
.wait_trpnd:
    pause
    movzx eax,word [rbx+r12+UNLK_PCIE_DEVSTA]
    test eax,UNLK_PCIE_DEVSTA_TRPND
    jz .trpnd_done
    rdtsc
    shl rdx,32
    or rax,rdx
    sub rax,r13
    cmp rax,r15
    jb .wait_trpnd
    jmp .fail
.trpnd_done:

    ; Config space must answer again (vendor dword not all ones, ~1 s).
    mov r15,UNLK_TSC_1S
    rdtsc
    shl rdx,32
    or rax,rdx
    mov r13,rax
.wait_vendor:
    pause
    mov eax,[rbx+UNLK_PCI_VENDOR]
    cmp eax,0xffffffff
    jne .vendor_ok
    rdtsc
    shl rdx,32
    or rax,rdx
    sub rax,r13
    cmp rax,r15
    jb .wait_vendor
    jmp .fail
.vendor_ok:

    ; Restore memory decode (MEM on, BME still off) so BAR0 answers, and
    ; re-assert the BAR0 assignment in case the platform cleared it.
    mov eax,[gpu_unlock_cmd]
    and eax,~UNLK_PCI_CMD_BME
    or eax,UNLK_PCI_CMD_MEM
    mov [rbx+UNLK_PCI_CMD],ax
    mov eax,[rbx+UNLK_PCI_BAR0]
    cmp eax,[gpu_unlock_bar0cfg]
    je .bar_ok
    mov eax,[gpu_unlock_bar0cfg]
    mov [rbx+UNLK_PCI_BAR0],eax
.bar_ok:

    ; BAR0 must report the saved chip ID again (~1 s).
    mov r15,UNLK_TSC_1S
    rdtsc
    shl rdx,32
    or rax,rdx
    mov r13,rax
.wait_bar:
    lfence
    mov eax,[r14+NV_PMC_BOOT_0]
    cmp eax,[gpu_unlock_chip]
    je .bar_ready
    rdtsc
    shl rdx,32
    or rax,rdx
    sub rax,r13
    cmp rax,r15
    jb .wait_bar
    jmp .fail
.bar_ready:

    ; GFW (ROM firmware) must finish booting: CPUCTL halted, PLM L0-readable,
    ; GFW_BOOT[7:0] == 0xFF (~2.2 s).
    mov r15,UNLK_TSC_GFW
    rdtsc
    shl rdx,32
    or rax,rdx
    mov r13,rax
.wait_gfw:
    lfence
    mov eax,[r14+GSP_FLCN_BASE+FLCN_CPUCTL]
    cmp eax,0xffffffff
    je .gfw_retry
    test eax,UNLK_FALCON_HALTED
    jz .gfw_retry
    mov edx,[r14+UNLK_GFW_PLM]
    cmp edx,0xffffffff
    je .gfw_retry
    test edx,UNLK_GFW_PLM_L0
    jz .gfw_retry
    mov esi,[r14+UNLK_GFW_BOOT]
    cmp esi,0xffffffff
    je .gfw_retry
    and esi,0xff
    cmp esi,UNLK_GFW_BOOT_DONE
    je .gfw_done
.gfw_retry:
    pause
    rdtsc
    shl rdx,32
    or rax,rdx
    sub rax,r13
    cmp rax,r15
    jb .wait_gfw
    jmp .fail
.gfw_done:

    ; Containment complete: no pending transaction, full saved command back
    ; (MEM + BME).
    movzx eax,word [rbx+r12+UNLK_PCIE_DEVSTA]
    test eax,UNLK_PCIE_DEVSTA_TRPND
    jnz .fail
    mov eax,[gpu_unlock_cmd]
    mov [rbx+UNLK_PCI_CMD],ax
    movzx eax,word [rbx+UNLK_PCI_CMD]
    cmp eax,[gpu_unlock_cmd]
    jne .fail

    ; WPR2 must be down: the stock boot rejects HI.VAL != 0.
    mov eax,[r14+NV_PFB_PRI_MMU_WPR2_ADDR_HI]
    shr eax,4
    jnz .fail

    mov eax,1
    jmp .out
.fail:
    xor eax,eax
.out:
    pop r15
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ---------------------------------------------------------------------------
; ga10x_tensor_unlock() -> eax:
;   0 = fatal (GPU unusable; abort boot)
;   1 = continue M1 in place (skipped, or warm-reboot selector refresh)
;   2 = FLR performed: restart ga102_run_fwsec_frts from the top
; Called from the M1b hook (after BooterLoad prep, before the real SEC2
; launch) with the M1a FWSEC-FRTS carve and the M1b radix/meta in place.
; ---------------------------------------------------------------------------
ga10x_tensor_unlock:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov r14,[gpu_bar0]

    ; --- Gate 1: BAR0 must be alive ---
    mov eax,[r14+NV_PMC_BOOT_0]
    cmp eax,0xffffffff
    je .fatal

    ; --- Gate 2: PLM already open means a warm reset kept the unlock ---
    mov eax,[r14+UNLK_FEAT_PLM]
    cmp eax,UNLK_PLM_OPEN
    je .already_open
    show32 k_unlk_plm0,eax

%ifndef GPU_TENSOR_UNLOCK_FORCE
    ; --- Gate 3: an FLR resets the display engine; never blank the console ---
    cmp dword [gpu_unlock_force],0
    jne .display_ok                 ; /unlock requested it explicitly
    mov rax,[gop_owner]
    test rax,rax
    jz .display_ok
    mov rbx,[gpu_pci_record]
    test rbx,rbx
    jz .display_ok
    mov eax,[rbx]
    cmp eax,dword [gop_owner]
    jne .display_ok
    say k_unlk_display
    call nl
    mov dword [gpu_unlock_state],3
    mov eax,1
    jmp .out
.display_ok:
%endif

    ; --- Gate 4: Booter blob identity (gadget offsets are version-pinned) ---
    mov eax,BOOTER_LOAD_SIZE
    cmp eax,UNLK_BLOB_SIZE
    jne .blob_bad
    mov eax,BOOTER_LOAD_PATCH_LOC
    cmp eax,UNLK_BLOB_PATCH
    jne .blob_bad
    mov eax,BOOTER_LOAD_DATA_OFF
    cmp eax,UNLK_BLOB_DATA_OFF
    jne .blob_bad
    mov eax,BOOTER_LOAD_DMEM_SIZE
    cmp eax,UNLK_BLOB_DMEM
    jne .blob_bad
    mov eax,BOOTER_LOAD_IMEM_SIZE
    cmp eax,UNLK_BLOB_IMEM
    jne .blob_bad
    mov eax,BOOTER_LOAD_UCODE_ID
    cmp eax,UNLK_BLOB_UCODE
    jne .blob_bad

    ; --- Gate 5: the recovery path needs PCIe FLR capability ---
    call unlock_pcie_cap
    test eax,eax
    jz .no_flr
    mov [gpu_unlock_cap],eax
    mov rbx,[gpu_ecam]
    mov edx,[rbx+rax+UNLK_PCIE_DEVCAP]
    test edx,UNLK_PCIE_DEVCAP_FLR
    jz .no_flr

    ; === Exploit launch: V67 payload as the "GSP signature" ===
    ; Copy the static image into the 4K-aligned DMA buffer.
    lea rsi,[unlock_payload_img]
    lea rdi,[unlock_payload_buf]
    mov ecx,UNLK_PAYLOAD_SIZE/4
    rep movsd

    ; Snapshot the FWSEC WPR2/FRTS carve for the post-launch restore.
    mov eax,[r14+NV_PFB_PRI_MMU_WPR2_ADDR_LO]
    mov [gpu_unlock_wpr2_lo],eax
    mov eax,[r14+NV_PFB_PRI_MMU_WPR2_ADDR_HI]
    mov [gpu_unlock_wpr2_hi],eax

    ; Point GspFwWprMeta at the overflow image: the Booter DMA-loads it as
    ; the signature and the V67 chain runs inside its HS context.
    lea rax,[unlock_payload_buf]
    mov [gsp_wpr_meta+R610_WPR.signature_dma],rax
    mov qword [gsp_wpr_meta+R610_WPR.signature_size],UNLK_PAYLOAD_SIZE
    mfence

    ; Launch the (already patched) BooterLoad on SEC2, exactly like M1b
    ; step 8, but with the swapped signature.
    mov r12d,SEC2_FLCN_BASE
    mov r13d,SEC2_RISCV_BASE
    mov ebp,SEC2_FBIF_BASE
    call flcn_reset_falcon
    test eax,eax
    jz .exp_fail

    lea rdi,[m1_hs_params]
    lea rax,[fwsec_dma_buf]
    mov [rdi+0],rax
    mov dword [rdi+8],BOOTER_LOAD_CODE_OFF
    mov dword [rdi+12],0                ; imemPa = 0
    mov dword [rdi+16],BOOTER_LOAD_CODE_OFF ; imemVa = appCodeOffset
    mov dword [rdi+20],BOOTER_LOAD_IMEM_SIZE
    mov dword [rdi+24],BOOTER_LOAD_DATA_OFF
    mov dword [rdi+28],0                ; dmemPa = 0
    mov dword [rdi+32],0xffffffff       ; dmemVa = INVALID
    mov dword [rdi+36],BOOTER_LOAD_DMEM_SIZE
    mov dword [rdi+40],BOOTER_LOAD_SIG_DMEM
    mov dword [rdi+44],BOOTER_LOAD_ENG_MASK
    mov dword [rdi+48],BOOTER_LOAD_UCODE_ID
    mov dword [rdi+52],1                ; write/read MB0/MB1
    lea rax,[gsp_wpr_meta]
    mov [rdi+56],eax                    ; MB0 = lo32(pa(WprMeta))
    shr rax,32
    mov [rdi+60],eax                    ; MB1 = hi32(pa(WprMeta))
    mfence
    call flcn_exec_hs
    test eax,eax
    jz .exp_fail

    ; --- Validate the chain's evidence and the privileged write outcomes ---
    mov eax,[r14+SEC2_FLCN_BASE+UNLK_FALCON_RESET_PLM]
    show32 k_unlk_rplm,eax
    and eax,0xff
    cmp eax,0xff
    jne .exp_fail
    mov eax,[r14+UNLK_WPR_CFG_PLM]
    cmp eax,UNLK_WPR_CFG_OPEN
    jne .exp_fail
    mov eax,[r14+UNLK_FEAT_PLM]
    cmp eax,UNLK_PLM_OPEN
    jne .exp_fail
%ifdef GPU_TARGET_AD10X
    cmp dword [m1_hs_params+56],UNLK_AD102_MARKER
    jne .exp_fail
    mov eax,[r14+UNLK_WPR_PLM]
    cmp eax,UNLK_PLM_OPEN
    jne .exp_fail
    show32 k_unlk_fbpa,[r14+UNLK_FBPA_PLM]
%else
    show32 k_unlk_mb0,[m1_hs_params+56]
    show32 k_unlk_mb1,[m1_hs_params+60]
%endif
    call nl

    ; --- Restore stock signature + WPR2 carve before the host writes ---
    call unlock_restore_meta

    ; === Host writes: the full-rate speed selectors (the whole point) ===
    mov dword [r14+UNLK_FEAT_SS0],UNLK_SS0_UNLOCK
    mov dword [r14+UNLK_FEAT_SS1],UNLK_SS1_UNLOCK
    mov eax,[r14+UNLK_FEAT_SS0]
    cmp eax,UNLK_SS0_UNLOCK
    jne .sel_fail
    mov eax,[r14+UNLK_FEAT_SS1]
    cmp eax,UNLK_SS1_UNLOCK
    jne .sel_fail
    show32 k_unlk_ss0,[r14+UNLK_FEAT_SS0]
    show32 k_unlk_ss1,[r14+UNLK_FEAT_SS1]
    call nl

    ; --- PCIe FLR: back to a clean, stock-bootable cold state ---
    call unlock_flr
    test eax,eax
    jz .flr_failed

    ; Post-FLR: the selectors and PLM must have survived the reset.
    mov eax,[r14+UNLK_FEAT_SS0]
    cmp eax,UNLK_SS0_UNLOCK
    jne .flr_failed
    mov eax,[r14+UNLK_FEAT_SS1]
    cmp eax,UNLK_SS1_UNLOCK
    jne .flr_failed
    say k_unlk_done
    show32 k_unlk_ss0,[r14+UNLK_FEAT_SS0]
    show32 k_unlk_ss1,[r14+UNLK_FEAT_SS1]
    show32 k_unlk_plm1,[r14+UNLK_FEAT_PLM]
    call nl
    mov dword [gpu_unlock_state],1
    mov eax,2
    jmp .out

; ---------------------------------------------------------------------------
.already_open:
    ; Warm reset kept the PLM open: the selectors are host-writable again,
    ; no Booter launch or FLR needed.
    mov dword [r14+UNLK_FEAT_SS0],UNLK_SS0_UNLOCK
    mov dword [r14+UNLK_FEAT_SS1],UNLK_SS1_UNLOCK
    mov eax,[r14+UNLK_FEAT_SS0]
    cmp eax,UNLK_SS0_UNLOCK
    jne .sel_soft_fail
    mov eax,[r14+UNLK_FEAT_SS1]
    cmp eax,UNLK_SS1_UNLOCK
    jne .sel_soft_fail
    say k_unlk_already
    show32 k_unlk_ss0,[r14+UNLK_FEAT_SS0]
    show32 k_unlk_ss1,[r14+UNLK_FEAT_SS1]
    call nl
    mov dword [gpu_unlock_state],1
    mov eax,1
    jmp .out
.sel_soft_fail:
    say k_unlk_selfail
    call nl
    mov dword [gpu_unlock_state],3
    mov eax,1
    jmp .out

.blob_bad:
    say k_unlk_blob
    show32 k_unlk_bl_size,BOOTER_LOAD_SIZE
    call nl
    mov dword [gpu_unlock_state],3
    mov eax,1
    jmp .out

.no_flr:
    say k_unlk_noflr
    call nl
    mov dword [gpu_unlock_state],3
    mov eax,1
    jmp .out

.exp_fail:
    ; The launch or its validation failed: put the meta back and FLR the
    ; card to a bootable state, then let M1 restart run the stock flow.
    say k_unlk_expfail
    show32 k_unlk_rplm,[r14+SEC2_FLCN_BASE+UNLK_FALCON_RESET_PLM]
    show32 k_unlk_plm0,[r14+UNLK_FEAT_PLM]
    show32 k_unlk_mb0,[m1_hs_params+56]
    show32 k_unlk_mb1,[m1_hs_params+60]
    call nl
    call unlock_restore_meta
    call unlock_flr
    mov dword [gpu_unlock_state],3
    mov eax,2
    jmp .out

.sel_fail:
    say k_unlk_selfail
    show32 k_unlk_ss0,[r14+UNLK_FEAT_SS0]
    show32 k_unlk_ss1,[r14+UNLK_FEAT_SS1]
    call nl
    call unlock_flr
    mov dword [gpu_unlock_state],3
    mov eax,2
    jmp .out

.flr_failed:
    say k_unlk_flrfail
    call nl
    mov dword [gpu_unlock_state],3
    mov eax,2
    jmp .out

.fatal:
    say k_m1_eunlock
    show32 k_unlk_pmc,[r14+NV_PMC_BOOT_0]
    call nl
    xor eax,eax
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

%endif ; GA10X_UNLOCK
