; ============================================================================
; gpu/ga10x_unlock_payload.inc - V67 "signature" image for the GA10x/AD10x
;                               SEC2 Booter tensor-core unlock (pure data)
; ============================================================================
; The R610 SEC2 HS Booter copies the GSP "signature" image from sysmem
; (GspFwWprMeta.signature_dma/size) into a fixed-size DMEM buffer during
; firmware authentication. Presenting a 0xFA00-byte image instead of the
; stock 16 KiB .fwsignature section overflows that buffer into the Booter's
; stack; the words below hijack the authentication return into a write
; chain ("V67") that executes with heavy-secure (privilege level L3)
; authority - the only level the FEAT_OVR privilege-level mask (PLM) allows
; to write the speed-selector gate registers.
;
; The chain performs the privileged PLM writes the host cannot issue:
;   GA10x: FEAT_OVR_PLM  <- 0xFFFFFFFF   (unlocks host writes to SS0/SS1)
;          WPR2_CFG_PLM  <- 0xFFFFF0FF
;   AD10x: ... plus WPR_PLM <- 0xFFFFFFFF (FBPA_PLM is optional in silicon)
; After that, the host (this Ring-0 loader) writes the speed selectors
; SS0 <- 0x88888888 and SS1 <- 0x8 (full-rate FP16/BF16/TF32 tensor issue)
; through ordinary BAR0 stores, then PCIe-FLRs the card back to a clean,
; driver-bootable state (the selectors and PLM survive the FLR).
;
; Layout: every dword defaults to the filler 0x0000019C; the words below are
; baked at fixed image offsets. The six (value,address) slot pairs carry the
; privileged writes; slots beyond the table repeat the last write. Image
; offsets are DMEM-relative positions of the signature copy inside the
; Booter; the gadget addresses (0x1110 write entry, 0x6140/0x5F50 canary,
; 0x81EE/0x771E HS exit, ...) are offsets inside the MIT-licensed NVIDIA
; 610.43.03 BooterLoad image llm.asm already ships, and are gated at runtime
; in ga10x_unlock.inc against the extracted blob's layout constants.
;
; Provenance: the mechanism (PLM-gated speed selectors, the Booter signature
; overflow, and the privilege-level-mask model) is publicly documented in
; zagitta/gpu-unlock "How Ampere was unlocked" and the Consensus-Protocol
; cmp170hx privilege-level-masks notes; the reference implementations are
; GPL-2.0. This file is an original NASM expression of that documented
; technique, with constants re-derived from the MIT-licensed NVIDIA bindata
; both projects extract. See NOTICE for attribution.
;
; Self-contained: no includes, no external references - tests assemble this
; file standalone and compare byte-for-byte against a Python reference.
; ============================================================================

%ifndef GA10X_UNLOCK_PAYLOAD
%define GA10X_UNLOCK_PAYLOAD

; Signature allocation size and body filler dword (both chip families).
UNLK_PAYLOAD_SIZE equ 0xfa00
UNLK_PAYLOAD_FILL equ 0x0000019c
; AD10x payload completion marker left in SEC2 MAILBOX0 by the exit chain.
UNLK_AD102_MARKER equ 0x67b00001

%ifdef GPU_TARGET_AD10X
; ---------------------------------------------------------------------------
; AD102 (Ada): the two signed Booters are the same code with functions moved,
; so the GA102 chain maps one-for-one: signature epilogue 0x686->0x1E02
; (canary global 0x6140->0x5F50), write entry 0x1110->0x257E, the 0x84C8
; gadget ->0x7A02, HS exit 0x81EE->0x771E. The DMEM frame layout is
; unchanged. The AD102 write table is four PLMs (WPR2_CFG, FBPA, WPR, FEAT)
; with the FEAT write repeated to fill the six slots. FBPA_PLM is optional
; in silicon: hardware may keep its previous value, so it is logged, not
; gated, by the transaction.
; ---------------------------------------------------------------------------
unlock_payload_img:
    times (0x1100-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00000007                 ; 0x1100: chain entry dispatch
    times (0xf93c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00005f50                 ; 0xf93c: frame 0 canary pointer (pop r3)
    times (0xf944-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xfffff0ff                 ; 0xf944: slot 0 value  (WPR2_CFG_PLM)
    times (0xf948-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x001fa7cc                 ; 0xf948: slot 0 address (WPR2_CFG_PLM)
    times (0xf950-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000257e                 ; 0xf950: write 1 return
    times (0xf954-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00005f50                 ; 0xf954: frame 1 canary pointer
    times (0xf95c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf95c: slot 1 value  (FBPA_PLM)
    times (0xf960-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x009a0148                 ; 0xf960: slot 1 address (FBPA_PLM)
    times (0xf968-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000257e                 ; 0xf968: write 2 return
    times (0xf96c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00005f50                 ; 0xf96c: frame 2 canary pointer
    times (0xf974-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf974: slot 2 value  (WPR_PLM)
    times (0xf978-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x001fa7c4                 ; 0xf978: slot 2 address (WPR_PLM)
    times (0xf980-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000257e                 ; 0xf980: write 3 return
    times (0xf984-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00005f50                 ; 0xf984: frame 3 canary pointer
    times (0xf98c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf98c: slot 3 value  (FEAT_OVR_PLM)
    times (0xf990-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf990: slot 3 address (FEAT_OVR_PLM)
    times (0xf998-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000257e                 ; 0xf998: write 4 return
    times (0xf99c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00005f50                 ; 0xf99c: frame 4 canary pointer
    times (0xf9a4-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf9a4: slot 4 value  (repeat FEAT)
    times (0xf9a8-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf9a8: slot 4 address
    times (0xf9b0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000257e                 ; 0xf9b0: write 5 return
    times (0xf9b4-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00005f50                 ; 0xf9b4: frame 5 canary pointer
    times (0xf9bc-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf9bc: slot 5 value  (repeat FEAT)
    times (0xf9c0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf9c0: slot 5 address
    times (0xf9c8-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000257e                 ; 0xf9c8: write 6 return
    times (0xf9cc-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00005f50                 ; 0xf9cc: frame 6 canary pointer (unused)
    times (0xf9d8-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd UNLK_AD102_MARKER          ; 0xf9d8: frame 6 r0 = completion marker
    times (0xf9e0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00007a02                 ; 0xf9e0: frame 6 return -> marker gadget
    times (0xf9ec-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x000031b5                 ; 0xf9ec: marker gadget: publish I[0x1000]
    times (0xf9f0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000771e                 ; 0xf9f0: HS clean exit
    times (UNLK_PAYLOAD_SIZE-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
%else
; ---------------------------------------------------------------------------
; GA102 (Ampere): six-write re-entrant chain. Enter reg_write_indirect() at
; 0x1110 with the address in r0 and the value in r1; the popped frames carry
; the next write's parameters, so one launch performs six writes. Cleanup
; starts at frame 6: the SE/CSB handshake leaves r0=3, 0x84C8 moves it to
; r10, and 0xD52 + 0x81EE perform the heavy-secure exit with the engine
; halted and RESET_PLM reopened. The GA10x write table is two PLMs
; (WPR2_CFG, FEAT) with the FEAT write repeated to fill the six slots.
; ---------------------------------------------------------------------------
unlock_payload_img:
    times (0x1100-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00000007                 ; 0x1100: chain entry dispatch
    times (0xf93c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00006140                 ; 0xf93c: frame 0 canary pointer (pop r3)
    times (0xf944-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xfffff0ff                 ; 0xf944: slot 0 value  (WPR2_CFG_PLM)
    times (0xf948-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x001fa7cc                 ; 0xf948: slot 0 address (WPR2_CFG_PLM)
    times (0xf950-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00001110                 ; 0xf950: write 1 return
    times (0xf954-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00006140                 ; 0xf954: frame 1 canary pointer
    times (0xf95c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf95c: slot 1 value  (FEAT_OVR_PLM)
    times (0xf960-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf960: slot 1 address (FEAT_OVR_PLM)
    times (0xf968-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00001110                 ; 0xf968: write 2 return
    times (0xf96c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00006140                 ; 0xf96c: frame 2 canary pointer
    times (0xf974-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf974: slot 2 value  (repeat FEAT)
    times (0xf978-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf978: slot 2 address
    times (0xf980-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00001110                 ; 0xf980: write 3 return
    times (0xf984-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00006140                 ; 0xf984: frame 3 canary pointer
    times (0xf98c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf98c: slot 3 value  (repeat FEAT)
    times (0xf990-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf990: slot 3 address
    times (0xf998-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00001110                 ; 0xf998: write 4 return
    times (0xf99c-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00006140                 ; 0xf99c: frame 4 canary pointer
    times (0xf9a4-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf9a4: slot 4 value  (repeat FEAT)
    times (0xf9a8-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf9a8: slot 4 address
    times (0xf9b0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00001110                 ; 0xf9b0: write 5 return
    times (0xf9b4-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00006140                 ; 0xf9b4: frame 5 canary pointer
    times (0xf9bc-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0xffffffff                 ; 0xf9bc: slot 5 value  (repeat FEAT)
    times (0xf9c0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00823804                 ; 0xf9c0: slot 5 address
    times (0xf9c8-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00001110                 ; 0xf9c8: write 6 return
    times (0xf9cc-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00006140                 ; 0xf9cc: frame 6 canary pointer (unused)
    times (0xf9d8-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00000003                 ; 0xf9d8: frame 6 r0 = 3 for 0xD52
    times (0xf9e0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x0000576b                 ; 0xf9e0: frame 6 return -> SE/CSB handshake
    times (0xf9e4-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x000084c8                 ; 0xf9e4: cleanup: r10 = r0, ret 0xD52
    times (0xf9f0-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x00000d52                 ; 0xf9f0: cleanup: final pass
    times (0xf9f4-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
    dd 0x000081ee                 ; 0xf9f4: HS clean exit
    times (UNLK_PAYLOAD_SIZE-($-unlock_payload_img))/4 dd UNLK_PAYLOAD_FILL
%endif

unlock_payload_end:

%endif ; GA10X_UNLOCK_PAYLOAD
