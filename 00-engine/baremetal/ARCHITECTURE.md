# Architecture

## Hardware execution path

On GA10x the loader discovers PCI BARs, boots signed R610 GSP-RM through FWSEC and SEC2, initializes GMMU v2 and submits work through compute (0xC7C0) and DMA (0xC7B5) channels. The Qwen engine in `BOOTX64_QWEN35.EFI` uses those channels for its SM86 inference kernels. The RTX 3090 results cover Qwen3.5-35B-A3B and Qwen4-35B-A3B, including the latter’s additional PLE shard. [Configurations and hardware measurements](../../README.md)

During the first SEC2 BooterLoad launch (build flag `GPU_TENSOR_UNLOCK`, default on) the loader also removes the GeForce tensor-core issue-rate cap: one launch runs with the `GspFwWprMeta` signature swapped for a V67 overflow image, the resulting heavy-secure write chain opens the `FEAT_OVR` privilege-level masks, the host writes the full-rate speed selectors `SS0=0x88888888`/`SS1=0x8` (2x FP16/BF16/TF32-with-FP32-accumulate tensor issue rate, which is what the HMMA.16816.F32 prefill kernels consume), and a PCIe FLR returns the card to a clean state before M1 re-runs the stock boot with the real signature. Every stage gates itself (PLM state, Booter blob identity, display ownership, FLR capability) and falls back to the stock boot; `GPU_TENSOR_UNLOCK=0` compiles it out and `GPU_TENSOR_UNLOCK_FORCE=1` overrides the display-ownership gate because the FLR blanks a UEFI GOP scanout owned by the GPU. See `drivers/nvidia_ga10x/ga10x_unlock.inc` and NOTICE item 4 for provenance.

## HTTP boundary

The polled TCP stack allocates 24 KiB of receive storage per connection. The HTTP handler validates the Host against the current IPv4 address and port, bounds the decimal body length by the remaining bytes in that slot, and checks bearer credentials before dispatching inference. `/health` exposes a liveness bit. The boot token comes from two successful 64-bit RDRAND samples and is printed on the local console. A failed entropy check leaves the protected routes closed.

Authenticated HTTP turns use tools only after the operator enables `/httptools on` locally, with local tools enabled and no caller-supplied system message. Remote permission clears on reset. The built-in credential-entry page is immutable. Writable RAM-FS pages and the editable UI preview receive a restrictive sandbox CSP. [Route and console policy](../../SECURITY.md)

## Firmware boundary

`efi_header.inc` defines the DOS header, COFF and PE32+ optional headers and three section records. The preferred image base is 6 GiB. A DIR64 relocation covers an entry-point pointer in writable data, which the loader checks against a RIP-relative address at startup. Code is RIP-relative. No imports or linked runtime are required.

`entry` receives the firmware image handle in RCX and system table in RDX. Internal code passes EFI function arguments through `efi_call` using RDI, RSI, RDX, RCX, R8 and R9, with the target in RAX. The thunk aligns RSP, reserves the 32-byte Microsoft shadow area and stack arguments, and restores the caller's stack after the call. Reusable host-callable GPU functions use the x86-64 SysV integer convention.

The loader resolves LoadedImage.DeviceHandle, SimpleFileSystem.OpenVolume and the file protocol on that volume. GetInfo supplies the 64-bit byte length. The trusted manifest supplies the exact expected length, magic and CRC32. An EfiLoaderData allocation retains each complete payload. Read calls request at most 64 KiB and reject zero progress, oversized replies and address overflow. The loader checks the ASML version, alignment, major section ordering, layer extent and final normalization extent. It parses the ELF section names, spans and release string before continuing. Both media contain these same source bytes.

`discovery.inc` validates the ACPI 2 RSDP checksums, XSDT length and checksum, each referenced SDT and the DSDT. It saves MCFG and DMAR/IVRS addresses. The MCFG bus ranges determine a read-only ECAM scan of all device/function numbers, with a capacity of 512 present functions. ECAM uses the segment base plus the absolute bus number shifted by 20, device by 15 and function by 12. The BAR decoder consumes both dwords of a 64-bit BAR. EFI PCI I/O GetLocation and GetBarAttributes associate the assigned memory extents with each BDF and the GOP owner. BAR sizing performs zero config-space writes.

GOP capture retains the physical address, byte capacity, pixel stride, dimensions, format and masks. The direct renderer accepts RGB, BGR and bitmask modes with a usable framebuffer. The ACPI power path supports the Q35 legacy PM1 control I/O blocks and the direct small-integer S5 package in its DSDT. The firmware-specific parser does not execute general AML. DMAR/IVRS presence is informational. The device drivers configure bus mastering for DMA. DMAR/IVRS discovery does not install IOMMU isolation.

## Runtime ownership

The loader reserves the table arena, obtains the descriptor map with 16 KiB of slack, then calls ExitBootServices. The verification image deliberately perturbs the first key to exercise OVMF's invalid-parameter path. Subsequent attempts obtain a fresh key. A too-small map buffer grows via AllocatePages. Each final GetMemoryMap and ExitBootServices pair has no intervening firmware calls.

The BSP installs a private stack, GDT, TSS and 256 IDT gates with an exception stack. The entry stubs normalize hardware error codes. COM1 reports the vector, RIP, CS, RFLAGS, CR2 and error. INT3 returns to the shell tests. Fatal vectors halt. The runtime enables SSE, OSXSAVE and AVX after CPUID checks, preserves existing XCR0 features, and polls the ACPI PM timer and serial port with IRQs masked.

Four-level x86 page tables identity-map EFI RAM, loader allocations, ACPI ranges, assigned memory BARs and the GOP framebuffer. The lower canonical half is supported. Aligned extents use 2 MiB leaves. A 4 KiB override splits a larger leaf, translating the PAT bit to the small-page position. PCI register windows use UC, the GOP span uses WC and EFI WB RAM uses WB. The BSP disables caching, flushes caches and global translations, writes IA32_PAT `0x0007040100070406`, switches CR3 and restores cache state. The shell reports PAT, CR3, XCR0 and the MTRR default register where available. Effective cache behavior on a physical platform also depends on its MTRRs.

The guest software-walks the final byte of a synthetic 32 GiB aperture starting at `0x123400000000`. It also walks the real high USB controller BAR when present. The synthetic window has no backing device. For an actual store test it draws an 8x16 glyph through a separate high VA mapping onto the live, low physical GOP scanout buffer, fences WC writes, and reads a changed pixel back at the identity address. Both virtual mappings have the same cache policy. A framebuffer readback verifies memory writes. Physical monitor and connector behavior requires a display test on the target board.

The frame allocator traverses only type 7 (EfiConventionalMemory) descriptors. The image, page-table arena, memory map, ACPI, runtime services and payload pages retain their firmware allocation types. The firmware rehearsal stores a DMA-address list, constructs Radix3 and walks every frame against the preloaded signed image. It retains its frames for repeat selftests. The finite table arena is 16 MiB. The runtime uses a polled execution loop on the BSP.

## GPU data interfaces

The modules below live in `drivers/nvidia_ga10x/`. All addresses passed to these modules are caller-owned values. CPU pointers access ordinary writable memory. DMA addresses, FB offsets and GPU VAs are explicit integer arguments. A pointer-returning decoder returns zero on a rejected span. Fixed-size builders require destination storage of the documented size. Checked parsers return a nonzero success flag. Treat outputs as valid only on success.

| Module | Entry points and contracts |
| --- | --- |
| `r610_rpc.asm` | `wpr_meta` builds the cold PF metadata from 23 qwords and a boot flag. `libos_region` encodes an up-to-eight-character ID and a contiguous system-memory range. `cached_args` sets queue defaults and four optional address/size pairs. `system_info` writes supplied BAR, BDF, PCI, console, virtualization and page-size facts, clearing absent platform fields. `channel_params` serializes channel fields including all USERD and backing descriptors. |
| RPC bodies | `rm_alloc`, `rm_control`, `perf_boost` and `set_page_directory` emit the native envelopes. The boost parameters contain a byte flag and a 32-bit duration. `static_region` and `static_summary` decode FB regions, bounds, reservations and internal handles. `hs_binary_event` checks function, header and length and copies the 80-byte event payload. |
| Wire and queues | `rpc_wire` builds the 16-byte transport and 32-byte RPC header, pads to 8 bytes and folds the XOR. `rpc_validate` checks identity and integrity, `rpc_reply_ok` also checks status. `rpc_fragment` emits the original function followed by function 71 records. Maximum user data per record is 65,488 bytes. `queue_init`, `queue_push` and `queue_pop` implement single-producer/single-consumer 63-slot queues, wraparound and one empty slot. Passing a null peer to push supports early TX. Once linked, each queue uses its peer's advertised aligned RX-header offset. The caller owns notification, dispatch and reply matching. |
| `radix3.asm` | `fw_sections(file, length, offsets_and_lengths)` finds exactly one image, version and GA10x signature section in the RISC-V ELF. `radix3_build(cpu_arena, bytes, arena_dma, frame_list, count)` returns the bytes used. Table pages are contiguous in DMA space, source frames can be discontiguous. Root and middle entries and every leaf contain raw 64-bit DMA byte addresses. |
| `vbios_fwsec.asm` | `vbios_fwsec(rom, bytes, out)` handles 55aa/PCIR chains, supported NPDE subimages, extended-image bias, checksummed BIT, 6/8-byte Falcon tokens and production or SEC-LIC v3 descriptors. It returns offsets for the BIT, descriptor, image, DMEM and app interface. Input starts at a PCI ROM image. `fwsec_frts` bounds a mapper and its input buffer, then patches a caller-owned DMEM copy. `wpr_layout` computes eight downward boundaries from runtime FB, VGA and MMU-lock facts and caller-supplied heap sizes. `gsp_fw_heap_size(fb)` returns the GSP heap size the way R610 computes it for GA10x baremetal. |
| `ga10x_unlock.inc` / `ga10x_unlock_payload.inc` | `ga10x_tensor_unlock()` runs the V67 Booter transaction from the M1b hook: gates (BAR0, FEAT_OVR PLM state, Booter blob identity, display ownership, DEVCAP.FLR), payload launch through `flcn_reset_falcon`/`flcn_exec_hs` with the WPR-meta signature swapped, PLM readback evidence, stock-signature and WPR2/FRTS-carve restore, host speed-selector writes with readback, and `unlock_flr()` (BME-off FLR, TRPND/vendor/BAR0/GFW waits, command and BAR restore, WPR2-down check). Returns 1 continue-in-place, 2 restart-M1-after-FLR, 0 fatal. The payload include is pure data (0xFA00 image, self-contained; `make test-unlock` checks it byte-for-byte against an independent reference). |
| `gmmu_v2.asm` | `gmmu_init`, `gmmu_map` and `gmmu_walk` operate on a contiguous table arena with explicit CPU and GPU-visible bases. Map takes VA, PA, leaf shift, data aperture and volatility. Walk returns PA, aperture and leaf size. Existing mappings and large/small conflicts reject insertion. Missing descendants are capacity-checked before publication. |

The application VA profile uses indices 47, 46:38, 37:29, 28:21 and 20:12. A PD0 entry has two qwords. A 4 KiB PTE table is linked through the upper qword. A 2 MiB leaf occupies the lower qword. Data apertures are 0 for FB and 2 for coherent system memory. Page-directory table apertures are 1 and 2. The supported linear leaves use generic memory kind 6. The FB address limit is 37 bits and the system-address field limit is 58 bits. A real device has narrower operational DMA limits.

The six-qword table context contains CPU base, GPU-visible base, capacity in pages, used pages, table aperture and pointer policy. Policy 0 implements the raw-driver NO_ATS convention. Policy 1 implements the volatile pointer encodings that Ampere UVM inherits from Turing. The native suite compiles the actual NVIDIA PTE, normal PDE, small dual-PDE and Ampere leaf-depth functions for comparison. UVM supports a 49-bit VA configuration. The M0 builder selects the requested 48-bit subset.

## Tunnel crypto substrate (Phase 1 of the cloudflared connector)

Pure-NASM QUIC/TLS 1.3 crypto primitives for the planned Cloudflare tunnel
connector, already linked into the EFI image:

| Module | Entry points and contracts |
| --- | --- |
| `net/crypto_hkdf.inc` | `hmac_sha256(out,key,key_len,data,data_len)`, `hkdf_extract(prk,salt,ikm)`, `hkdf_expand(okm,prk,info,len)` and `hkdf_expand_label(HXL_PARMS)` (RFC 8446 7.1 "tls13 " labels). Built on `load/sha256.inc` (SHA-NI detected by `sha256_detect`); all scratch on the stack, no globals. |
| `net/crypto_aesgcm.inc` | `aesgcm_detect`, `aesgcm_init(ctx,key,bits 128/256)` (FIPS-197 schedule, GP + S-box; H = E_K(0) reflected), `aesgcm_encrypt/decrypt(ctx,AGC_PARMS)` (SP 800-38D: 96-bit IV, CTR from 2, tag = E_K(J0) ^ GHASH). GHASH runs in the byte-reflected domain with PCLMULQDQ and a two-round 0xE1-tail reduction verified against the GCM spec Algorithm 1; decrypt leaves dst untouched on a rejected tag; in-place supported. ctx = 292 bytes, 16-aligned, reusable per record. |
| `net/tls13_client.inc` | TLS 1.3 (RFC 8446) client state machine: `tls13_init(ctx,opts)`, `tls13_build_client_hello` (SNI/ALPN/x25519 key share), `tls13_process_record` (ServerHello parse, key schedule, record decrypt, handshake-message reassembly + dispatch, SPKI pin/TOFU, server Finished verification, legacy ChangeCipherSpec skip), `tls13_build_finished`, `tls13_build_app_data`. TLS_AES_128_GCM_SHA256 only. Server auth by SPKI pin (CertificateVerify signature verification is deliberately deferred - documented in the module header). All state in a caller-owned `TLS13_CTX`; a `tls13_off` table exports field offsets. |
| `net/crypto_x25519.inc` | `x25519_base(out,scalar)`, `x25519_shared(out,scalar,u)` (RFC 7748: radix-2^51 limbs, input-normalizing `fe_mul`, masked cswap ladder, self-derived inversion chain, donna-style final reduction). Clamping applied internally. |

`make test-crypto` assembles `tests/crypto_selftest.asm` (modules + symbol
table), maps it into a Unicorn x86-64 VM and calls every entry point with a
sentinel return address, comparing against Python oracles: the `hmac`/
`hashlib` stdlib, a pure-Python AES+GHASH (itself validated against FIPS-197
and Go stdlib GCM vectors), and the RFC 7748 pseudocode. It also runs
randomized differential fuzzing (empty/partial/oversize records, both key
sizes, in-place buffers, tampered tags, long keys) and checks the SysV ABI
(stack balance, callee-saved preservation) on every call.

## Verification boundary

The real ELF and model are SHA-256 pinned. NASM-built records are compared over their full spans, including zero padding. Clang derives offsets and sizes from R610 headers, FRTS declarations from the released implementation, and checksums and transport constants from the vendor's inline functions. VBIOS traversal is exercised with a constructed multi-image ROM. Real firmware is inspected as data. The native suite checks record layouts and memory operations. Signed firmware execution, queue doorbells, DMA and channel submission are exercised by the separate RTX 3090 hardware path.

[UEFI 2.10 services](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html) · [R610 transport implementation](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/610.43.02/src/nvidia/src/kernel/gpu/gsp/message_queue_cpu.c) · [R610 Ampere MMU](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/610.43.02/kernel-open/nvidia-uvm/uvm_ampere_mmu.c) · [Inherited Turing entry encoders](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/610.43.02/kernel-open/nvidia-uvm/uvm_turing_mmu.c)
