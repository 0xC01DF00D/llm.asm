# Strata-derived optimization plan (branch `perf/strata-optimizations`)

Reference: the local Strata clone (`strata/`, github.com/niko1221/strata) — see
`strata/docs/` for the per-feature notes cited below. Goal: bring the Strata
ideas that fit the bare-metal / SM86 Qwen4-35B-A3B engine in this directory
into llm.asm.

## Already present in llm.asm (do not re-do)

- continuous batching / slot HTTP (`host_slots.inc`, `host_slot_http.inc`)
- paged KV + slot radix cache (`kv_blocks.inc`, `kv_radix.inc`, `kv_cover.inc`)
- resident prompt checkpoint (`serve_prefix.inc`, `kv_checkpoint.inc`)
- MTP speculative decode K = 1..3 (`host_graph.asm`, `kernels_mtp_pair.asm`)
- QSA attention kernels, MMVQ small-batch paths, PLE n-gram table
- OpenAI server + SSE streaming (`main.asm`, `host_slot_http.inc`)

## Not applicable

| Strata feature | Why not |
|---|---|
| expert offload cache / `DISJOINT_EXPERT_CACHE` / `VRAM_ELASTIC` / `EXCHANGE_ROTATION` | all experts stay resident on the 3090 (24 GB) |
| `KV_PREFETCH` | KV lives in VRAM, not streamed from host RAM |
| `BATCHED_DMA`, `logit_bias` | no host upload path / API feature, not perf |

## Work items (in order)

### 1. FP8 / INT8 KV cache  — status: IMPLEMENTED on SM86 (emulator-verified; needs a 3090 run)

  Done:
  - `--kv-int8` → `kv_q8` + `kv_half` (fp16 scale); layout = per-row
    `kvwidth` int8 codes + `kvwidth/16` bytes of fp16 scales (one scale per
    32-value warp group); `kv_plane` / `kv_cover` / `kv_bytes` all use it.
  - write kernel `k_qk_norm_rope_kv_q8`: K path gathers the post-RoPE head in
    smem then quantizes from the canonical (tid, tid+128) layout; V path
    quantizes directly (`KV_Q8_STORE`: warp SHFL amax → fp16 scale →
    0x4b400000-FFMA round → STG.E.U8).
  - read kernels (every attention kernel the host can select):
    `k_attn_gate_{128,256}_q8`, `k_attn_gate_256_stripes_q8`,
    `k_attn_gate_256_prefill_q8`, `k_flash256_q8`,
    `k_flash256_qsa{,_sparse}_q8`, `k_flash256_qsa{,_sparse}_gqa8_q8`,
    `k_flash256_dec_gqa8{,_sparse}_q8` — dequantize codes × group scale into
    the same fp16 (or fp32) registers the FP16 kernels use.
  - host selects the `_q8` kernel on every path when `kv_q8`; `--kv-int8`
    is refused at runtime for Q4_BLOCKS (paged KV) and SM120 builds.
  - `tests/test_kv_q8.py` (make test-kv-q8): sass_emu differential tests for
    the write kernel and every read kernel against the fp16 kernels / numpy.
  Host path checked without a GPU (`make -C 00-engine/tools/trace test-kv-q8`):
  a synthetic Qwen4-35B-A3B model (first 8 blocks of the real GGUF header,
  zero data, `synth_qwen4.py`) with `--kv-int8` launches
  `k_qk_norm_rope_kv_q8`, `k_attn_gate_256_q8` (decode),
  `k_flash256_qsa_q8` / `k_flash256_qsa_gqa8_q8` (prefill) and, past 2052
  tokens, `k_flash256_qsa_sparse_gqa8_q8` + `k_flash256_dec_gqa8_sparse_q8`
  with `k_idx_topk_512` -- the Qwen4 selection with the q8 kernels.
  Live check on the 3090: `GET /debug` (Bearer token) reports `kv_mode`
  (2 = int8), `pos`/`max_seq`, `layers`/`experts`, `hdim`/`nhead`/`nkv`/`gqa`,
  `attn` (last attention kernel family: 1 QSA-1w, 2 QSA-GQA8, 3/4 sparse,
  5 flash256, 6 SIMT prefill, 7/8 attn_gate 128/256, 9 stripes, 10/11 dec
  GQA8 dense/sparse) and the tunnel connection states `tun[4]` (6 = serving).
  Open (hardware): run on the 3090 with `--kv-int8`:
  - `python3 tests/test_parity.py build/qwen35 <model.gguf> --gpu 0 --kv-int8`
    (compares the int8-KV greedy continuation against the FP16-KV run),
  - a long-context run (128K) to confirm the 2x KV saving and the sparse
    decode/prefill kernels at position >= 2052,
  - throughput before/after (`--tokens -p ... -n N`).
  Note: q8 attention dequantizes codes to fp16/fp32 in registers, which adds
  ALU in the attention kernels; the win is capacity (2x KV), not attention
  throughput.

- Strata: `docs/INKLING_KV.md` — `--kv auto` → FP8 on CUDA by default
  ("KL 0.005 against FP16", top-1 95–98 %), half the bytes of FP16.
- Now: `kv_half` (1 = FP16, 0 = FP32) in `main.asm`; `kv_plane` in
  `kv_blocks.inc` = `kvwidth << 10 >> kv_half`; attention kernels
  `k_qk_norm_rope_kv_half` / `k_attn_gate_*_half` in `kernels_decode.asm`
  and `kernels_attention.asm` read/write FP16 K/V directly.
- Plan:
  1. new `kv_q8` mode (flag `--kv-int8`, `kv_q8: resb 1`) beside `kv_half`;
     `kv_plane` and `kv_cover.inc` get the 1-byte element size.
  2. KV write path: store `int8` K/V + a per-row (or per-16/32-elem block)
     `fp16` scale. Candidate scale granularity: one scale per 128
     elements/head (cheapest; check error on Qwen4 attention).
  3. attention kernels: dequant K/V in registers (`cvt` → fp16/fp32) before
     the HMMA / dot; or quantize the query side and use DP4A for the score
     (Q·K) and a scaled V accumulate for P·V.
  4. host wiring: `host_graph.asm` kernel selection (`kv_half` checks near
     lines 6761–7080), `host_batch_body.inc:35`, `host_qwen4.asm:451`,
     `kv_blocks.inc` sizing, CLI (`main.asm`).
  5. verification: logits/KLD vs FP16 KV on a fixed prompt (the
     `tests/test_parity.py` style check), plus `test_kv_blocks`,
     `test_kv_cover`, `test_slot_kv` and a context-doubling run at 128K.
- Payoff: 64K FP16 KV uses ~? GB on the 24 GB 3090 (HUD showed
  22.4/24.5 GB used) → int8 KV halves that → 128K context or ~2 GB more
  headroom for prefill chunks / expert cache.

#### Item 1 — investigation notes (where everything lives)

- `kv_half` (1 = FP16, 0 = FP32): declared `main.asm:265`, set by the CLI
  parse `main.asm:275/379/382` (`--kv-fp16` / `--kv-fp32`).
- Sizing: `kvwidth` (`host_graph.asm:153`, set at 427);
  `kv_plane = kvwidth << 10 >> kv_half` and `kv_bytes_block` =
  sum over attention layers (`QKV == 0`) of `2 * kv_plane`
  (`kv_blocks.inc:30-45`); `kv_cover.inc:19` shifts by `kv_half` too.
- KV write: kernel `k_qk_norm_rope_kv_half` (`kernels_decode.asm:3134`,
  macro `QK_NORM_ROPE_KV` at 2830; second macro arg = bytes per element:
  2 = half, 4 = fp32). Store address:
  `k_cache + ((start_pos+b)*kvwidth + kh*hdim) * %2`
  (`kernels_decode.asm` ~2945-2960).
- KV read / attention: `k_attn_gate_128_half`, `k_attn_gate_256_half`,
  `k_attn_gate_256_prefill_half` (`kernels_attention.asm`); host kernel
  selection checks `kv_half` at `host_graph.asm:6761-7080` and passes
  `kvwidth` at `ARG32_AT 0x48` (6903/6962/7036).
- Qwen4 (our model) hard-requires FP16 KV on the sparse/indexer path:
  `host_qwen4.asm:451` `cmp byte [kv_half],1 / jne bad_shape`.
- First code step: add `kv_q8` + `--kv-int8` flag; define the int8 KV
  layout (int8 K/V rows + one fp16 scale per head row, or per 32-element
  block); quantize in `QK_NORM_ROPE_KV`; dequant (or DP4A) in the
  attention kernels; relax the `host_qwen4.asm` guard to accept q8.

#### Item 1 — design (implemented so far: flag + sizing, commit 82cc5f9)

Layout per KV plane (one per attention layer, K then V), mirroring
`strata/engine/src/kernels/cuda/kv_q8.cu` (int8 code, fp16 scale per
64-value group = `KV_Q8_GROUP`):

    row r (0..255)  at  r * (kvwidth + kvwidth/32) bytes
      +0                       kvwidth int8 codes (one per element)
      +kvwidth                 (kvwidth/64) fp16 scales

  plane bytes = 256 * kvwidth * 33/32 = kvwidth * 264
  (fp16: kvwidth * 512).  Already in `kv_blocks.inc` (kv_plane) and
  `kv_cover.inc` (per-row bytes).

Quantize (write side, `QK_NORM_ROPE_KV` in `kernels_decode.asm`):
  per head hdim=256, thread tid (0..127) holds value `lo = tid` and
  `hi = tid+128`; groups g = tid>>6 (lo) and g+2 (hi).
  amax per 64-thread group:
    S_FMAX_ABS_R + S_SHFL_BFLY (32-lane reduce) -> S_STS per warp,
    S_BAR_SYNC, S_LDS both warp maxima, S_FMAX_R  (pattern already used
    by the softmax reduce in the same macro)
  scale = amax / 127 -> f16 (S_FMUL_I, S_F32_TO_F16_PACK, store scale with
    S_STG_E_U16 at kvwidth + row*... + g*2)
  code = S_F2I_S32_RN(x * (1/scale)) clamped (S_IMIN/S_IMAX) -> S_STG_E_U8
  (S_STG_E_U8, S_F2I_S32_RN, S_IMIN_S32_I, S_MAX exist in
  `dense/sass_sm86.inc`).  K and V (`qkr_v_copy`) both need the path;
  V is a plain copy (no norm/rope) so its quantization is the simpler one.

Dequantize (read side, attention kernels):
  load 4 int8 codes (S_LDG_E or LDG_E_S8), S_I2F_S32 + S_FMUL_R by the
  group scale -> S_F32_TO_F16_PACK before the HMMA (FLASH256 / QSA
  subtile QK/PV macros in `kernels_attention.asm`), or quantize Q per
  64-group and use S_IDP4A_S8 for Q·K.

Guards to relax once the kernels exist:
  - `main.asm` `.run:` `kv_q8` fatal guard
  - `host_qwen4.asm:451` `kv_half == 1` requirement (accept q8)
  - `host_graph.asm:6761-7080` kernel selection (kv_half checks)

### 2. KVA — approximate late-layer state for long cold prompts
> **llm.asm assessment**: KVA is specific to a 48-layer / 512-expert shape and is an
> approximation whose quality was measured on that model (split 36, 2048-token tail).
> In llm.asm the late layers' KV/GDN state is built by the same layered prefill
> (`host_graph.asm` layer loop → `k_delta_wy` / `conv4` / attention QK), so a state-only
> mode means skipping the attention output projection and the whole MoE half for
> non-final positions of a chunk while keeping the GDN conv+recurrence and KV/indexer
> stores. Needs a GPU quality run (logits on the final positions) before it can be
> enabled; not attempted here.


- Strata: `docs/KVA.md` (`STRATA_KVA=1`, opt-in, approximate).
- Idea: prefill a long prompt exactly through the early layers; for the late
  layers only build their recurrent state (Gated DeltaNet conv + recurrence,
  attention K/V pages), skipping the attention output projection, FFN and
  routed-expert work (nothing reads those results for non-final positions).
  Then read the last positions fully and decode normally against that state.
- llm.asm files: `host_graph.asm` (layer loop / prefill), `host_qwen4.asm`
  (GDN state), `kernels_delta_wy.asm`, `conv4_output.inc`, `gdn_decay.inc`.
- Risk: approximation quality; gate behind a flag, verify logits on the
  final positions only.

### 3. `--prefill-head-alias` — lend the output head's VRAM to the prompt path
> **llm.asm assessment**: does not map — llm.asm's weights (including `lm_head`) are
> GGUF-bound VRAM buffers allocated once at load (`host_graph.asm` `lm_head`); there is no
> unload/reload path for the head and no slot-based expert cache to lend. N/A.


- Strata: `docs/PREFILL_HEAD_ALIAS.md` (head and prompt buffers never live at
  the same time; unload the head during prefill, reinstantiate before decode).
- llm.asm: VRAM allocation in `host_graph.asm` / `host_device.asm`,
  `main.asm` (head pointer), prefill chunk sizing.
- Payoff: bigger prefill chunks with the ~2 GB free VRAM on the 3090.

### 4. EXPDEC-style shared-memory staging for grouped verify-window experts
> **llm.asm assessment**: the premise (per-entry activation re-read from global) does not
> hold in our verify kernels: `kernels_iq.inc` / `kernels_gsq_verify.inc`
> (`VERIFY_IQ_ROWS`) load the activation words into registers once per slot loop and only
> the weight block (`S_LDG_E_128 (R56+…), R30`) is fetched per entry. N/A for now.


- Strata: `docs/EXPERTDEC.md` — stage the group's activation blocks in shared
  memory in a bank-conflict-free layout instead of re-reading them per expert
  entry; stage IQ codebooks in smem; R rows per lane; rb rows per block.
- llm.asm: IQ4_XS / IQ3_XXS / IQ3_S grouped expert kernels
  (`kernels_gsq_*.inc`, `kernels_iq.inc`, `host_gsq_stream.inc`).

### 5. MMVQ interleaved small-batch matvec + rows-per-warp tables
> **llm.asm assessment**: our small-batch paths are hand-written SM86 SASS GEMV kernels
> (`kernels_decode.asm`, `kernels_batch_wide.inc`) with their own row/warp decomposition;
> an "interleaved q8_1 activation copy" plus a rows-per-warp table would need a new
> activation layout and a measured table per shape — only useful with GPU timing.


- Strata: `docs/MMVQ_IL_TABLE.md` — interleaved q8_1 activation copy; a
  table of rows-per-warp by (quant, token count 2–8, matrix row count).
- llm.asm: `kernels_decode.asm` / `kernels_batch_wide.inc` MMVQ paths for the
  MTP verify window.

### 6. Prompt-lookup / suffix drafting (+ optional DFlash-2 drafter)
> **llm.asm assessment**: draft tokens are only proposals verified by the target model
> (`mtp_decode_step_and_head`, `host_qwen4.asm`: `mtp_vtoks[0..K]` → verify pool →
> prefix accept), so a lookup source is numerically safe.
>
> **Implemented (opt-in)**: `mtp_lookup.inc` / `mtp_lookup_drafts` — most recent
> earlier occurrence of the last 4 tokens (window 4096) → up to MTP_K following
> tokens become the verify drafts. Token history is kept in `sample_history` by
> `decode_step_and_head` and `forward`. The draft-layer forwards still run, so the
> draft KV stays in sync. Enabled with `--lookup-drafts` (CLI) or
> `SASS_DEFINES=-DBM_LOOKUP_DRAFTS` (EFI image); off by default.
> `make test-lookup-drafts` checks the helper against a Python reference (203 cases).
> Still open: skipping the draft forwards when lookup hits (needs a cheap draft-KV
> refill) and measuring acceptance on the 3090.


- Strata: `docs/HOW_IT_WORKS.md` — when the reply repeats the context (code
  edits, quoted text) draft up to 5 tokens copied from earlier in the
  prompt, only where acceptance × cost pays; 6–11 % faster.
- llm.asm: MTP draft loop in `host_graph.asm`; add a lookup draft source
  ahead of the MTP drafts (verified the same way).
- Optional bigger lift: external trained drafter (DFlash-2).

### 7. Prompt-cache checkpoint policies
> **llm.asm assessment**: our prefix cache (`serve_prefix.inc`) keeps two endpoints
> (last full prompt + previous branch point, restored by exact token-ID prefix match) and
> the paged radix cache (`kv_radix.inc`, Q4_RADIX) keeps per-block nodes — there is no
> periodic "every N tokens" checkpoint schedule that `--prompt-cache-tail` /
> `STRATA_CACHE_MESSAGE_BOUNDARY` would refine. The message-boundary case is largely
> covered by the `parent` endpoint. N/A without a different checkpoint model.


- Strata: `docs/PROMPT_CACHE_TAIL.md` (extra checkpoint at the chunk boundary
  nearest the prompt end) and `docs/MESSAGE_BOUNDARY_CACHE.md` (checkpoint at
  the previous turn boundary so an edited last message still reuses history).
- llm.asm: `kv_checkpoint.inc`, `kv_radix.inc`, `serve_prefix.inc`.

### 8. QSAROWS — queries in registers in the QSA decode block-score kernel
> **llm.asm assessment**: the QSA indexer score kernel `k_idx_score_tile`
> (`kernels_qwen4.asm`) stages 64 K vectors in smem (260-byte rows) and streams the query
> rows from smem in its c-loop; the decode QSA attention kernels (`kernels_attention.asm`)
> already keep the scaled queries in registers (R96..R159). The Strata kernel shape (a
> 64-register rows kernel for ≤ 4 queries) does not exist here; a port would be a new
> kernel for the indexer tile scoring.


- Strata: `docs/QSAROWS.md` — keep the verify window's queries in registers
  instead of re-reading them from shared memory per key block.
- llm.asm: `kernels_attention.asm` (`QSA_SUBTILE_QK`, `QSA_BLOCK_ADDR`).

## Verification for every item

- `make test-parity` / `tests/test_parity.py` (logits vs reference) where the
  change affects numerics.
- Existing CPU/Unicorn tests: `make test-kv-blocks`, `make test-kv-cover`,
  `make test-slots`, `make test-mtp`.
- Throughput: `build/qwen35 ... --tokens -p ... -n N` before/after on the 3090.
