"""int8 (q8) KV cache: emulated SASS checks for the q8 write and attention kernels.

Run with a python that has numpy (macOS: /usr/bin/python3):

    /usr/bin/python3 tests/test_kv_q8.py

The q8 KV plane layout (see kv_blocks.inc):
    row r at r * (kvwidth + kvwidth/32) bytes
      +0        kvwidth int8 codes
      +kvwidth  one fp16 scale per 32-value group (kvwidth/32 scales)
"""
import struct
import sys
import unittest
from pathlib import Path

import numpy as np

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))
import sass_emu

OBJ = TESTS_DIR.parent / "build/kernels.o"


def q8_stride(kvwidth):
    return kvwidth + (kvwidth >> 4)


def q8_encode(rows_f32):
    """rows_f32 [R, kvwidth] fp32 -> (codes int8 [R, kvwidth], scales fp16 [R, kvwidth/32])."""
    r, w = rows_f32.shape
    g = w // 32
    assert g * 32 == w
    grp = rows_f32.reshape(r, g, 32)
    amax = np.max(np.abs(grp), axis=2)
    scale = (amax / 127.0).astype(np.float16)
    inv = np.where(amax > 0, 127.0 / amax, 0.0).astype(np.float32)
    q = np.rint(grp * inv[:, :, None]).astype(np.int32)
    q = np.clip(q, -127, 127).astype(np.int8)
    return q.reshape(r, w), scale


def q8_pack(codes, scales):
    """Pack q8 rows into one plane buffer (row stride kvwidth + kvwidth/16)."""
    r, w = codes.shape
    stride = q8_stride(w)
    buf = bytearray(r * stride)
    for i in range(r):
        base = i * stride
        buf[base:base + w] = codes[i].tobytes()
        buf[base + w:base + stride] = scales[i].astype(np.float16).tobytes()
    return bytes(buf)


def q8_dequant(codes, scales):
    r, w = codes.shape
    g = w // 32
    out = codes.reshape(r, g, 32).astype(np.float32) * scales.astype(np.float32)[:, :, None]
    return out.reshape(r, w)


def attn_ref(q, k, v, gate, scale, last):
    """Decode attention reference over rows 0..last inclusive."""
    kk = k[:last + 1].astype(np.float32)
    vv = v[:last + 1].astype(np.float32)
    s = (kk @ q.astype(np.float32)) * scale
    m = s.max()
    p = np.exp(s - m)
    o = (p[:, None] * vv).sum(axis=0) / p.sum()
    return o * (1.0 / (1.0 + np.exp(-gate)))


class AttnGateQ8Test(unittest.TestCase):
    """k_attn_gate_{128,256}_q8 and the striped decode kernel against numpy."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first (make in 00-engine/kernels/sm86/qwen35-moe)")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _run(self, name, hdim, rows, last, stripes=0, seed=7):
        rng = np.random.default_rng(seed)
        nhead, nkv, gqa_shift = 1, 1, 0
        kvwidth = nkv * hdim
        q = rng.normal(0, 1, hdim).astype(np.float32)
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        gate = rng.normal(0, 1, hdim).astype(np.float32)
        scale = 1.0 / np.sqrt(hdim)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        kbuf, vbuf = q8_pack(kc, ks), q8_pack(vc, vs)
        kdeq, vdeq = q8_dequant(kc, ks), q8_dequant(vc, vs)

        mem = sass_emu.Memory()
        sq_va = mem.alloc(q.size * 4)
        mem.put(sq_va, q)
        k_va = mem.alloc(len(kbuf))
        mem.write(k_va, kbuf)
        v_va = mem.alloc(len(vbuf))
        mem.write(v_va, vbuf)
        state_va = mem.alloc(16)
        mem.put(state_va, np.array([0, last, 0, 0], dtype=np.uint32))
        sqkv_va = mem.alloc(2 * hdim * 4)
        mem.put(sqkv_va, np.concatenate([q, gate]))
        out_va = mem.alloc(hdim * 4)
        mem.put(out_va, np.zeros(hdim, dtype=np.float32))
        params = struct.pack("<QQQQQQIIIf", sq_va, k_va, v_va, sqkv_va, out_va, state_va,
                             nhead, nkv, gqa_shift, float(scale))
        if stripes:
            arena_va = mem.alloc(32 * 1056)
            mem.put(arena_va, np.zeros(32 * 1056 // 4, dtype=np.float32))
            params += struct.pack("<Q", arena_va)
            self.kernels.launch(name, (nhead, 1, stripes), 128, params, mem,
                                shmem=0x1400, regs=64)
            self.kernels.launch("k_attn_merge_stripes", (nhead, 1, 1), 256, params, mem,
                                shmem=0x1400, regs=40)
        else:
            self.kernels.launch(name, (nhead, 1, 1), 128, params, mem,
                                shmem=0x1400, regs=64)
        got = mem.get(out_va, np.float32, hdim)
        ref = attn_ref(q, kdeq, vdeq, gate, scale, last)
        np.testing.assert_allclose(got, ref, rtol=1e-5, atol=1e-5)

    def test_attn_gate_256_q8(self):
        self._run("k_attn_gate_256_q8", 256, rows=4, last=3)

    def test_attn_gate_128_q8(self):
        self._run("k_attn_gate_128_q8", 128, rows=4, last=3)

    def test_attn_gate_256_stripes_q8(self):
        self._run("k_attn_gate_256_stripes_q8", 256, rows=40, last=39, stripes=8)

    def test_attn_gate_256_q8_multihead(self):
        # nkv=2 with GQA-8: exercises the per-KV-head offset arithmetic
        rng = np.random.default_rng(93)
        hdim, nhead, nkv, gqa_shift = 256, 8, 2, 2
        kvwidth, qwidth = nkv * hdim, nhead * hdim
        rows, last = 8, 5
        q = rng.normal(0, 1, (1, qwidth)).astype(np.float32)
        gate = rng.normal(0, 1, (1, qwidth)).astype(np.float32)
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        kbuf, vbuf = q8_pack(kc, ks), q8_pack(vc, vs)
        kdeq, vdeq = q8_dequant(kc, ks), q8_dequant(vc, vs)

        def run(name, kb, vb):
            mem = sass_emu.Memory()
            sq_va = mem.alloc(q.size * 4)
            mem.put(sq_va, q)
            kv_va = mem.alloc(len(kb))
            mem.write(kv_va, kb)
            vv_va = mem.alloc(len(vb))
            mem.write(vv_va, vb)
            sqkv_va = mem.alloc(2 * q.size * 4)
            mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
            out_va = mem.alloc(q.size * 4)
            mem.put(out_va, np.zeros(q.size, dtype=np.float32))
            state_va = mem.alloc(16)
            mem.put(state_va, np.array([0, last, 0, 0], dtype=np.uint32))
            cbuf = bytearray(0x1000)
            struct.pack_into("<QQQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va, state_va)
            struct.pack_into("<I", cbuf, 0x190, nhead)
            struct.pack_into("<I", cbuf, 0x194, nkv)
            struct.pack_into("<I", cbuf, 0x198, gqa_shift)
            struct.pack_into("<f", cbuf, 0x19c, 1.0 / 16.0)
            self.kernels.launch(name, (nhead, 1, 1), 128, bytes(cbuf[0x160:0x1a0]),
                                mem, shmem=0x1400, regs=64)
            return mem.get(out_va, np.float32, q.size).reshape(1, qwidth)

        a = run("k_attn_gate_256_half", kdeq.astype(np.float16).tobytes(), vdeq.astype(np.float16).tobytes())
        b = run("k_attn_gate_256_q8", kbuf, vbuf)
        self.assertGreater(float(np.max(np.abs(a))), 0.2)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)


class Flash256Q8Test(unittest.TestCase):
    """k_flash256_q8 (16-query x 64-channel panel prefill) against numpy."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _run(self, pos, B, seed):
        rng = np.random.default_rng(seed)
        hdim, nhead, nkv, gqa_shift = 256, 1, 1, 0
        kvwidth = nkv * hdim
        rows = pos + B
        q = rng.normal(0, 1, (B, hdim)).astype(np.float32)
        gate = rng.normal(0, 1, (B, hdim)).astype(np.float32)
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        kbuf, vbuf = q8_pack(kc, ks), q8_pack(vc, vs)
        kdeq, vdeq = q8_dequant(kc, ks), q8_dequant(vc, vs)

        mem = sass_emu.Memory()
        sq_va = mem.alloc(q.size * 4)
        mem.put(sq_va, q)
        kv_va = mem.alloc(len(kbuf))
        mem.write(kv_va, kbuf)
        vv_va = mem.alloc(len(vbuf))
        mem.write(vv_va, vbuf)
        sqkv_va = mem.alloc(2 * q.size * 4)
        mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
        out_va = mem.alloc(q.size * 4)
        mem.put(out_va, np.zeros(q.size, dtype=np.float32))
        cbuf = bytearray(0x200)
        struct.pack_into("<QQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va)
        struct.pack_into("<I", cbuf, 0x198, gqa_shift)
        struct.pack_into("<III", cbuf, 0x1a4, hdim, kvwidth, pos)
        self.kernels.launch("k_flash256_q8", (nhead, B // 16, 4), 32,
                            bytes(cbuf[0x160:0x1b0]), mem, shmem=2048, regs=224)
        got = mem.get(out_va, np.float32, q.size).reshape(B, hdim)
        ref = np.zeros_like(q)
        for i in range(B):
            s = (kdeq[:pos + i + 1] @ q[i]) / 16.0
            p = np.exp(s - s.max())
            p /= p.sum()
            ref[i] = (p @ vdeq[:pos + i + 1]) * (1.0 / (1.0 + np.exp(-gate[i])))
        np.testing.assert_allclose(got, ref, rtol=1e-3, atol=2e-3)

    def test_flash256_q8_single_tile(self):
        self._run(0, 16, 11)

    def test_flash256_q8_multi_tile(self):
        self._run(32, 16, 53)


class Qsa1WarpQ8Test(unittest.TestCase):
    """k_flash256_qsa_q8 (1-warp QSA prefill) against the fp16 kernel on the same KV."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _run(self, name, kb, vb, regs, B=8, pos0=0, rows=32, seed=31):
        rng = np.random.default_rng(seed)
        hdim, nhead, nkv, gqa_shift = 256, 1, 1, 0
        kvwidth, qwidth = nkv * hdim, nhead * hdim
        q = rng.normal(0, 1, (B, hdim)).astype(np.float32)
        gate = rng.normal(0, 1, (B, hdim)).astype(np.float32)
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        kbuf, vbuf = q8_pack(kc, ks), q8_pack(vc, vs)
        kdeq, vdeq = q8_dequant(kc, ks), q8_dequant(vc, vs)
        mem = sass_emu.Memory()
        sq_va = mem.alloc(q.size * 4)
        mem.put(sq_va, q)
        kv_va = mem.alloc(len(kbuf))
        mem.write(kv_va, kbuf if name.endswith("_q8") else kdeq.astype(np.float16).tobytes())
        vv_va = mem.alloc(len(vbuf))
        mem.write(vv_va, vbuf if name.endswith("_q8") else vdeq.astype(np.float16).tobytes())
        sqkv_va = mem.alloc(2 * q.size * 4)
        mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
        out_va = mem.alloc(q.size * 4)
        mem.put(out_va, np.zeros(q.size, dtype=np.float32))
        cbuf = bytearray(0x1000)
        struct.pack_into("<QQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va)
        struct.pack_into("<I", cbuf, 0x198, gqa_shift)
        struct.pack_into("<IIII", cbuf, 0x1a0, B, qwidth, kvwidth, pos0)
        struct.pack_into("<Q", cbuf, 0x1b0, 0)
        self.kernels.launch(name, (nhead, (B + 7) // 8, 4), 32,
                            bytes(cbuf[0x160:0x1c8]), mem, shmem=2048, regs=regs)
        return mem.get(out_va, np.float32, q.size).reshape(B, hdim)

    def test_qsa_1w_q8_matches_fp16(self):
        a = self._run("k_flash256_qsa", None, None, 224)
        b = self._run("k_flash256_qsa_q8", None, None, 248)
        self.assertGreater(float(np.max(np.abs(a))), 0.1)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)


class QsaGqa8Q8Test(unittest.TestCase):
    """k_flash256_qsa_gqa8_q8 (multi-warp GQA-8 prefill) against the fp16 kernel."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _run(self, name, kb, vb, regs, B=8, pos0=0, rows=32, seed=41):
        rng = np.random.default_rng(seed)
        hdim, nhead, nkv, gqa_shift = 256, 8, 1, 3
        kvwidth, qwidth = nkv * hdim, nhead * hdim
        q = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        gate = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        kbuf, vbuf = q8_pack(kc, ks), q8_pack(vc, vs)
        kdeq, vdeq = q8_dequant(kc, ks), q8_dequant(vc, vs)
        mem = sass_emu.Memory()
        sq_va = mem.alloc(q.size * 4)
        mem.put(sq_va, q)
        k_d = kbuf if name.endswith("_q8") else kdeq.astype(np.float16).tobytes()
        v_d = vbuf if name.endswith("_q8") else vdeq.astype(np.float16).tobytes()
        kv_va = mem.alloc(len(k_d))
        mem.write(kv_va, k_d)
        vv_va = mem.alloc(len(v_d))
        mem.write(vv_va, v_d)
        sqkv_va = mem.alloc(2 * q.size * 4)
        mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
        out_va = mem.alloc(q.size * 4)
        mem.put(out_va, np.zeros(q.size, dtype=np.float32))
        cbuf = bytearray(0x1000)
        struct.pack_into("<QQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va)
        struct.pack_into("<I", cbuf, 0x198, gqa_shift)
        struct.pack_into("<IIII", cbuf, 0x1a0, B, qwidth, kvwidth, pos0)
        struct.pack_into("<Q", cbuf, 0x1b0, 0)
        self.kernels.launch(name, (nkv, (B + 7) // 8, 1), 128,
                            bytes(cbuf[0x160:0x1c0]), mem, shmem=8704, regs=regs)
        return mem.get(out_va, np.float32, q.size).reshape(B, qwidth)

    def test_qsa_gqa8_q8_matches_fp16(self):
        a = self._run("k_flash256_qsa_gqa8", None, None, 232)
        b = self._run("k_flash256_qsa_gqa8_q8", None, None, 248)
        self.assertGreater(float(np.max(np.abs(a))), 0.5)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)

    def test_qsa_gqa8_q8_batch16(self):
        a = self._run("k_flash256_qsa_gqa8", None, None, 232, B=16, rows=32, seed=43)
        b = self._run("k_flash256_qsa_gqa8_q8", None, None, 248, B=16, rows=32, seed=43)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)


class DecGqa8Q8Test(unittest.TestCase):
    """k_flash256_dec_gqa8_q8 (long-context decode) against the fp16 kernel."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _run(self, name, regs, start_pos=7, rows=16, seed=51):
        rng = np.random.default_rng(seed)
        hdim, nhead, nkv, gqa_shift = 256, 8, 1, 3
        kvwidth, qwidth = nkv * hdim, nhead * hdim
        q = rng.normal(0, 1, (1, qwidth)).astype(np.float32)
        gate = rng.normal(0, 1, (1, qwidth)).astype(np.float32)
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        kbuf, vbuf = q8_pack(kc, ks), q8_pack(vc, vs)
        kdeq, vdeq = q8_dequant(kc, ks), q8_dequant(vc, vs)
        k_d = kbuf if name.endswith("_q8") else kdeq.astype(np.float16).tobytes()
        v_d = vbuf if name.endswith("_q8") else vdeq.astype(np.float16).tobytes()
        mem = sass_emu.Memory()
        sq_va = mem.alloc(q.size * 4)
        mem.put(sq_va, q)
        kv_va = mem.alloc(len(k_d))
        mem.write(kv_va, k_d)
        vv_va = mem.alloc(len(v_d))
        mem.write(vv_va, v_d)
        sqkv_va = mem.alloc(2 * q.size * 4)
        mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
        out_va = mem.alloc(q.size * 4)
        mem.put(out_va, np.zeros(q.size, dtype=np.float32))
        state_va = mem.alloc(16)
        mem.put(state_va, np.array([0, start_pos, 0, 0], dtype=np.uint32))
        cbuf = bytearray(0x1000)
        struct.pack_into("<QQQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va, state_va)
        struct.pack_into("<I", cbuf, 0x190, nhead)
        struct.pack_into("<I", cbuf, 0x194, nkv)
        struct.pack_into("<I", cbuf, 0x198, gqa_shift)
        struct.pack_into("<f", cbuf, 0x19c, 1.0 / 16.0)
        struct.pack_into("<Q", cbuf, 0x1a0, 0)
        self.kernels.launch(name, (nkv, 1, 4), 128, bytes(cbuf[0x160:0x1b0]),
                            mem, shmem=8192, regs=regs)
        return mem.get(out_va, np.float32, q.size).reshape(1, qwidth)

    def test_dec_gqa8_q8_matches_fp16(self):
        a = self._run("k_flash256_dec_gqa8", 224)
        b = self._run("k_flash256_dec_gqa8_q8", 248)
        self.assertGreater(float(np.max(np.abs(a))), 0.2)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)


class AttnGatePrefillQ8Test(unittest.TestCase):
    """k_attn_gate_256_prefill_q8 (4-query/warp SIMT prefill) vs the fp16 kernel."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _run(self, name, regs, B=4, start_pos=7, rows=16, seed=61):
        rng = np.random.default_rng(seed)
        hdim, nhead, nkv, gqa_shift = 256, 8, 1, 3
        kvwidth, qwidth = nkv * hdim, nhead * hdim
        q = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        gate = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        kbuf, vbuf = q8_pack(kc, ks), q8_pack(vc, vs)
        kdeq, vdeq = q8_dequant(kc, ks), q8_dequant(vc, vs)
        k_d = kbuf if name.endswith("_q8") else kdeq.astype(np.float16).tobytes()
        v_d = vbuf if name.endswith("_q8") else vdeq.astype(np.float16).tobytes()
        mem = sass_emu.Memory()
        sq_va = mem.alloc(q.size * 4)
        mem.put(sq_va, q)
        kv_va = mem.alloc(len(k_d))
        mem.write(kv_va, k_d)
        vv_va = mem.alloc(len(v_d))
        mem.write(vv_va, v_d)
        sqkv_va = mem.alloc(2 * q.size * 4)
        mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
        out_va = mem.alloc(q.size * 4)
        mem.put(out_va, np.zeros(q.size, dtype=np.float32))
        state_va = mem.alloc(16)
        mem.put(state_va, np.array([0, start_pos, 0, 0], dtype=np.uint32))
        cbuf = bytearray(0x1000)
        struct.pack_into("<QQQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va, state_va)
        struct.pack_into("<I", cbuf, 0x190, nhead)
        struct.pack_into("<I", cbuf, 0x194, nkv)
        struct.pack_into("<I", cbuf, 0x198, gqa_shift)
        struct.pack_into("<f", cbuf, 0x19c, 1.0 / 16.0)
        struct.pack_into("<I", cbuf, 0x1a0, B)
        self.kernels.launch(name, (nhead, (B + 15) // 16, 1), 128,
                            bytes(cbuf[0x160:0x1a8]), mem, shmem=1024, regs=regs)
        return mem.get(out_va, np.float32, q.size).reshape(B, qwidth)

    def test_attn_gate_256_prefill_q8(self):
        a = self._run("k_attn_gate_256_prefill_half", 128)
        b = self._run("k_attn_gate_256_prefill_q8", 144)
        self.assertGreater(float(np.max(np.abs(a))), 0.2)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)


class KvWriteQ8Test(unittest.TestCase):
    """k_qk_norm_rope_kv_q8 write path against the fp16 kernel and numpy dequant."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _run(self, name, rope_dim, seed=71, nhead=1, nkv=1, hdim=256):
        rng = np.random.default_rng(seed)
        B = 1
        qwidth, kvwidth = nhead * hdim, nkv * hdim
        sqkv = rng.normal(0, 1, (B, 2 * qwidth)).astype(np.float32)
        sk = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        sv = rng.normal(0, 1, (B, kvwidth)).astype(np.float32)
        qn = rng.normal(0, 1, hdim).astype(np.float32)
        kn = rng.normal(0, 1, hdim).astype(np.float32)
        stride = q8_stride(kvwidth)
        q8 = name.endswith("_q8")
        mem = sass_emu.Memory()
        sqkv_va = mem.alloc(sqkv.size * 4)
        mem.put(sqkv_va, sqkv)
        sk_va = mem.alloc(sk.size * 4)
        mem.put(sk_va, sk)
        sv_va = mem.alloc(sv.size * 4)
        mem.put(sv_va, sv)
        sqout_va = mem.alloc(qwidth * 4)
        mem.put(sqout_va, np.zeros(qwidth, dtype=np.float32))
        k_len = stride if q8 else kvwidth * 2
        k_va = mem.alloc(k_len)
        mem.write(k_va, bytes(k_len))
        v_va = mem.alloc(k_len)
        mem.write(v_va, bytes(k_len))
        qn_va = mem.alloc(hdim * 4)
        mem.put(qn_va, qn)
        kn_va = mem.alloc(hdim * 4)
        mem.put(kn_va, kn)
        state_va = mem.alloc(16)
        mem.put(state_va, np.zeros(4, dtype=np.uint32))
        cbuf = bytearray(0x1000)
        struct.pack_into("<QQQQQ", cbuf, 0x160, sqkv_va, sk_va, sv_va, sqout_va, k_va)
        struct.pack_into("<QQQ", cbuf, 0x188, v_va, qn_va, kn_va)
        struct.pack_into("<Q", cbuf, 0x1a8, state_va)
        struct.pack_into("<I", cbuf, 0x1b0, nhead)
        struct.pack_into("<I", cbuf, 0x1b4, nkv)
        struct.pack_into("<I", cbuf, 0x1b8, hdim)
        struct.pack_into("<I", cbuf, 0x1bc, rope_dim)
        struct.pack_into("<f", cbuf, 0x1c0, 1e-6)
        struct.pack_into("<f", cbuf, 0x1c4, 1.0 / hdim)
        struct.pack_into("<f", cbuf, 0x1c8, float(1e6 ** (-2.0 / rope_dim)))
        struct.pack_into("<I", cbuf, 0x1cc, B)
        self.kernels.launch(name, (nhead + 2 * nkv, B, 1), 128,
                            bytes(cbuf[0x160:0x1d0]), mem, shmem=1024, regs=48)
        return (mem.read(k_va, k_len), mem.read(v_va, k_len),
                mem.get(sqout_va, np.float32, qwidth))

    def _deq(self, buf, kvwidth):
        stride = q8_stride(kvwidth)
        c = np.frombuffer(buf[:kvwidth], np.int8).astype(np.float32)
        s = np.frombuffer(buf[kvwidth:stride], np.float16).astype(np.float32)
        return (c.reshape(kvwidth // 32, 32) * s[:, None]).reshape(-1)

    def _check(self, rope_dim, nhead=1, nkv=1, hdim=256):
        kvwidth = nkv * hdim
        kf, vf, qf = self._run("k_qk_norm_rope_kv_half", rope_dim, nhead=nhead, nkv=nkv, hdim=hdim)
        kq, vq, qq = self._run("k_qk_norm_rope_kv_q8", rope_dim, nhead=nhead, nkv=nkv, hdim=hdim)
        Kf = np.frombuffer(kf[:kvwidth * 2], np.float16).astype(np.float32)
        Vf = np.frombuffer(vf[:kvwidth * 2], np.float16).astype(np.float32)
        np.testing.assert_array_equal(qq, qf)
        for got, ref in ((self._deq(kq, kvwidth), Kf), (self._deq(vq, kvwidth), Vf)):
            scale = float(np.max(np.abs(ref)))
            self.assertLess(float(np.max(np.abs(got - ref))), 0.02 * scale)

    def test_write_q8_rope64(self):
        self._check(64)

    def test_write_q8_rope256(self):
        self._check(256)

    def test_write_q8_multihead(self):
        # Qwen4 shape: nkv=4 KV heads, GQA 8, partial RoPE
        self._check(64, nhead=32, nkv=4)

    def test_write_q8_multihead_rope128(self):
        self._check(128, nhead=8, nkv=2)

    def test_write_q8_hdim128(self):
        # hdim 128: no high half (P4 false) -- four 32-value groups per head
        self._check(64, nhead=4, nkv=2, hdim=128)


class SparseQ8Test(unittest.TestCase):
    """Sparse QSA / decode kernels with q8 KV (positions >= 2052 path).

    A synthetic indexer (two identity pools covering the first 8 rows, rmask
    all-ones) drives the sparse kernels; the q8 variant must equal the fp16 one.
    """

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def _kv(self, seed, nkv=1, rows=32):
        rng = np.random.default_rng(seed)
        kvwidth = nkv * 256
        krows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        vrows = rng.normal(0, 1, (rows, kvwidth)).astype(np.float32)
        kc, ks = q8_encode(krows)
        vc, vs = q8_encode(vrows)
        return (q8_pack(kc, ks), q8_pack(vc, vs),
                q8_dequant(kc, ks).astype(np.float16).tobytes(),
                q8_dequant(vc, vs).astype(np.float16).tobytes())

    def test_qsa_sparse_gqa8_q8(self):
        rng = np.random.default_rng(101)
        nhead, nkv, gqa_shift, B = 8, 1, 3, 8
        qwidth = nhead * 256
        q = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        gate = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        kq8, vq8, kf16, vf16 = self._kv(101)
        grp_n = np.array([2], np.uint32)
        grp_pools = np.array([0, 1], np.uint32)
        grp_rmask = np.array([0xFF, 0xFF], np.uint32)

        def run(name, kb, vb, regs):
            mem = sass_emu.Memory()
            sq_va = mem.alloc(q.size * 4)
            mem.put(sq_va, q)
            kv_va = mem.alloc(len(kb))
            mem.write(kv_va, kb)
            vv_va = mem.alloc(len(vb))
            mem.write(vv_va, vb)
            sqkv_va = mem.alloc(2 * q.size * 4)
            mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
            out_va = mem.alloc(q.size * 4)
            mem.put(out_va, np.zeros(q.size, dtype=np.float32))
            gp_va = mem.alloc(8)
            mem.put(gp_va, grp_pools)
            gr_va = mem.alloc(8)
            mem.put(gr_va, grp_rmask)
            gn_va = mem.alloc(4)
            mem.put(gn_va, grp_n)
            cbuf = bytearray(0x1000)
            struct.pack_into("<QQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va)
            struct.pack_into("<I", cbuf, 0x198, gqa_shift)
            struct.pack_into("<IIII", cbuf, 0x1a0, B, qwidth, nkv * 256, 0)
            struct.pack_into("<Q", cbuf, 0x1b0, 0)
            struct.pack_into("<QQQ", cbuf, 0x1b8, gp_va, gr_va, gn_va)
            self.kernels.launch(name, (nkv, 1, 1), 128, bytes(cbuf[0x160:0x1d0]),
                                mem, shmem=8704, regs=regs)
            return mem.get(out_va, np.float32, q.size).reshape(B, qwidth)

        a = run("k_flash256_qsa_sparse_gqa8", kf16, vf16, 232)
        b = run("k_flash256_qsa_sparse_gqa8_q8", kq8, vq8, 248)
        self.assertGreater(float(np.max(np.abs(a))), 0.2)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)

    def test_qsa_sparse_1w_q8(self):
        rng = np.random.default_rng(102)
        nhead, nkv, B = 1, 1, 8
        qwidth = nhead * 256
        q = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        gate = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        kq8, vq8, kf16, vf16 = self._kv(102)
        grp_n = np.array([2], np.uint32)
        grp_pools = np.array([0, 1], np.uint32)
        grp_rmask = np.array([0xFF, 0xFF], np.uint32)

        def run(name, kb, vb, regs):
            mem = sass_emu.Memory()
            sq_va = mem.alloc(q.size * 4)
            mem.put(sq_va, q)
            kv_va = mem.alloc(len(kb))
            mem.write(kv_va, kb)
            vv_va = mem.alloc(len(vb))
            mem.write(vv_va, vb)
            sqkv_va = mem.alloc(2 * q.size * 4)
            mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
            out_va = mem.alloc(q.size * 4)
            mem.put(out_va, np.zeros(q.size, dtype=np.float32))
            gp_va = mem.alloc(8)
            mem.put(gp_va, grp_pools)
            gr_va = mem.alloc(8)
            mem.put(gr_va, grp_rmask)
            gn_va = mem.alloc(4)
            mem.put(gn_va, grp_n)
            cbuf = bytearray(0x1000)
            struct.pack_into("<QQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va)
            struct.pack_into("<I", cbuf, 0x198, 0)
            struct.pack_into("<IIII", cbuf, 0x1a0, B, qwidth, nkv * 256, 0)
            struct.pack_into("<Q", cbuf, 0x1b0, 0)
            struct.pack_into("<QQQ", cbuf, 0x1b8, gp_va, gr_va, gn_va)
            self.kernels.launch(name, (nhead, 1, 4), 32, bytes(cbuf[0x160:0x1d0]),
                                mem, shmem=2048, regs=regs)
            return mem.get(out_va, np.float32, q.size).reshape(B, qwidth)

        a = run("k_flash256_qsa_sparse", kf16, vf16, 232)
        b = run("k_flash256_qsa_sparse_q8", kq8, vq8, 248)
        self.assertGreater(float(np.max(np.abs(a))), 0.2)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)

    def test_dec_gqa8_sparse_q8(self):
        rng = np.random.default_rng(103)
        nhead, nkv, gqa_shift, start_pos = 8, 1, 3, 11
        qwidth = nhead * 256
        q = rng.normal(0, 1, (1, qwidth)).astype(np.float32)
        gate = rng.normal(0, 1, (1, qwidth)).astype(np.float32)
        kq8, vq8, kf16, vf16 = self._kv(103, rows=16)
        sel = np.zeros((1, 512), np.int32)
        sel[0, 0] = 1

        def run(name, kb, vb, regs):
            mem = sass_emu.Memory()
            sq_va = mem.alloc(q.size * 4)
            mem.put(sq_va, q)
            kv_va = mem.alloc(len(kb))
            mem.write(kv_va, kb)
            vv_va = mem.alloc(len(vb))
            mem.write(vv_va, vb)
            sqkv_va = mem.alloc(2 * q.size * 4)
            mem.put(sqkv_va, np.concatenate([q, gate], axis=1))
            out_va = mem.alloc(q.size * 4)
            mem.put(out_va, np.zeros(q.size, dtype=np.float32))
            state_va = mem.alloc(16)
            mem.put(state_va, np.array([0, start_pos, 0, 0], dtype=np.uint32))
            sel_va = mem.alloc(sel.size * 4)
            mem.put(sel_va, sel.ravel())
            cbuf = bytearray(0x1000)
            struct.pack_into("<QQQQQQ", cbuf, 0x160, sq_va, kv_va, vv_va, sqkv_va, out_va, state_va)
            struct.pack_into("<I", cbuf, 0x190, nhead)
            struct.pack_into("<I", cbuf, 0x194, nkv)
            struct.pack_into("<I", cbuf, 0x198, gqa_shift)
            struct.pack_into("<f", cbuf, 0x19c, 1.0 / 16.0)
            struct.pack_into("<Q", cbuf, 0x1a0, 0)
            struct.pack_into("<Q", cbuf, 0x1a8, sel_va)
            self.kernels.launch(name, (nkv, 1, 4), 128, bytes(cbuf[0x160:0x1b0]),
                                mem, shmem=8192, regs=regs)
            return mem.get(out_va, np.float32, q.size).reshape(1, qwidth)

        a = run("k_flash256_dec_gqa8_sparse", kf16, vf16, 224)
        b = run("k_flash256_dec_gqa8_sparse_q8", kq8, vq8, 248)
        self.assertGreater(float(np.max(np.abs(a))), 0.2)
        np.testing.assert_allclose(b, a, rtol=2e-3, atol=2e-3)


class KvWriteBatchQ8Test(unittest.TestCase):
    """Write kernel with batch > 1 at a non-zero start position (multi-row rows)."""

    @classmethod
    def setUpClass(cls):
        if not OBJ.exists():
            raise unittest.SkipTest(f"build {OBJ} first")
        cls.kernels = sass_emu.Kernels.from_object(OBJ, arch="SM86")

    def test_write_q8_batch3_start5(self):
        rng = np.random.default_rng(111)
        hdim, nhead, nkv, rope_dim, B, start_pos, rows = 256, 8, 2, 64, 3, 5, 8
        kvwidth, qwidth = nkv * hdim, nhead * hdim
        sqkv = rng.normal(0, 1, (B, 2 * qwidth)).astype(np.float32)
        sk = rng.normal(0, 1, (B, qwidth)).astype(np.float32)
        sv = rng.normal(0, 1, (B, kvwidth)).astype(np.float32)
        qn = rng.normal(0, 1, hdim).astype(np.float32)
        kn = rng.normal(0, 1, hdim).astype(np.float32)
        stride = q8_stride(kvwidth)

        def run(name, klen, vlen):
            mem = sass_emu.Memory()
            sqkv_va = mem.alloc(sqkv.size * 4)
            mem.put(sqkv_va, sqkv)
            sk_va = mem.alloc(sk.size * 4)
            mem.put(sk_va, sk)
            sv_va = mem.alloc(sv.size * 4)
            mem.put(sv_va, sv)
            sqout_va = mem.alloc(qwidth * B * 4)
            mem.put(sqout_va, np.zeros(qwidth * B, dtype=np.float32))
            k_va = mem.alloc(klen)
            mem.write(k_va, bytes(klen))
            v_va = mem.alloc(vlen)
            mem.write(v_va, bytes(vlen))
            qn_va = mem.alloc(hdim * 4)
            mem.put(qn_va, qn)
            kn_va = mem.alloc(hdim * 4)
            mem.put(kn_va, kn)
            state_va = mem.alloc(16)
            mem.put(state_va, np.array([0, start_pos, 0, 0], dtype=np.uint32))
            cbuf = bytearray(0x1000)
            struct.pack_into("<QQQQQ", cbuf, 0x160, sqkv_va, sk_va, sv_va, sqout_va, k_va)
            struct.pack_into("<QQQ", cbuf, 0x188, v_va, qn_va, kn_va)
            struct.pack_into("<Q", cbuf, 0x1a8, state_va)
            struct.pack_into("<I", cbuf, 0x1b0, nhead)
            struct.pack_into("<I", cbuf, 0x1b4, nkv)
            struct.pack_into("<I", cbuf, 0x1b8, hdim)
            struct.pack_into("<I", cbuf, 0x1bc, rope_dim)
            struct.pack_into("<f", cbuf, 0x1c0, 1e-6)
            struct.pack_into("<f", cbuf, 0x1c4, 1.0 / hdim)
            struct.pack_into("<f", cbuf, 0x1c8, float(1e6 ** (-2.0 / rope_dim)))
            struct.pack_into("<I", cbuf, 0x1cc, B)
            self.kernels.launch(name, (nhead + 2 * nkv, B, 1), 128,
                                bytes(cbuf[0x160:0x1d0]), mem, shmem=1024, regs=48)
            return mem.read(k_va, klen), mem.read(v_va, vlen), mem.get(sqout_va, np.float32, B * qwidth)

        kbf, vbf, qf = run("k_qk_norm_rope_kv_half", rows * kvwidth * 2, rows * kvwidth * 2)
        kbq, vbq, qq = run("k_qk_norm_rope_kv_q8", rows * stride, rows * stride)
        np.testing.assert_array_equal(qq, qf)
        for bf, bq in ((kbf, kbq), (vbf, vbq)):
            F = np.frombuffer(bf, np.float16).astype(np.float32).reshape(rows, kvwidth)
            for r in range(rows):
                row = bq[r * stride:(r + 1) * stride]
                c = np.frombuffer(row[:kvwidth], np.int8).astype(np.float32).reshape(kvwidth // 32, 32)
                sc = np.frombuffer(row[kvwidth:stride], np.float16).astype(np.float32)
                dq = (c * sc[:, None]).reshape(kvwidth)
                if np.any(F[r]):
                    self.assertLess(float(np.max(np.abs(dq - F[r])) / np.max(np.abs(F[r]))), 0.02)
                else:
                    np.testing.assert_array_equal(dq, F[r])


if __name__ == "__main__":
    unittest.main()
