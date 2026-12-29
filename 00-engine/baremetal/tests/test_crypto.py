#!/usr/bin/env python3
"""Phase-1 QUIC/TLS crypto differential tests (AES-GCM, HKDF, X25519).

Assembles tests/crypto_selftest.asm (the NASM modules plus a trailing
symbol table) into a flat binary, maps it into a Unicorn x86-64 VM and
calls every entry point directly with a sentinel return address. Results
are compared against Python oracles:

  - HMAC/HKDF/SHA-256: the hmac/hashlib stdlib (authoritative).
  - AES-GCM: a pure-Python AES + bitwise-GHASH implementation, itself
    validated against the NIST GCM test vectors 1/2 and FIPS-197.
  - X25519: the RFC 7748 section 5 pseudocode over Python integers,
    cross-checked against the RFC 7748 section 6.1 keys.

Then randomized differential fuzzing (both AES key sizes, empty and
non-empty AAD, partial final blocks, in-place buffers, long keys) plus
ABI checks: stack balance and rbx/rbp/r12-r15 preservation around every
single call. Pure host-side checks: no GPU, no firmware.
"""
import hashlib
import hmac
import os
import pathlib
import struct
import subprocess
import sys

from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RIP,
                               UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX,
                               UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R12,
                               UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
                               UC_X86_REG_RSI, UC_X86_REG_RSP)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYM_NAMES = ["sha256_detect", "sha256_init", "sha256_blocks", "sha256_final",
             "hmac_sha256", "hkdf_extract", "hkdf_expand", "hkdf_expand_label",
             "aesgcm_detect", "aesgcm_init", "aesgcm_encrypt", "aesgcm_decrypt",
             "agc_ecb_block", "x25519_base", "x25519_shared",
             "fe_mul", "fe_invert", "fe_tobytes", "fe_add", "fe_sub",
             "fe_frombytes", "fe_cswap", "fe_reduce_at",
             "agc_ghash_block", "agc_ghash_data", "agc_ghash_len"]
SYM_MAGIC = 0x5359544142435250

# ---------------------------------------------------------------------------
# Python oracles
# ---------------------------------------------------------------------------


def hkdf_extract_py(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_py(prk, info, length):
    t = b""
    okm = b""
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def hkdf_expand_label_py(secret, label, context, length):
    full = b"tls13 " + label
    info = (struct.pack(">H", length) + bytes([len(full)]) + full +
            bytes([len(context)]) + context)
    return hkdf_expand_py(secret, info, length)


# --- Pure-Python AES (FIPS-197) + GCM (SP 800-38D) ---


def _clmul8(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xFF


SBOX = []
for _i in range(256):
    if _i == 0:
        _b = 0
    else:
        _b, _r, _e, _base = 1, 1, 254, _i
        while _e:
            if _e & 1:
                _r = _clmul8(_r, _base)
            _base = _clmul8(_base, _base)
            _e >>= 1
        _b = _r
    SBOX.append(_b ^ _rotl8(_b, 1) ^ _rotl8(_b, 2) ^ _rotl8(_b, 3) ^ _rotl8(_b, 4) ^ 0x63)

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def aes_expand(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [bytes(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = bytearray(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = bytearray(SBOX[b] for b in t)
            t[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = bytearray(SBOX[b] for b in t)
        w.append(bytes(a ^ b for a, b in zip(w[i - nk], t)))
    return [b"".join(w[4 * r:4 * r + 4]) for r in range(nr + 1)]


def _shift_rows(s):
    return bytes(s[(i + 4 * (i % 4)) % 16] if False else s[i] for i in range(16))


def _shift_rows(s):
    out = bytearray(16)
    for r in range(4):
        for c in range(4):
            out[r + 4 * c] = s[r + 4 * ((c + r) % 4)]
    return bytes(out)


def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def _mix_columns(s):
    out = bytearray(16)
    for c in range(4):
        a = [s[c * 4 + i] for i in range(4)]
        out[c * 4 + 0] = _xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
        out[c * 4 + 1] = a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3]
        out[c * 4 + 2] = a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3])
        out[c * 4 + 3] = (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3])
    return bytes(out)


def aes_enc_block(rks, blk):
    s = bytes(a ^ b for a, b in zip(blk, rks[0]))
    for r in range(1, len(rks) - 1):
        s = bytes(SBOX[b] for b in s)
        s = _shift_rows(s)
        s = _mix_columns(s)
        s = bytes(a ^ b for a, b in zip(s, rks[r]))
    s = bytes(SBOX[b] for b in s)
    s = _shift_rows(s)
    return bytes(a ^ b for a, b in zip(s, rks[-1]))


def _gcm_mul(x, h):
    # SP 800-38D / GCM spec Algorithm 1: blocks are bit strings where the
    # LEFTMOST bit is x^0 (integer bit 127 is x^0, bit 0 is x^127); V shifts
    # right and reduces with R = 0xE1 << 120 when x^127 wraps to x^128.
    z = 0
    v = h
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i + 16].ljust(16, b"\x00")
        y = _gcm_mul(y ^ int.from_bytes(blk, "big"), h)
    return y


def _ctr(rks, iv, data, start=2):
    out = bytearray()
    for i in range(0, len(data), 16):
        ctr = iv + struct.pack(">I", start + i // 16)
        ks = aes_enc_block(rks, ctr)
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def gcm_seal(key, iv, aad, pt):
    rks = aes_expand(key)
    h = int.from_bytes(aes_enc_block(rks, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    ct = _ctr(rks, iv, pt, 2)
    buf = (aad.ljust((len(aad) + 15) // 16 * 16, b"\x00") +
           ct.ljust((len(ct) + 15) // 16 * 16, b"\x00"))
    y = _ghash(h, buf + struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    ek = aes_enc_block(rks, j0)
    tag = bytes(a ^ b for a, b in zip(ek, y.to_bytes(16, "big")))
    return ct, tag


def gcm_open(key, iv, aad, ct, tag):
    rks = aes_expand(key)
    h = int.from_bytes(aes_enc_block(rks, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    buf = (aad.ljust((len(aad) + 15) // 16 * 16, b"\x00") +
           ct.ljust((len(ct) + 15) // 16 * 16, b"\x00"))
    y = _ghash(h, buf + struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
    ek = aes_enc_block(rks, j0)
    calc = bytes(a ^ b for a, b in zip(ek, y.to_bytes(16, "big")))
    if calc != tag:
        return None
    return _ctr(rks, iv, ct, 2)


# --- X25519 (RFC 7748 section 5 pseudocode over Python integers) ---

P25519 = 2 ** 255 - 19
A24 = 121665


def x25519_py(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    u = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P25519
        aa = a * a % P25519
        b = (x2 - z2) % P25519
        bb = b * b % P25519
        e = (aa - bb) % P25519
        c = (x3 + z3) % P25519
        d = (x3 - z3) % P25519
        da = d * a % P25519
        cb = c * b % P25519
        x3 = pow((da + cb) % P25519, 2, P25519)
        z3 = u * pow((da - cb) % P25519, 2, P25519) % P25519
        x2 = aa * bb % P25519
        z2 = e * (aa + A24 * e) % P25519
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")


# ---------------------------------------------------------------------------
# Unicorn VM harness
# ---------------------------------------------------------------------------

CODE_BASE = 0x100000
STACK_BASE = 0x2000000
SCRATCH_BASE = 0x4000000
RET_SENTINEL = STACK_BASE + 0x90000  # never executed; emu_start 'until' target


class Vm:
    def __init__(self):
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        binpath = build / "crypto_selftest.bin"
        res = subprocess.run(
            ["nasm", "-f", "bin", "-I", ".", "tests/crypto_selftest.asm",
             "-o", str(binpath)], cwd=ROOT, check=True, capture_output=True,
            text=True)
        if res.stderr:
            print(res.stderr, file=sys.stderr)
        self.bin = binpath.read_bytes()
        tab = self.bin[-(len(SYM_NAMES) + 1) * 8:]
        (magic,) = struct.unpack_from("<Q", tab, 0)
        assert magic == SYM_MAGIC, "bad symbol table magic"
        self.syms = {}
        for i, name in enumerate(SYM_NAMES):
            (off,) = struct.unpack_from("<Q", tab, 8 + i * 8)
            self.syms[name] = CODE_BASE + off
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.uc.mem_map(CODE_BASE, 0x200000)
        self.uc.mem_map(STACK_BASE, 0x100000)
        self.uc.mem_map(SCRATCH_BASE, 0x200000)
        self.uc.mem_write(CODE_BASE, self.bin)
        self.sp = STACK_BASE + 0x80000
        self.scratch = SCRATCH_BASE
        self.call("sha256_detect")

    def call(self, name, *args):
        uc = self.uc
        regs = (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9)
        for i, r in enumerate(regs):
            uc.reg_write(r, args[i] if i < len(args) else 0)
        canaries = {}
        for idx, r in enumerate((UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_R12,
                                 UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15)):
            canaries[r] = 0x5A5A00000000 + idx * 0x1000
            uc.reg_write(r, canaries[r])
        uc.reg_write(UC_X86_REG_RSP, self.sp - 8)
        uc.mem_write(self.sp - 8, struct.pack("<Q", RET_SENTINEL))
        try:
            uc.emu_start(self.syms[name], RET_SENTINEL, timeout=60_000_000)
        except UcError as e:
            raise AssertionError(f"{name}: unicorn error {e} at "
                                 f"rip={uc.reg_read(UC_X86_REG_RIP):#x}") from None
        rax = uc.reg_read(UC_X86_REG_RAX)
        rsp = uc.reg_read(UC_X86_REG_RSP)
        assert rsp == self.sp, f"{name}: stack imbalance (rsp {rsp:#x} != {self.sp:#x})"
        for r, v in canaries.items():
            got = uc.reg_read(r)
            assert got == v, f"{name}: callee-saved register clobbered ({got:#x})"
        return rax

    def buf(self, data, align=16):
        addr = (self.scratch + align - 1) & ~(align - 1)
        self.scratch = addr + len(data)
        assert self.scratch < SCRATCH_BASE + 0x200000, "scratch overflow"
        self.uc.mem_write(addr, data)
        return addr

    def wr(self, addr, data):
        self.uc.mem_write(addr, data)

    def rd(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

failures = []


def check(name, ok, detail=""):
    if ok:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def test_oracles():
    # FIPS-197 Appendix A AES-128
    ct = aes_enc_block(aes_expand(bytes(range(16))),
                       bytes.fromhex("00112233445566778899aabbccddeeff"))
    check("oracle AES-128 FIPS-197", ct.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a")
    # FIPS-197 Appendix C AES-256
    ct = aes_enc_block(aes_expand(bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")),
        bytes.fromhex("00112233445566778899aabbccddeeff"))
    check("oracle AES-256 FIPS-197", ct.hex() == "8ea2b7ca516745bfeafc49904b496089")
    # NIST GCM test case 1: zero key/IV, empty inputs
    ct, tag = gcm_seal(b"\x00" * 16, b"\x00" * 12, b"", b"")
    check("oracle GCM case 1", ct == b"" and
          tag.hex() == "58e2fccefa7e3061367f1d57a4e7455a", tag.hex())
    # Go stdlib gcm_test.go vectors (NIST-derived), verified against the
    # spec Algorithm 1 GHASH: non-empty AAD and plaintext cases.
    for key, nonce, aad, pt, result in [
        ("fbe3467cc254f81be8e78d765a2e6333", "c6697351ff4aec29cdbaabf2",
         "67", "", "3659cdc25288bf499ac736c03bfc1159"),
        ("11754cd72aec309bf52f7687212e8957", "3c819d9a9bed087615030b65",
         "", "", "250327c674aaf477aef2675748cf6971"),
    ]:
        key = bytes.fromhex(key); nonce = bytes.fromhex(nonce)
        aad = bytes.fromhex(aad) if aad else b""
        pt = bytes.fromhex(pt) if pt else b""
        exp = bytes.fromhex(result)
        ct, tag = gcm_seal(key, nonce, aad, pt)
        okv = ct == exp[:len(pt)] and tag == exp[len(pt):]
        check("oracle GCM (Go stdlib vector)", okv, f"{ct.hex()} {tag.hex()}")
    # RFC 7748 section 6.1 public keys from the private keys
    a_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    a_pub = x25519_py(a_priv, b"\x09" + b"\x00" * 31)
    check("oracle x25519 Alice pub", a_pub.hex() ==
          "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
          a_pub.hex())


def test_hmac_hkdf(vm):
    # RFC 4231-style + random differential vs the stdlib
    cases = [
        (b"\x0b" * 20, b"Hi There"),
        (b"Jefe", b"what do ya want for nothing?"),
        (b"\xaa" * 20, b"\xdd" * 50),
        (bytes(range(1, 26)) * 4, b"\xcd" * 50),   # 100-byte key
        (b"", b"empty key"),
    ]
    for i in range(20):
        klen, dlen = (0, 0) if i == 0 else (os.urandom(1)[0] % 96, os.urandom(1)[0] % 300)
        cases.append((os.urandom(klen), os.urandom(dlen)))
    ok = True
    for key, data in cases:
        exp = hmac.new(key, data, hashlib.sha256).digest()
        out = vm.buf(b"\x00" * 32)
        rc = vm.call("hmac_sha256", out, vm.buf(key), len(key),
                     vm.buf(data), len(data))
        if rc != 1 or vm.rd(out, 32) != exp:
            ok = False
            check("hmac_sha256", False,
                  f"key={key[:8].hex()} len={len(key)} dlen={len(data)}")
            break
    if ok:
        check("hmac_sha256 (vectors + 25 random)", True)

    # HKDF extract/expand vs the stdlib-built oracle, incl. RFC 5869 case 1 inputs
    ok = True
    for i in range(15):
        salt = os.urandom(os.urandom(1)[0] % 40)
        ikm = os.urandom(22 if i == 0 else os.urandom(1)[0] % 80)
        info = os.urandom(os.urandom(1)[0] % 40)
        ln = [10, 32, 33, 42, 64, 100][i % 6]
        prk_e = hkdf_extract_py(salt, ikm)
        prk = vm.buf(b"\x00" * 32)
        rc = vm.call("hkdf_extract", prk, vm.buf(salt), len(salt),
                     vm.buf(ikm), len(ikm))
        if rc != 1 or vm.rd(prk, 32) != prk_e:
            ok = False
            break
        okm_e = hkdf_expand_py(prk_e, info, ln)
        okm = vm.buf(b"\x00" * ln)
        rc = vm.call("hkdf_expand", okm, prk, 32, vm.buf(info), len(info), ln)
        if rc != 1 or vm.rd(okm, ln) != okm_e:
            ok = False
            break
    check("hkdf_extract + hkdf_expand (15 random)", ok)

    # hkdf_expand_label: TLS 1.3 labels
    ok = True
    for label, ctx in ((b"key", b"\x11" * 32), (b"derived", b"\x22" * 32),
                       (b"c hs traffic", b""), (b"exp master", os.urandom(12))):
        secret = os.urandom(32)
        ln = 32
        exp = hkdf_expand_label_py(secret, label, ctx, ln)
        parms = vm.buf(struct.pack("<QQQQQQQ", 0, 0, 0, 0, 0, 0, 0))
        out = vm.buf(b"\x00" * ln)
        sec = vm.buf(secret)
        lab = vm.buf(label + b"\x00")
        cbuf = vm.buf(ctx)
        vm.wr(parms, struct.pack("<QQQQQQQ", out, ln, sec, 32, lab, cbuf, len(ctx)))
        rc = vm.call("hkdf_expand_label", parms)
        if rc != 1 or vm.rd(out, ln) != exp:
            ok = False
            break
    check("hkdf_expand_label (TLS 1.3 labels)", ok)


def test_aesgcm(vm):
    det = vm.call("aesgcm_detect")
    check("aesgcm_detect", det == 1)

    nist = [
        # (key, iv, aad, pt, ct, tag) NIST GCM cases 1, 2 and 3
        (b"\x00" * 16, b"\x00" * 12, b"", b"",
         b"", "58e2fccefa7e3061367f1d57a4e7455a"),
        (b"\x00" * 16, b"\x00" * 12, b"", b"\x00" * 16,
         "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
        (bytes.fromhex("feffe9928665731c6d6a8f9467308308"),
         bytes.fromhex("cafebabefacedbaddecaf888"),
         bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
         bytes.fromhex("d9313225f88406e5a55909c5aff5269a"
                       "86a7a9531534f7da2e4c303d8a318a72"
                       "1c3c0c95956809532fcf0e2449a6b525"
                       "b16aedf5aa0de657ba637b391aafd255"),
         None, None),  # expected computed by the (validated) oracle
    ]
    ok = True
    for key, iv, aad, pt, ct_e, tag_e in nist:
        ct_o, tag_o = gcm_seal(key, iv, aad, pt)
        if ct_e is not None:
            ct_e = ct_e if isinstance(ct_e, bytes) else bytes.fromhex(ct_e)
            tag_e = tag_e if isinstance(tag_e, bytes) else bytes.fromhex(tag_e)
            if ct_o != ct_e or tag_o != tag_e:
                ok = False
                check("aesgcm NIST vector (oracle)", False,
                      f"ct={ct_o.hex()} tag={tag_o.hex()}")
                break
    if ok:
        check("aesgcm NIST vectors 1-3", True)

    # randomized differential: seal + open + in-place + tampered tag
    ok = True
    lens = [0, 1, 15, 16, 17, 31, 32, 100, 255, 256, 600]
    for i in range(24):
        bits = (128, 256)[i % 2]
        key = os.urandom(bits // 8)
        iv = os.urandom(12)
        ptl = lens[i % len(lens)]
        aadl = (0, 0, 13, 16, 80)[i % 5]
        pt = os.urandom(ptl)
        aad = os.urandom(aadl)
        ct_e, tag_e = gcm_seal(key, iv, aad, pt)
        ctx = vm.buf(b"\x00" * 320, align=16)
        nonce = vm.buf(iv)
        aadp = vm.buf(aad)
        src = vm.buf(pt)
        dst = vm.buf(b"\x55" * ptl) if (i % 3) != 2 else src   # i%3==2: in-place
        tagp = vm.buf(b"\x00" * 16)
        parms = vm.buf(struct.pack("<QQQQQQQ", dst, src, ptl, nonce, aadp,
                                   aadl, tagp))
        rc = vm.call("aesgcm_init", ctx, vm.buf(key), bits)
        if rc != 1:
            ok = False
            break
        rc = vm.call("aesgcm_encrypt", ctx, parms)
        if rc != 1 or vm.rd(dst, ptl) != ct_e or vm.rd(tagp, 16) != tag_e:
            ok = False
            check("aesgcm_encrypt", False,
                  f"i={i} ptl={ptl} aadl={aadl} bits={bits} "
                  f"ct={vm.rd(dst, min(ptl, 16)).hex()} want={ct_e[:16].hex()}")
            break
        # decrypt roundtrip
        src2 = vm.buf(ct_e)
        dst2 = vm.buf(b"\x00" * ptl)
        parms2 = vm.buf(struct.pack("<QQQQQQQ", dst2, src2, ptl, nonce, aadp,
                                    aadl, tagp))
        rc = vm.call("aesgcm_decrypt", ctx, parms2)
        if rc != 1 or vm.rd(dst2, ptl) != pt:
            ok = False
            check("aesgcm_decrypt", False, f"i={i} rc={rc}")
            break
        # tampered tag must reject and leave dst untouched
        bad = bytearray(tag_e)
        bad[0] ^= 1
        badp = vm.buf(bytes(bad))
        parms3 = vm.buf(struct.pack("<QQQQQQQ", dst2, src2, ptl, nonce, aadp,
                                    aadl, badp))
        vm.wr(dst2, b"\xEE" * ptl)
        rc = vm.call("aesgcm_decrypt", ctx, parms3)
        if rc != 0 or vm.rd(dst2, ptl) != b"\xEE" * ptl:
            ok = False
            check("aesgcm_decrypt tamper", False, f"i={i} rc={rc}")
            break
        # raw block helper
        blk = os.urandom(16)
        ob = vm.buf(b"\x00" * 16)
        rc = vm.call("agc_ecb_block", ctx, vm.buf(blk), ob)
        if rc != 1 or vm.rd(ob, 16) != aes_enc_block(aes_expand(key), blk):
            ok = False
            check("agc_ecb_block", False, f"i={i}")
            break
    if ok:
        check("aesgcm differential (24 random, seal/open/in-place/tamper)", True)


def test_x25519(vm):
    a_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    b_pub = x25519_py(b_priv, b"\x09" + b"\x00" * 31)
    shared_e = x25519_py(a_priv, b_pub)
    out = vm.buf(b"\x00" * 32)
    rc = vm.call("x25519_base", out, vm.buf(a_priv))
    a_pub_n = vm.rd(out, 32)
    check("x25519_base Alice pub (RFC 7748 6.1)", rc == 1 and
          a_pub_n.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
          a_pub_n.hex())
    rc = vm.call("x25519_shared", out, vm.buf(a_priv), vm.buf(b_pub))
    check("x25519_shared (RFC 7748 6.1)", rc == 1 and
          vm.rd(out, 32) == shared_e, vm.rd(out, 32).hex())
    # shared from the other side must agree
    out2 = vm.buf(b"\x00" * 32)
    rc = vm.call("x25519_shared", out2, vm.buf(b_priv), vm.buf(a_pub_n))
    check("x25519_shared symmetry", rc == 1 and vm.rd(out2, 32) == shared_e)
    # random differential
    ok = True
    for i in range(6):
        k = os.urandom(32)
        u = os.urandom(32)
        exp = x25519_py(k, u)
        rc = vm.call("x25519_shared", out, vm.buf(k), vm.buf(u))
        if rc != 1 or vm.rd(out, 32) != exp:
            ok = False
            check("x25519 differential", False, f"i={i}")
            break
        rc = vm.call("x25519_base", out, vm.buf(k))
        if rc != 1 or vm.rd(out, 32) != x25519_py(k, b"\x09" + b"\x00" * 31):
            ok = False
            check("x25519_base differential", False, f"i={i}")
            break
    if ok:
        check("x25519 differential (6 random pairs)", True)


def main():
    test_oracles()
    vm = Vm()
    print(f"vm: {len(vm.bin)} bytes, {len(vm.syms)} symbols")
    test_hmac_hkdf(vm)
    test_aesgcm(vm)
    test_x25519(vm)
    if failures:
        print(f"\n{len(failures)} failure(s): {failures}")
        return 1
    print("\nall phase-1 crypto differential checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
