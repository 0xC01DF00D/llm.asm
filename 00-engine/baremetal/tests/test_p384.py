#!/usr/bin/env python3
"""
Differential tests for net/crypto_p384.inc (NIST P-384 ECDH) against a
pure-Python secp384r1 oracle (plus the cryptography library when available).

Run:  python3 tests/test_p384.py     (or: make test-p384)
"""
import os
import random
import struct
import subprocess
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UcError
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RBP, UC_X86_REG_RDI,
    UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_R12,
    UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
)

ROOT = Path(__file__).resolve().parent.parent
SYM_MAGIC = 0x5359544142435250
SYM_NAMES = [
    "p384_fe_add", "p384_fe_sub", "p384_fe_mul", "p384_fe_sqr", "p384_fe_inv",
    "p384_fe_tobytes", "p384_fe_frombytes", "p384_pt_double", "p384_pt_add",
    "p384_scalarmul", "p384_keygen", "p384_ecdh",
]

# ---------------------------------------------------------------------------
# Pure-Python P-384 oracle
# ---------------------------------------------------------------------------
P = 2**384 - 2**128 - 2**96 + 2**32 - 1
A_COEF = -3 % P
B_COEF = int("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
             "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16)
GX = int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
         "5502F25DBF55296C3A545E3872760AB7", 16)
GY = int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C"
         "00A60B1CE1D7E819D7A431D7C90EA0E5F", 16)
N = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
        "581A0DB248B0A77AECEC196ACCC52973", 16)
R = 2**384
RINV = pow(R, -1, P)


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A_COEF) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def ec_mul(k, pt):
    acc = None
    q = pt
    while k:
        if k & 1:
            acc = q if acc is None else ec_add(acc, q)
        q = ec_add(q, q)
        k >>= 1
    return acc


def on_curve(pt):
    if pt is None:
        return True
    x, y = pt
    return (y * y - (x * x * x + A_COEF * x + B_COEF)) % P == 0


def to_mont(v):
    return v * R % P


def from_mont(v):
    return v * RINV % P


def fe_bytes(v):
    return b"".join(struct.pack("<Q", (v >> (64 * i)) & 0xFFFFFFFFFFFFFFFF)
                    for i in range(6))


# ---------------------------------------------------------------------------
# Unicorn VM harness
# ---------------------------------------------------------------------------
CODE_BASE = 0x100000
STACK_BASE = 0x2000000
SCRATCH_BASE = 0x4000000
RET_SENTINEL = STACK_BASE + 0x90000


class Vm:
    def __init__(self):
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        binpath = build / "p384_selftest.bin"
        res = subprocess.run(
            ["nasm", "-f", "bin", "-I", ".", "tests/p384_selftest.asm",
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
        self.uc.mem_map(SCRATCH_BASE, 0x400000)
        self.uc.mem_write(CODE_BASE, self.bin)
        self.sp = STACK_BASE + 0x80000
        self.scratch = SCRATCH_BASE

    def call(self, name, *args):
        uc = self.uc
        regs = (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX)
        for i, r in enumerate(regs):
            uc.reg_write(r, args[i] if i < len(args) else 0)
        uc.reg_write(UC_X86_REG_RSP, self.sp - 8)
        uc.mem_write(self.sp - 8, struct.pack("<Q", RET_SENTINEL))
        try:
            uc.emu_start(self.syms[name], RET_SENTINEL, timeout=120_000_000)
        except UcError as e:
            raise AssertionError(f"{name}: unicorn error {e} at "
                                 f"rip={uc.reg_read(UC_X86_REG_RIP):#x}") from None
        rax = uc.reg_read(UC_X86_REG_RAX)
        assert uc.reg_read(UC_X86_REG_RSP) == self.sp, f"{name}: stack imbalance"
        return rax

    def buf(self, data, align=16):
        addr = (self.scratch + align - 1) & ~(align - 1)
        self.scratch = addr + len(data)
        assert self.scratch < SCRATCH_BASE + 0x400000, "scratch overflow"
        self.uc.mem_write(addr, data)
        return addr

    def rd(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))


def check(name, ok, msg=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" ({msg})" if msg and not ok else ""))
    if not ok:
        raise SystemExit(1)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_fe_add(vm):
    rng = random.Random(101)
    for i in range(40):
        a = rng.randrange(P)
        b = rng.randrange(P)
        pa = vm.buf(fe_bytes(to_mont(a)))
        pb = vm.buf(fe_bytes(to_mont(b)))
        po = vm.buf(b"\x00" * 48)
        vm.call("p384_fe_add", pa, pb, po)
        got = from_mont(int.from_bytes(vm.rd(po, 48), "little"))
        if got != (a + b) % P:
            check("p384_fe_add", False, f"i={i}")
            return
    check("p384_fe_add", True)


def test_fe_sub(vm):
    rng = random.Random(102)
    for i in range(40):
        a = rng.randrange(P)
        b = rng.randrange(P)
        pa = vm.buf(fe_bytes(to_mont(a)))
        pb = vm.buf(fe_bytes(to_mont(b)))
        po = vm.buf(b"\x00" * 48)
        vm.call("p384_fe_sub", pa, pb, po)
        got = from_mont(int.from_bytes(vm.rd(po, 48), "little"))
        if got != (a - b) % P:
            check("p384_fe_sub", False, f"i={i}")
            return
    check("p384_fe_sub", True)


def test_fe_mul(vm):
    rng = random.Random(103)
    for i in range(40):
        a = rng.randrange(P)
        b = rng.randrange(P)
        pa = vm.buf(fe_bytes(to_mont(a)))
        pb = vm.buf(fe_bytes(to_mont(b)))
        po = vm.buf(b"\x00" * 48)
        vm.call("p384_fe_mul", pa, pb, po)
        got = from_mont(int.from_bytes(vm.rd(po, 48), "little"))
        if got != (a * b) % P:
            check("p384_fe_mul", False, f"i={i}")
            return
    # edge cases
    for a, b in ((P - 1, P - 1), (0, 0), (1, P - 1), (P - 1, 1)):
        pa = vm.buf(fe_bytes(to_mont(a)))
        pb = vm.buf(fe_bytes(to_mont(b)))
        po = vm.buf(b"\x00" * 48)
        vm.call("p384_fe_mul", pa, pb, po)
        got = from_mont(int.from_bytes(vm.rd(po, 48), "little"))
        if got != (a * b) % P:
            check("p384_fe_mul edges", False, f"{a:#x}*{b:#x}")
            return
    check("p384_fe_mul", True)


def test_fe_inv(vm):
    rng = random.Random(104)
    for i in range(2):
        a = rng.randrange(1, P)
        pa = vm.buf(fe_bytes(to_mont(a)))
        po = vm.buf(b"\x00" * 48)
        vm.call("p384_fe_inv", pa, po)
        got = from_mont(int.from_bytes(vm.rd(po, 48), "little"))
        if got != pow(a, P - 2, P):
            check("p384_fe_inv", False, f"i={i}")
            return
    check("p384_fe_inv", True)


def test_fe_bytes(vm):
    rng = random.Random(105)
    a = rng.randrange(P)
    pa = vm.buf(fe_bytes(to_mont(a)))
    out = vm.buf(b"\x00" * 48)
    vm.call("p384_fe_tobytes", pa, out)
    ok1 = vm.rd(out, 48) == a.to_bytes(48, "big")
    inp = vm.buf(a.to_bytes(48, "big"))
    o2 = vm.buf(b"\x00" * 48)
    vm.call("p384_fe_frombytes", inp, o2)
    ok2 = from_mont(int.from_bytes(vm.rd(o2, 48), "little")) == a
    check("p384_fe_tobytes/frombytes", ok1 and ok2)


def pt_jac(x, y):
    return fe_bytes(to_mont(x)) + fe_bytes(to_mont(y)) + fe_bytes(to_mont(1))


def pt_affine(jb):
    X = int.from_bytes(jb[:48], "little")
    Y = int.from_bytes(jb[48:96], "little")
    Z = int.from_bytes(jb[96:144], "little")
    zi = pow(from_mont(Z), P - 2, P)
    zi2 = zi * zi % P
    zi3 = zi2 * zi % P
    return (from_mont(X) * zi2 % P, from_mont(Y) * zi3 % P)


def test_pt_double(vm):
    pj = vm.buf(pt_jac(GX, GY))
    out = vm.buf(b"\x00" * 144)
    vm.call("p384_pt_double", pj, out)
    got = pt_affine(vm.rd(out, 144))
    want = ec_add((GX, GY), (GX, GY))
    check("p384_pt_double (2G)", got == want)


def test_pt_add(vm):
    p2 = ec_add((GX, GY), (GX, GY))
    a = vm.buf(pt_jac(*p2))
    b = vm.buf(pt_jac(GX, GY))
    out = vm.buf(b"\x00" * 144)
    vm.call("p384_pt_add", a, b, out)
    got = pt_affine(vm.rd(out, 144))
    want = ec_add(p2, (GX, GY))
    ok1 = got == want
    # P1 == P2 -> doubling
    vm.call("p384_pt_add", b, b, out)
    got2 = pt_affine(vm.rd(out, 144))
    ok2 = got2 == p2
    check("p384_pt_add", ok1 and ok2)


def test_keygen(vm):
    rng = random.Random(107)
    for k in (1, 2, 3, 5, 7, 0x1234567890ABCDEF):
        priv = vm.buf(k.to_bytes(48, "big"))
        pub = vm.buf(b"\x00" * 96)
        vm.call("p384_keygen", priv, pub)
        got = vm.rd(pub, 96)
        exp = ec_mul(k, (GX, GY))
        want = exp[0].to_bytes(48, "big") + exp[1].to_bytes(48, "big")
        if got != want:
            check(f"p384_keygen({k})", False)
            return
    # random 384-bit scalar
    k = rng.randrange(2, N)
    priv = vm.buf(k.to_bytes(48, "big"))
    pub = vm.buf(b"\x00" * 96)
    vm.call("p384_keygen", priv, pub)
    got = vm.rd(pub, 96)
    exp = ec_mul(k, (GX, GY))
    want = exp[0].to_bytes(48, "big") + exp[1].to_bytes(48, "big")
    check("p384_keygen (random 384-bit)", got == want)


def test_ecdh(vm):
    rng = random.Random(108)
    a = rng.randrange(2, N)
    b = rng.randrange(2, N)
    pa = vm.buf(a.to_bytes(48, "big"))
    pub_a = vm.buf(b"\x00" * 96)
    vm.call("p384_keygen", pa, pub_a)
    A = vm.rd(pub_a, 96)
    pb = vm.buf(b.to_bytes(48, "big"))
    pub_b = vm.buf(b"\x00" * 96)
    vm.call("p384_keygen", pb, pub_b)
    B = vm.rd(pub_b, 96)

    out1 = vm.buf(b"\x00" * 48)
    vm.call("p384_ecdh", pa, vm.buf(b"\x04" + B), out1)
    s1 = vm.rd(out1, 48)
    out2 = vm.buf(b"\x00" * 48)
    vm.call("p384_ecdh", pb, vm.buf(b"\x04" + A), out2)
    s2 = vm.rd(out2, 48)

    want = ec_mul(a * b % N, (GX, GY))[0].to_bytes(48, "big")
    check("p384_ecdh (a*B == b*A == ab*G)", s1 == s2 == want)


def test_against_cryptography(vm):
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        print("SKIP cryptography cross-check (module unavailable)")
        return
    rng = random.Random(109)
    k = rng.randrange(2, N)
    priv = vm.buf(k.to_bytes(48, "big"))
    pub = vm.buf(b"\x00" * 96)
    vm.call("p384_keygen", priv, pub)
    got = vm.rd(pub, 96)
    pk = ec.derive_private_key(k, ec.SECP384R1()).public_key().public_numbers()
    want = pk.x.to_bytes(48, "big") + pk.y.to_bytes(48, "big")
    check("p384_keygen vs cryptography", got == want)


def main():
    vm = Vm()
    test_fe_add(vm)
    test_fe_sub(vm)
    test_fe_mul(vm)
    test_fe_inv(vm)
    test_fe_bytes(vm)
    test_pt_double(vm)
    test_pt_add(vm)
    test_keygen(vm)
    test_ecdh(vm)
    test_against_cryptography(vm)
    print("\nall P-384 ECDH checks passed")


if __name__ == "__main__":
    main()
