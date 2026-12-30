#!/usr/bin/env python3
"""Cloudflare tunnel token parsing tests (net/tunnel_token.inc).

Token = base64(JSON {"a": accountTag, "s": base64(secret), "t": uuid, "e": endpoint}).
Checks base64 decoding, JSON string extraction, UUID parsing and the full
tunnel_token_parse entry point against Python's base64/json oracles.
"""
import base64
import json
import os
import pathlib
import struct
import subprocess
import sys

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RCX,
                               UC_X86_REG_RDI, UC_X86_REG_RDX,
                               UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP,
                               UC_X86_REG_RSI)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYM_MAGIC = 0x5359544142435250
SYM_NAMES = ["tunnel_b64_decode", "tunnel_token_parse", "tunnel_json_str",
             "tunnel_uuid_parse"]
CODE_BASE = 0x100000
STACK_BASE = 0x2000000
SCRATCH_BASE = 0x4000000
RET_SENTINEL = STACK_BASE + 0x90000

ACCT_LEN_OFF = 64
SECRET_OFF = 72
SECRET_LEN_OFF = 136
TID_OFF = 144
EP_OFF = 160
EP_LEN_OFF = 288


class Vm:
    def __init__(self):
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        binpath = build / "token_probe.bin"
        subprocess.run(["nasm", "-f", "bin", "-I", ".", "tests/token_probe.asm",
                        "-o", str(binpath)], cwd=ROOT, check=True,
                       capture_output=True, text=True)
        self.bin = binpath.read_bytes()
        tab = self.bin[-(len(SYM_NAMES) + 1) * 8:]
        assert struct.unpack_from("<Q", tab, 0)[0] == SYM_MAGIC
        self.syms = {n: CODE_BASE + struct.unpack_from("<Q", tab, 8 + i * 8)[0]
                     for i, n in enumerate(SYM_NAMES)}
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.uc.mem_map(CODE_BASE, 0x200000)
        self.uc.mem_map(STACK_BASE, 0x400000)
        self.uc.mem_map(SCRATCH_BASE, 0x200000)
        self.uc.mem_write(CODE_BASE, self.bin)
        self.sp = STACK_BASE + 0x100000
        self.scratch = SCRATCH_BASE

    def call(self, name, *args):
        uc = self.uc
        for i, r in enumerate((UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                               UC_X86_REG_RCX, UC_X86_REG_R8)):
            uc.reg_write(r, args[i] if i < len(args) else 0)
        uc.reg_write(UC_X86_REG_RSP, self.sp - 8)
        uc.mem_write(self.sp - 8, struct.pack("<Q", RET_SENTINEL))
        uc.emu_start(self.syms[name], RET_SENTINEL, timeout=60_000_000)
        return uc.reg_read(UC_X86_REG_RAX)

    def buf(self, data):
        addr = (self.scratch + 15) & ~15
        self.scratch = addr + len(data)
        self.uc.mem_write(addr, data)
        return addr

    def rd(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        raise SystemExit(1)


def main():
    vm = Vm()
    # ---- base64 ----
    ok = True
    for t in [b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar",
              b"Hello, World!", bytes(range(32)), os.urandom(48)]:
        enc = base64.b64encode(t)
        inp = vm.buf(enc)
        out = vm.buf(b"\x00" * 128)
        n = vm.call("tunnel_b64_decode", inp, len(enc), out, 128)
        if (vm.rd(out, n) if n else b"") != t:
            ok = False
            break
    check("tunnel_b64_decode", ok)

    # ---- JSON string extraction ----
    js = b'{"a": "acct-1", "s": "AAAA", "t": "uuid"}'
    inp = vm.buf(js)
    out = vm.buf(b"\x00" * 64)
    n = vm.call("tunnel_json_str", inp, len(js), ord('a'), out, 64)
    check("tunnel_json_str", n == 6 and vm.rd(out, 6) == b"acct-1")

    # ---- UUID ----
    u = b"11111111-2222-3333-4444-555555555555"
    inp = vm.buf(u)
    out = vm.buf(b"\x00" * 16)
    rc = vm.call("tunnel_uuid_parse", inp, 36, out)
    check("tunnel_uuid_parse", rc == 1 and vm.rd(out, 16) ==
          bytes.fromhex("11111111222233334444555555555555"))

    # ---- full token ----
    acct = "1234567890abcdef1234567890abcdef"
    secret = bytes(range(32))
    tid = "11111111-2222-3333-4444-555555555555"
    endpoint = "region1.v2.argotunnel.com"
    tok_obj = {"a": acct, "s": base64.b64encode(secret).decode(),
               "t": tid, "e": endpoint}
    token = base64.b64encode(json.dumps(tok_obj).encode()).decode()
    tin = vm.buf(token.encode())
    creds = vm.buf(b"\x00" * 296)
    rc = vm.call("tunnel_token_parse", tin, len(token), creds)
    c = vm.rd(creds, 296)
    a_len = struct.unpack_from("<Q", c, ACCT_LEN_OFF)[0]
    e_len = struct.unpack_from("<Q", c, EP_LEN_OFF)[0]
    ok = (rc == 1 and c[0:a_len].decode() == acct and
          c[SECRET_OFF:SECRET_OFF + len(secret)] == secret and
          c[TID_OFF:TID_OFF + 16] == bytes.fromhex(tid.replace("-", "")) and
          c[EP_OFF:EP_OFF + e_len].decode() == endpoint)
    check("tunnel_token_parse", ok)

    # ---- token without endpoint (e is optional) ----
    tok2 = {"a": acct, "s": base64.b64encode(secret).decode(), "t": tid}
    token2 = base64.b64encode(json.dumps(tok2).encode()).decode()
    tin2 = vm.buf(token2.encode())
    creds2 = vm.buf(b"\x00" * 296)
    rc = vm.call("tunnel_token_parse", tin2, len(token2), creds2)
    check("tunnel_token_parse (no endpoint)", rc == 1)

    print("\nall tunnel token checks passed")


if __name__ == "__main__":
    main()
