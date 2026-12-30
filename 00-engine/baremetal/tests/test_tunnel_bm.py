#!/usr/bin/env python3
"""Bare-metal tunnel glue (net/tunnel_bm.inc) state machine test.

Drives tunnel_bm_poll / tunnel_bm_udp_rx under Unicorn against the real
Cloudflare edge: 4 connections do Initial -> Retry -> TLS 1.3 -> register ->
serving.  With TUNNEL_TEST_HTTP=1 a public request is made and the stub
http_try_handle's canned JSON reply is proxied back through the tunnel.
"""
import os
import pathlib
import socket
import struct
import subprocess
import sys
import time

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UcError
from unicorn.x86_const import (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                               UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9,
                               UC_X86_REG_RSP, UC_X86_REG_RAX)

ROOT = pathlib.Path(__file__).resolve().parents[1]
CODE_BASE = 0x100000
STACK_BASE = 0x2000000
SCRATCH_BASE = 0x4000000
RET_SENTINEL = STACK_BASE + 0x90000
SYM_MAGIC = 0x5359544142435250
SYM_NAMES = ["tunnel_bm_poll", "tunnel_bm_udp_rx", "tbm_state", "tbm_ready",
             "tbm_busy", "tbm_cap_on", "tbm_quic", "tbm_tls", "tbm_opts",
             "txq_w", "txq_buf", "fake_ms", "tbm_req", "tbm_reqlen",
             "tbm_cap_len", "tbm_resp", "probe_req_len"]
TARGET = os.environ.get("TUNNEL_TEST_HOST", "198.41.192.47")
PORT = int(os.environ.get("TUNNEL_TEST_PORT", "7844"))


class Vm:
    def __init__(self):
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        binpath = build / "tunnel_bm_probe.bin"
        res = subprocess.run(
            ["nasm", "-f", "bin", "-I", ".", "tests/tunnel_bm_probe.asm",
             "-o", str(binpath), "-w-zeroing"],
            cwd=ROOT, check=True, capture_output=True, text=True)
        self.bin = binpath.read_bytes()
        tab = self.bin[-(len(SYM_NAMES) + 1) * 8:]
        (magic,) = struct.unpack_from("<Q", tab, 0)
        assert magic == SYM_MAGIC, "bad symbol table magic"
        self.syms = {}
        for i, name in enumerate(SYM_NAMES):
            (off,) = struct.unpack_from("<Q", tab, 8 + i * 8)
            self.syms[name] = CODE_BASE + off
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.uc.mem_map(CODE_BASE, 0x400000)
        self.uc.mem_map(STACK_BASE, 0x800000)
        self.uc.mem_map(SCRATCH_BASE, 0x1000000)
        self.uc.mem_write(CODE_BASE, self.bin)
        self.sp = STACK_BASE + 0x100000
        self.scratch = SCRATCH_BASE

    def call(self, name, *args):
        uc = self.uc
        regs = (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
                UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9)
        for i, r in enumerate(regs):
            uc.reg_write(r, args[i] if i < len(args) else 0)
        uc.reg_write(UC_X86_REG_RSP, self.sp - 8)
        uc.mem_write(self.sp - 8, struct.pack("<Q", RET_SENTINEL))
        try:
            uc.emu_start(self.syms[name], RET_SENTINEL,
                         timeout=600_000_000)
        except UcError as e:
            raise AssertionError(f"{name}: unicorn error {e} at "
                                 f"rip={uc.reg_read(0x98):#x}") from None
        return uc.reg_read(UC_X86_REG_RAX)

    def buf(self, data, align=16):
        addr = (self.scratch + align - 1) & ~(align - 1)
        self.scratch = addr + len(data) + 16
        assert self.scratch < SCRATCH_BASE + 0x1000000, "scratch overflow"
        self.uc.mem_write(addr, data)
        return addr

    def rd(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))


def main():
    vm = Vm()
    S = vm.syms
    nconn = 4
    socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
             for _ in range(nconn)]
    for s in socks:
        s.setblocking(False)
    target = (TARGET, PORT)

    txq_r = 0

    def send_tx():
        nonlocal txq_r
        w = struct.unpack("<Q", vm.rd(S["txq_w"], 8))[0]
        n = 0
        while txq_r < w:
            slot = txq_r & 15
            base = S["txq_buf"] + slot * 2064
            idx = struct.unpack("<Q", vm.rd(base, 8))[0]
            ln = struct.unpack("<Q", vm.rd(base + 8, 8))[0]
            if ln:
                pkt = vm.rd(base + 16, ln)
                socks[idx].sendto(pkt, target)
                n += 1
            txq_r += 1
        return n

    def states():
        return list(vm.rd(S["tbm_state"], nconn))

    t0 = time.time()
    ms = 0
    sent = 0
    got = 0
    while time.time() - t0 < 30:
        ms += 50
        vm.uc.mem_write(S["fake_ms"], struct.pack("<Q", ms))
        vm.call("tunnel_bm_poll")
        sent += 1 if send_tx() else 0
        for i, s in enumerate(socks):
            try:
                d, _ = s.recvfrom(4096)
            except BlockingIOError:
                continue
            got += 1
            addr = vm.buf(d)
            vm.call("tunnel_bm_udp_rx", 0, 0, addr, len(d), i)
            send_tx()
        st = states()
        if all(x == 6 for x in st):
            break
    st = states()
    print(f"states after {time.time()-t0:.1f}s: {st} "
          f"(tx={sent} rx={got})")
    assert st == [6, 6, 6, 6], f"not serving: {st}"
    print("PASS all 4 bare-metal tunnel connections serving")

    if os.environ.get("TUNNEL_TEST_HTTP") == "1":
        import threading
        import urllib.request
        url = os.environ.get("TUNNEL_TEST_URL", "https://asmtest.phurtivus.com/")
        result = {}

        def requester():
            time.sleep(1.0)
            body = (b'{"model":"x","messages":[{"role":"user",'
                    b'"content":"hi"}],"max_tokens":4}')
            deadline = time.time() + 25
            while time.time() < deadline:
                try:
                    req = urllib.request.Request(
                        url, data=body, method="POST", headers={
                            "User-Agent": "curl/8.7.1",
                            "Authorization": "Bearer test-key",
                            "Content-Type": "application/json",
                        })
                    with urllib.request.urlopen(req, timeout=10) as r:
                        result["status"] = r.status
                        result["body"] = r.read()
                        return
                except Exception as e:
                    result["error"] = repr(e)
                    time.sleep(1.5)

        th = threading.Thread(target=requester, daemon=True)
        th.start()
        t1 = time.time()
        while th.is_alive() and time.time() - t1 < 30:
            ms += 50
            vm.uc.mem_write(S["fake_ms"], struct.pack("<Q", ms))
            vm.call("tunnel_bm_poll")
            send_tx()
            for i, s in enumerate(socks):
                try:
                    d, _ = s.recvfrom(4096)
                except BlockingIOError:
                    continue
                addr = vm.buf(d)
                vm.call("tunnel_bm_udp_rx", 0, 0, addr, len(d), i)
                send_tx()
        th.join(timeout=2)
        print("http result:", result.get("status"), result.get("body"),
              result.get("error"))
        reqlen = struct.unpack("<I", vm.rd(S["probe_req_len"], 4))[0]
        req = vm.rd(S["tbm_req"], min(struct.unpack("<I", vm.rd(S["tbm_reqlen"], 4))[0], 400))
        print("synthesised request (%d bytes):" % reqlen)
        print(req.decode("latin1"))
        assert result.get("status") == 200, result
        assert result.get("body") == b'{"ok":true}', result
        print("PASS tunneled HTTP request proxied through http_try_handle stub")

    for s in socks:
        s.close()
    print("all tunnel_bm checks passed")


if __name__ == "__main__":
    main()
