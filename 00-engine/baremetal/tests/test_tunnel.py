#!/usr/bin/env python3
"""Phase-4 Cloudflare tunnel (argotunnel) end-to-end test.

Drives the NASM QUIC v1 + TLS 1.3 + P-384 stack under a Unicorn x86-64 VM
against the Cloudflare tunnel edge (default 198.41.192.47:7844):

  1. QUIC Initial with a secp384r1 key share -> Retry -> retry Initial
  2. TLS 1.3 handshake -> DONE, QUIC ESTABLISHED (1-RTT keys)
  3. capnp RPC bootstrap on client stream 0 -> senderHosted capability
  4. RegistrationServer.registerConnection call (dummy credentials)

The edge answers the registration with a ConnectionError ("Failed to get
tunnel") because the credentials are fake - reaching that response proves
the wire protocol (QUIC + TLS + capnp RPC) is correct.
"""
import os
import pathlib
import socket
import struct
import subprocess
import sys

from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RCX,
                               UC_X86_REG_RDI, UC_X86_REG_RDX,
                               UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP,
                               UC_X86_REG_RSI)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYM_MAGIC = 0x5359544142435250
SYM_NAMES = ["quic_init", "quic_build_initial", "quic_process_packet",
             "quic_build_handshake", "quic_build_1rtt",
             "quic_capnp_register_call", "quic_append_crypto_tx",
             "tls13_build_fin_crypto", "quic_off", "tls13_off",
             "p384_keygen", "p384_ecdh", "tunnel_token_parse",
             "tunnel_b64_decode", "quic_build_connect_response",
             "quic_service_data_stream", "quic_service_edge_rpc",
             "quic_off2", "quic_capnp_unregister_call",
             "quic_connect_request_size", "quic_build_connect_response_meta"]

CODE_BASE = 0x100000
STACK_BASE = 0x2000000
SCRATCH_BASE = 0x4000000
RET_SENTINEL = STACK_BASE + 0x90000
TARGET = os.environ.get("TUNNEL_TEST_HOST", "198.41.192.47")
PORT = int(os.environ.get("TUNNEL_TEST_PORT", "7844"))


class Vm:
    def __init__(self):
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        binpath = build / "tunnel_probe.bin"
        res = subprocess.run(
            ["nasm", "-f", "bin", "-I", ".", "tests/tunnel_probe.asm",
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
        self.uc.mem_map(CODE_BASE, 0x400000)
        self.uc.mem_map(STACK_BASE, 0x800000)
        self.uc.mem_map(SCRATCH_BASE, 0x3000000)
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
            uc.emu_start(self.syms[name], RET_SENTINEL, timeout=300_000_000)
        except UcError as e:
            raise AssertionError(f"{name}: unicorn error {e} at "
                                 f"rip={uc.reg_read(0x98):#x}") from None
        return uc.reg_read(UC_X86_REG_RAX)

    def buf(self, data, align=16):
        addr = (self.scratch + align - 1) & ~(align - 1)
        self.scratch = addr + len(data)
        assert self.scratch < SCRATCH_BASE + 0x3000000, "scratch overflow"
        self.uc.mem_write(addr, data)
        return addr

    def rd(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        raise SystemExit(1)


def table(vm, sym, count):
    base = vm.syms[sym] - CODE_BASE
    return [struct.unpack_from("<I", vm.bin, base + 4 * i)[0]
            for i in range(count)]


def main():
    vm = Vm()
    uc = vm.uc
    quic_off = table(vm, "quic_off", 22)
    tls_off = table(vm, "tls13_off", 24)
    O_QSTATE = quic_off[0]
    O_SRX_LEN = quic_off[19]
    O_SRX = O_SRX_LEN - 16384
    O_TXOFF = O_SRX_LEN + 8
    O_TSTATE = tls_off[0]

    def qstate():
        return struct.unpack("<I", vm.rd(quic_ctx + O_QSTATE, 4))[0]

    def tstate():
        return struct.unpack("<I", vm.rd(tls_ctx + O_TSTATE, 4))[0]

    def srx_len():
        return struct.unpack("<Q", vm.rd(quic_ctx + O_SRX_LEN, 8))[0]

    # ---- setup ----
    rnd = vm.buf(os.urandom(56))
    sni = vm.buf(b"quic.cftunnel.com")
    alpn = vm.buf(b"argotunnel")
    tls_ctx = vm.scratch
    vm.scratch += 0x20000
    uc.mem_write(tls_ctx, b"\x00" * 0x20000)
    quic_ctx = vm.scratch
    vm.scratch += 0x40000
    uc.mem_write(quic_ctx, b"\x00" * 0x40000)
    # QUIC_OPTS: random, sni, sni_len, alpn, alpn_len, pin, tls_ctx, group=1
    opts = vm.buf(struct.pack("<QQQQQQQQ", rnd, sni, 17, alpn, 10, 0,
                              tls_ctx, 1))
    rc = vm.call("quic_init", quic_ctx, opts)
    check("quic_init (P-384, argotunnel)", rc == 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5.0)
    target = (TARGET, PORT)
    rxbuf = vm.scratch
    vm.scratch += 0x10000

    def recv_and_process(n=8, stop=None):
        for _ in range(n):
            try:
                d, _ = sock.recvfrom(4096)
            except socket.timeout:
                return False
            uc.mem_write(rxbuf, d)
            vm.call("quic_process_packet", quic_ctx, rxbuf, len(d))
            if stop and stop():
                return True
        return False

    # ---- Initial -> Retry ----
    out = vm.scratch
    vm.scratch += 0x2000
    n = vm.call("quic_build_initial", quic_ctx, out, 2048)
    check("build Initial (secp384r1 key share)", 1200 <= n <= 1400, f"{n}B")
    sock.sendto(vm.rd(out, n), target)
    d, _ = sock.recvfrom(4096)
    ptype = (d[0] >> 4) & 3
    check("edge sent Retry", d[0] & 0x80 and ptype == 3, f"{len(d)}B")
    uc.mem_write(rxbuf, d)
    rc = vm.call("quic_process_packet", quic_ctx, rxbuf, len(d))
    check("process Retry", rc == 2, f"rc={rc}")

    # ---- retry Initial -> handshake ----
    n = vm.call("quic_build_initial", quic_ctx, out, 2048)
    check("build retry Initial", 1200 <= n <= 1400, f"{n}B")
    sock.sendto(vm.rd(out, n), target)
    ok = recv_and_process(n=8, stop=lambda: tstate() == 3)
    check("TLS handshake complete (DONE)", tstate() == 3, f"tls_state={tstate()}")

    # ---- client Finished ----
    fin = vm.scratch
    vm.scratch += 0x1000
    fmsg = vm.scratch
    vm.scratch += 0x400
    fn = vm.call("tls13_build_fin_crypto", tls_ctx, fin, 256)
    vm.call("quic_append_crypto_tx", quic_ctx, fin, fn)
    hs = vm.scratch
    vm.scratch += 0x1000
    hn = vm.call("quic_build_handshake", quic_ctx, hs, 2048)
    sock.sendto(vm.rd(hs, hn), target)
    recv_and_process(n=4)
    check("QUIC handshake complete (ESTABLISHED)", qstate() == 3,
          f"quic_state={qstate()}")

    # ---- capnp bootstrap ----
    seg = b"".join(struct.pack("<Q", w) for w in [
        0x0001000100000000, 0x0000000000000008, 0x0001000100000000, 0, 0])
    boot = struct.pack("<II", 0, 5) + seg
    bbuf = vm.buf(boot)
    n = vm.call("quic_build_1rtt", quic_ctx, out, 2048, bbuf, len(boot), 0)
    sock.sendto(vm.rd(out, n), target)
    recv_and_process(n=8, stop=lambda: srx_len() >= 96)
    check("capnp bootstrap response (capability)", srx_len() >= 96,
          f"stream_rx={srx_len()}B")

    # ---- registerConnection (dummy credentials) ----
    # TUNNEL_CREDS layout: acct[64] acct_len@64 secret[64] secret_len@136
    #                      tid[16]@144 ep[128]@160 ep_len@288
    acct_b = b"faketag1234567890abcdef"
    sec_b = bytes(range(32))
    tid_b = bytes(range(0x11, 0x21))
    creds = bytearray(296)
    creds[0:len(acct_b)] = acct_b
    struct.pack_into("<Q", creds, 64, len(acct_b))
    creds[72:72 + len(sec_b)] = sec_b
    struct.pack_into("<Q", creds, 136, len(sec_b))
    creds[144:160] = tid_b
    creds_addr = vm.buf(bytes(creds))
    callbuf = vm.scratch
    vm.scratch += 0x1000
    cn = vm.call("quic_capnp_register_call", callbuf, creds_addr, 0)
    check("build registerConnection Call", cn > 200, f"{cn}B")
    cbuf = vm.buf(vm.rd(callbuf, cn))
    n = vm.call("quic_build_1rtt", quic_ctx, out, 2048, cbuf, cn, 0)
    sock.sendto(vm.rd(out, n), target)
    recv_and_process(n=8, stop=lambda: srx_len() > 96)
    resp = vm.rd(quic_ctx + O_SRX, srx_len())
    check("edge answered registerConnection", b"Failed to get tunnel" in resp,
          f"stream_rx={srx_len()}B")
    sock.close()

    # ---- edge-opened capnp RPC stream (offline, oracle bytes) ----
    # The edge opens an RPC stream (signature 52 BB 82 5C DB 65) after
    # registration and sends Bootstrap(q0) + Call(q1) pipelined:
    # ConfigurationManager.updateConfiguration (interface 0xb48edfbdaa25db04,
    # method 0).  The connector must answer with capnp Returns.
    ED_RPC = bytes.fromhex(
        "52bb825cdb650000000005000000000000000100010008000000000000000000000001000100000000000000000000000000000000000000000026000000000000000100010002000000000000000000000003000300010000000000000004db25aabddf8eb400000000000000000800000001000100180000000000020000000000000000000000000001000000000000000100010000000000000000000100000007000000000000000100000004000000010001005500000007000000010000000000000001000000b20400007b22696e6772657373223a5b7b22686f73746e616d65223a2261736d746573742e7068757274697675732e636f6d222c202273657276696365223a22687474703a2f2f3132372e302e302e313a38303830227d2c207b2273657276696365223a22687474705f7374617475733a343034227d5d2c2022776172702d726f7574696e67223a7b22656e61626c6564223a66616c73657d7d00000000000001000100")
    BOOT_RET = bytes.fromhex(
        "000000000b00000000000000010001000300000000000000000000000200010000000000000000000000000000000000000000000000020003000000000000000100000017000000040000000100010001000000000000000000000000000000")
    CFG_RET = bytes.fromhex(
        "000000000b00000000000000010001000300000000000000000000000200010001000000000000000000000000000000000000000000020004000000010001000900000007000000010000000000000000000000000000000000000001000100")
    q2 = table(vm, "quic_off2", 12)
    ctx2 = vm.scratch
    vm.scratch += 0x40000
    uc.mem_write(ctx2, b"\x00" * 0x40000)
    rc = vm.call("quic_init", ctx2, opts)
    check("quic_init (second ctx for RPC test)", rc == 1)
    uc.mem_write(ctx2 + q2[6], ED_RPC)                    # ed_rx
    uc.mem_write(ctx2 + q2[7], struct.pack("<Q", len(ED_RPC)))  # ed_rx_len
    uc.mem_write(ctx2 + q2[8], struct.pack("<Q", 1))      # ed_stream_id
    uc.mem_write(ctx2 + q2[9], struct.pack("<Q", 6))      # ed_parsed
    out2 = vm.scratch
    vm.scratch += 0x2000
    n = vm.call("quic_service_edge_rpc", ctx2, out2, 2048)
    check("edge RPC reply packet built", n > 0, f"{n}B")
    rep = vm.rd(ctx2 + q2[10] + 8, 192)                   # rpc_tx
    check("bootstrap Return matches oracle", rep[:96] == BOOT_RET)
    check("updateConfiguration Return matches oracle", rep[96:192] == CFG_RET)
    parsed = struct.unpack("<Q", vm.rd(ctx2 + q2[9], 8))[0]
    check("edge RPC stream fully consumed", parsed == len(ED_RPC), f"{parsed}")

    print("\nall tunnel checks passed")


if __name__ == "__main__":
    main()
