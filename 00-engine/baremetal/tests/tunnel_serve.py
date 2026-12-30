#!/usr/bin/env python3
"""Phase-4 Cloudflare tunnel connector: register and serve requests.

Runs the NASM QUIC v1 + TLS 1.3 + P-384 stack under Unicorn, registers the
tunnel with the Cloudflare edge (token from $TUNNEL_TOKEN), then loops:
  - acknowledges edge packets (ACK frames)
  - sends PING keepalives every second
  - on an edge-initiated data stream, parses the ConnectRequest (preamble
    0A 36 CD 12 A1 3E "01" + capnp) and replies with the NASM-built
    ConnectResponse (HTTP 200, text/plain) + body.

Usage: TUNNEL_TOKEN='<token>' python3 tests/tunnel_serve.py [seconds]
"""
import base64
import json
import os
import pathlib
import socket
import struct
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_tunnel as T

SYM_NAMES = T.SYM_NAMES


class Conn:
    def __init__(self, token, vm=None, conn_index=0):
        T.SYM_NAMES = SYM_NAMES
        self.vm = vm or T.Vm()
        self.idx = conn_index
        vm = self.vm
        uc = vm.uc
        self.quic_off = T.table(vm, "quic_off", 22)
        self.tls_off = T.table(vm, "tls13_off", 24)
        self.O_QSTATE = self.quic_off[0]
        self.O_SRX_LEN = self.quic_off[19]
        self.O_SRX = self.O_SRX_LEN - 16384
        self.O_TXOFF = self.O_SRX_LEN + 8
        self.O_TSTATE = self.tls_off[0]
        # stream state offsets from the NASM quic_off2 table
        self.q2 = T.table(vm, "quic_off2", 11)
        self.O_ACK_PENDING = self.q2[0]
        self.O_DATA_RX = self.q2[1]
        self.O_DATA_RX_LEN = self.q2[2]
        self.O_DATA_STREAM_ID = self.q2[3]
        self.O_DATA_REPLIED = self.q2[4]
        self.O_DATA_TX_OFFSET = self.q2[5]
        self.O_ED_RX = self.q2[6]
        self.O_ED_RX_LEN = self.q2[7]
        self.O_ED_STREAM_ID = self.q2[8]
        self.O_ED_PARSED = self.q2[9]
        self.O_ED_TX_OFFSET = self.q2[10]

        rnd = vm.buf(os.urandom(56))
        sni = vm.buf(b"quic.cftunnel.com")
        alpn = vm.buf(b"argotunnel")
        self.tls_ctx = vm.scratch
        vm.scratch += 0x20000
        uc.mem_write(self.tls_ctx, b"\x00" * 0x20000)
        self.quic_ctx = vm.scratch
        vm.scratch += 0x40000
        uc.mem_write(self.quic_ctx, b"\x00" * 0x40000)
        opts = vm.buf(struct.pack("<QQQQQQQQ", rnd, sni, 17, alpn, 10, 0,
                                  self.tls_ctx, 1))
        assert vm.call("quic_init", self.quic_ctx, opts) == 1
        self.rxbuf = vm.scratch
        vm.scratch += 0x10000
        self.out = vm.scratch
        vm.scratch += 0x2000
        self.tok = vm.buf(token.encode())
        self.creds = vm.buf(b"\x00" * 296)
        rc = vm.call("tunnel_token_parse", self.tok, len(token), self.creds)
        assert rc == 1, "token parse failed"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(3.0)
        self.target = (T.TARGET, T.PORT)

    def qstate(self):
        return struct.unpack("<I", self.vm.rd(self.quic_ctx + self.O_QSTATE, 4))[0]

    def tstate(self):
        return struct.unpack("<I", self.vm.rd(self.tls_ctx + self.O_TSTATE, 4))[0]

    def data_len(self):
        return struct.unpack("<Q",
                             self.vm.rd(self.quic_ctx + self.O_DATA_RX_LEN, 8))[0]

    def send(self, data):
        self.sock.sendto(data, self.target)

    def handshake(self):
        vm = self.vm
        n = vm.call("quic_build_initial", self.quic_ctx, self.out, 2048)
        self.send(vm.rd(self.out, n))
        d, _ = self.sock.recvfrom(4096)
        vm.uc.mem_write(self.rxbuf, d)
        rc = vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))
        assert rc == 2, f"expected Retry, got rc={rc}"
        n = vm.call("quic_build_initial", self.quic_ctx, self.out, 2048)
        self.send(vm.rd(self.out, n))
        for _ in range(10):
            try:
                d, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                break
            vm.uc.mem_write(self.rxbuf, d)
            vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))
            if self.tstate() == 3:
                break
        assert self.tstate() == 3, "TLS handshake incomplete"
        fin = vm.scratch
        vm.scratch += 0x1000
        fn = vm.call("tls13_build_fin_crypto", self.tls_ctx, fin, 256)
        vm.call("quic_append_crypto_tx", self.quic_ctx, fin, fn)
        hs = vm.scratch
        vm.scratch += 0x1000
        hn = vm.call("quic_build_handshake", self.quic_ctx, hs, 2048)
        self.send(vm.rd(hs, hn))
        for _ in range(6):
            try:
                d, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                break
            vm.uc.mem_write(self.rxbuf, d)
            vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))
            if self.qstate() == 3:
                break
        assert self.qstate() == 3, "QUIC handshake incomplete"

    def register(self, conn_index=0):
        vm = self.vm
        seg = b"".join(struct.pack("<Q", w) for w in [
            0x0001000100000000, 0x0000000000000008,
            0x0001000100000000, 0, 0])
        boot = struct.pack("<II", 0, 5) + seg
        bb = vm.buf(boot)
        n = vm.call("quic_build_1rtt", self.quic_ctx, self.out, 2048,
                    bb, len(boot), 0)
        self.send(vm.rd(self.out, n))
        for _ in range(8):
            try:
                d, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                break
            vm.uc.mem_write(self.rxbuf, d)
            vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))
            if struct.unpack("<Q", vm.rd(self.quic_ctx + self.O_SRX_LEN, 8))[0] >= 96:
                break
        callbuf = vm.scratch
        vm.scratch += 0x1000
        cn = vm.call("quic_capnp_register_call", callbuf, self.creds, conn_index)
        cb = vm.buf(vm.rd(callbuf, cn))
        n = vm.call("quic_build_1rtt", self.quic_ctx, self.out, 2048,
                    cb, cn, 0)
        self.send(vm.rd(self.out, n))
        for _ in range(8):
            try:
                d, _ = self.sock.recvfrom(4096)
            except socket.timeout:
                break
            vm.uc.mem_write(self.rxbuf, d)
            vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))
            if struct.unpack("<Q", vm.rd(self.quic_ctx + self.O_SRX_LEN, 8))[0] > 96:
                break
        resp = vm.rd(self.quic_ctx + self.O_SRX,
                     struct.unpack("<Q",
                                   vm.rd(self.quic_ctx + self.O_SRX_LEN, 8))[0])
        return resp

    def drain(self):
        """Read every datagram currently queued on this connection."""
        vm = self.vm
        while True:
            try:
                d, _ = self.sock.recvfrom(4096)
            except (BlockingIOError, InterruptedError, OSError):
                break
            vm.uc.mem_write(self.rxbuf, d)
            vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))

    def service(self):
        """Answer an edge data-stream request, edge RPC calls, and ACK."""
        vm = self.vm
        dl = self.data_len()
        if dl > 0:
            replied = struct.unpack(
                "<I", vm.rd(self.quic_ctx + self.O_DATA_REPLIED, 4))[0]
            if not replied:
                sid = struct.unpack(
                    "<Q", vm.rd(self.quic_ctx + self.O_DATA_STREAM_ID, 8))[0]
                raw = vm.rd(self.quic_ctx + self.O_DATA_RX, dl)
                print(f"  [conn {self.idx} stream {sid}] request {dl}B")
                try:
                    dec = raw[8:]
                    nseg = struct.unpack_from("<I", dec, 0)[0] + 1
                    sizes = [struct.unpack_from("<I", dec, 4 + 4*i)[0]
                             for i in range(nseg)]
                    print(f"    capnp {nseg} segs, sizes={sizes}")
                    import re
                    m = re.findall(rb'[ -~]{4,}', dec)
                    for s in m[:8]:
                        print(f"    text: {s.decode('utf-8','replace')}")
                except Exception as e:
                    print("    (parse:", e, ")")
                n = vm.call("quic_service_data_stream", self.quic_ctx,
                            self.out, 2048)
                if n > 0:
                    self.send(vm.rd(self.out, n))
                    print(f"    -> replied ({n}B packet)")
        # answer capnp RPC calls on the edge-opened RPC stream
        en = vm.call("quic_service_edge_rpc", self.quic_ctx, self.out, 2048)
        if en > 0:
            self.send(vm.rd(self.out, en))
            print(f"    [conn {self.idx}] -> edge RPC reply ({en}B packet)")
        # ACK pending packets
        ack = struct.unpack("<I", vm.rd(self.quic_ctx + self.O_ACK_PENDING, 4))[0]
        if ack:
            n = vm.call("quic_build_1rtt", self.quic_ctx, self.out, 2048,
                        0, 0, 0)
            if n > 0:
                self.send(vm.rd(self.out, n))

    def ping(self):
        """Keepalive PING (also flushes nothing else when idle)."""
        vm = self.vm
        n = vm.call("quic_build_1rtt", self.quic_ctx, self.out, 2048, 0, 0, 0)
        if n > 0:
            self.send(vm.rd(self.out, n))

    def serve_loop(self, seconds=60):
        t0 = time.time()
        last_ping = 0.0
        self.sock.settimeout(0.2)
        while time.time() - t0 < seconds:
            try:
                d, _ = self.sock.recvfrom(4096)
                vm = self.vm
                vm.uc.mem_write(self.rxbuf, d)
                vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))
            except socket.timeout:
                pass
            self.service()
            now = time.time()
            if now - last_ping > 1.0:
                self.ping()
                last_ping = now
        self.unregister()

    def unregister(self):
        """Graceful shutdown: RegistrationServer.unregisterConnection."""
        vm = self.vm
        buf = vm.scratch
        vm.scratch += 0x1000
        n = vm.call("quic_capnp_unregister_call", buf, 2)
        data = vm.buf(vm.rd(buf, n))
        pn = vm.call("quic_build_1rtt", self.quic_ctx, self.out, 2048,
                     data, n, 0)
        if pn > 0:
            self.send(vm.rd(self.out, pn))
            self.sock.settimeout(2.0)
            try:
                d, _ = self.sock.recvfrom(4096)
                vm.uc.mem_write(self.rxbuf, d)
                vm.call("quic_process_packet", self.quic_ctx, self.rxbuf, len(d))
                print("  unregistered (edge replied)")
            except Exception:
                print("  unregistered (no reply)")


def serve_multi(conns, seconds=60):
    """Serve N QUIC connections concurrently (cloudflared default: 4)."""
    import select
    for c in conns:
        c.sock.setblocking(False)
    t0 = time.time()
    last_ping = 0.0
    while time.time() - t0 < seconds:
        try:
            r, _, _ = select.select([c.sock for c in conns], [], [], 0.05)
        except OSError:
            r = []
        rs = set(r)
        for c in conns:
            if c.sock in rs:
                c.drain()
        for c in conns:
            c.service()
        now = time.time()
        if now - last_ping > 1.0:
            for c in conns:
                c.ping()
            last_ping = now
    for c in conns:
        c.unregister()


def main():
    tok = os.environ.get("TUNNEL_TOKEN")
    if not tok:
        print("set TUNNEL_TOKEN", file=sys.stderr)
        sys.exit(1)
    secs = 60
    nconn = 4
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--conns":
            nconn = int(args[i + 1])
            i += 2
        else:
            secs = int(args[i])
            i += 1
    vm = T.Vm()
    conns = []
    for i in range(nconn):
        c = Conn(tok, vm=vm, conn_index=i)
        print(f"[conn {i}] handshaking...")
        c.handshake()
        print(f"[conn {i}] registering...")
        resp = c.register(conn_index=i)
        print(f"[conn {i}] register response {len(resp)}B")
        if b"Failed" in resp or b"error" in resp.lower():
            print(f"[conn {i}] registration error:", resp[-120:])
        conns.append(c)
    print(f"registered {len(conns)} connections; serving for {secs} s ...")
    if len(conns) == 1:
        conns[0].serve_loop(secs)
    else:
        serve_multi(conns, secs)
    print("done")


if __name__ == "__main__":
    main()
