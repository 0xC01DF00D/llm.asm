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



def _capnp_text(seg, pidx):
    """Read a capnp Text field at pointer word index pidx."""
    w = struct.unpack_from("<Q", seg, pidx * 8)[0]
    if w == 0:
        return ""
    if (w & 3) != 1:
        return ""
    off = ((w >> 2) & 0x3FFFFFFF)
    if off & 0x20000000:
        off -= 0x40000000
    cnt = w >> 35
    start = (pidx + 1 + off) * 8
    return seg[start:start + max(cnt - 1, 0)].decode("utf-8", "replace")


def parse_connect_request(buf):
    """Parse the ConnectRequest capnp message from data-stream bytes.

    Returns (dest, metadata_dict, body_offset).
    """
    assert buf[:6] == b"\x0a\x36\xcd\x12\xa1\x3e", "bad preamble"
    msg = buf[8:]
    nseg = struct.unpack_from("<I", msg, 0)[0] + 1
    sizes = [struct.unpack_from("<I", msg, 4 + 4 * i)[0] for i in range(nseg)]
    hdr = (4 + 4 * nseg + 7) & ~7
    seg = msg[hdr:hdr + 8 * sizes[0]]
    total = 8 + hdr + 8 * sum(sizes)

    def word(i):
        return struct.unpack_from("<Q", seg, i * 8)[0]

    w0 = word(0)
    assert (w0 & 3) == 0, "root is not a struct"
    so = (w0 >> 2) & 0x3FFFFFFF
    s = 1 + so
    ds = (w0 >> 32) & 0xFFFF
    dest = _capnp_text(seg, s + ds)
    md = {}
    w = word(s + ds + 1)
    if w and (w & 3) == 1:
        off = (w >> 2) & 0x3FFFFFFF
        tagi = s + ds + 2 + off
        tag = word(tagi)
        cnt = (tag >> 2) & 0x3FFFFFFF
        eds = (tag >> 32) & 0xFFFF
        eps = (tag >> 48) & 0xFFFF
        base = tagi + 1
        for i in range(cnt):
            e = base + i * (eds + eps)
            md[_capnp_text(seg, e + eds)] = _capnp_text(seg, e + eds + 1)
    return dest, md, total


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
        self.q2 = T.table(vm, "quic_off2", 12)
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
        self.O_DATA_FIN_TX = self.q2[11]
        origin = os.environ.get("ORIGIN", "10.0.0.203:47832")
        self.origin_host, _, port = origin.partition(":")
        self.origin_port = int(port or "80")
        self.databuf = vm.scratch
        vm.scratch += 0x1000
        self.ctbuf = vm.scratch
        vm.scratch += 0x100
        self.respbuf = vm.scratch
        vm.scratch += 0x200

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
                total = vm.call("quic_connect_request_size", self.quic_ctx)
                if total > 0:
                    raw = vm.rd(self.quic_ctx + self.O_DATA_RX, dl)
                    dest, md, _ = parse_connect_request(raw[:total])
                    clen = int(md.get("HttpHeader:Content-Length", "0") or 0)
                    if dl >= total + clen:
                        sid = struct.unpack(
                            "<Q", vm.rd(self.quic_ctx + self.O_DATA_STREAM_ID,
                                        8))[0]
                        print(f"  [conn {self.idx} stream {sid}] "
                              f"{md.get('HttpMethod', 'GET')} {dest} "
                              f"({clen}B body)")
                        self.proxy_request(dest, md,
                                           raw[total:total + clen])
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

    def proxy_request(self, dest, md, body):
        """Forward the tunneled HTTP request to the origin and reply."""
        import http.client
        from urllib.parse import urlsplit
        u = urlsplit(dest)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        method = md.get("HttpMethod", "GET")
        headers = {}
        for k, v in md.items():
            if k.startswith("HttpHeader:"):
                name = k[len("HttpHeader:"):]
                if name.lower() in ("host", "connection", "content-length",
                                    "transfer-encoding", "accept-encoding"):
                    continue
                headers[name] = v
        # optional connector-side API-key gate (env API_KEY)
        expected = os.environ.get("API_KEY")
        if expected:
            auth = md.get("HttpHeader:Authorization", "")
            xkey = md.get("HttpHeader:X-Api-Key", "")
            ok = auth in ("Bearer " + expected, expected) or xkey == expected
            if not ok:
                print(f"    [conn {self.idx}] 401 (no/invalid API key)")
                self.send_response(401, "application/json",
                                   b'{"error":"Invalid API key"}')
                return
        headers["Accept-Encoding"] = "identity"
        try:
            conn = http.client.HTTPConnection(self.origin_host,
                                              self.origin_port, timeout=180)
            conn.request(method, path, body=body or None, headers=headers)
            r = conn.getresponse()
            rbody = r.read()
            ctype = r.getheader("Content-Type") or "application/octet-stream"
            status = r.status
            conn.close()
        except Exception as e:
            rbody = str(e).encode()
            ctype = "text/plain"
            status = 502
        print(f"    [conn {self.idx}] origin -> {status} {ctype} "
              f"({len(rbody)}B)")
        self.send_response(status, ctype, rbody)

    def send_response(self, status, ctype, body):
        """Send the ConnectResponse, then the body chunks with FIN."""
        vm = self.vm
        ctb = ctype.encode()[:47]
        vm.uc.mem_write(self.ctbuf, ctb)
        n = vm.call("quic_build_connect_response_meta", self.respbuf, status,
                    self.ctbuf, len(ctb), len(body))
        if n <= 0:
            return
        sid = struct.unpack(
            "<Q", vm.rd(self.quic_ctx + self.O_DATA_STREAM_ID, 8))[0]
        fin = 1 if len(body) == 0 else 0
        vm.uc.mem_write(self.quic_ctx + self.O_DATA_FIN_TX,
                        struct.pack("<I", fin))
        pn = vm.call("quic_build_1rtt", self.quic_ctx, self.out, 2048,
                     self.respbuf, n, sid)
        if pn <= 0:
            return
        self.send(vm.rd(self.out, pn))
        off = 0
        CH = 1000
        while off < len(body):
            chunk = body[off:off + CH]
            last = off + len(chunk) >= len(body)
            vm.uc.mem_write(self.quic_ctx + self.O_DATA_FIN_TX,
                            struct.pack("<I", 1 if last else 0))
            vm.uc.mem_write(self.databuf, chunk)
            n = vm.call("quic_build_1rtt", self.quic_ctx, self.out, 2048,
                        self.databuf, len(chunk), sid)
            if n <= 0:
                break
            self.send(vm.rd(self.out, n))
            off += len(chunk)
        vm.uc.mem_write(self.quic_ctx + self.O_DATA_REPLIED,
                        struct.pack("<I", 1))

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
