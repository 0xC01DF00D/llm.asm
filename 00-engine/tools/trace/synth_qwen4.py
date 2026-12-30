#!/usr/bin/env python3
"""Write a header-only synthetic Qwen4 GGUF from a real one (first N layers).

Keeps the real metadata (tokenizer, qwen4exp.*) and the tensor names/shapes/types
of the first N blocks plus the global tensors, with zero (sparse) data, so a GPU
engine linked against trace_nvrm.asm launches the same kernels as for the real
file without the model or a GPU.

usage: synth_qwen4.py REAL.gguf OUT.gguf [--layers N]
"""
import argparse
import struct

SCALAR = {0: ("<B", 1), 1: ("<b", 1), 2: ("<H", 2), 3: ("<h", 2), 4: ("<I", 4),
          5: ("<i", 4), 6: ("<f", 4), 7: ("<?", 1), 10: ("<Q", 8), 11: ("<q", 8),
          12: ("<d", 8)}
# array element type -> (size, kind)
ARR = {0: (1, "B"), 1: (1, "b"), 2: (2, "H"), 3: (2, "h"), 4: (4, "I"), 5: (4, "i"),
       6: (4, "f"), 7: (1, "?"), 8: (None, "str"), 10: (8, "Q"), 11: (8, "q"), 12: (8, "d")}


def r_str(f):
    n, = struct.unpack("<Q", f.read(8))
    return f.read(n)


def w_str(b):
    return struct.pack("<Q", len(b)) + b


def parse_meta(f, nk):
    """Return list of (key bytes, type, value, raw bytes) for each kv entry."""
    out = []
    for _ in range(nk):
        start = f.tell()
        k = r_str(f)
        t, = struct.unpack("<I", f.read(4))
        if t == 8:
            v = r_str(f)
        elif t == 9:
            et, n = struct.unpack("<IQ", f.read(12))
            size, kind = ARR[et]
            if kind == "str":
                v = [r_str(f) for _ in range(n)]
            else:
                v = list(struct.unpack("<%d%s" % (n, kind), f.read(size * n)))
        else:
            fmt, sz = SCALAR[t]
            v = struct.unpack(fmt, f.read(sz))[0]
        end = f.tell()
        f.seek(start)
        raw = f.read(end - start)
        out.append((k, t, v, raw))
    return out


def enc_scalar(t, v):
    return struct.pack("<I", t) + struct.pack(SCALAR[t][0], v)


def enc_array(elem_type, values):
    size, kind = ARR[elem_type]
    body = struct.pack("<%d%s" % (len(values), kind), *values)
    return struct.pack("<IIQ", 9, elem_type, len(values)) + body


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("real")
    ap.add_argument("out")
    ap.add_argument("--layers", type=int, default=8)
    a = ap.parse_args()

    with open(a.real, "rb") as f:
        magic, ver, nt, nk = struct.unpack("<IIQQ", f.read(24))
        assert magic == 0x46554747 and ver == 3, (hex(magic), ver)
        meta = parse_meta(f, nk)
        tensors = []
        for _ in range(nt):
            name = r_str(f).decode()
            nd, = struct.unpack("<I", f.read(4))
            dims = struct.unpack("<%dQ" % nd, f.read(8 * nd))
            ty, off = struct.unpack("<IQ", f.read(12))
            tensors.append([name, dims, ty, off])
        data_start = f.tell()
    # align to general.alignment (32 default)
    align = 32
    for k, t, v, _ in meta:
        if k == b"general.alignment":
            align = int(v)
    data_start = (data_start + align - 1) // align * align

    # tensor data sizes from the next tensor's offset (tensors are laid out in order)
    by_off = sorted(range(len(tensors)), key=lambda i: tensors[i][3])
    sizes = {}
    with open(a.real, "rb") as f:
        f.seek(0, 2)
        total = f.tell()
    for n, idx in enumerate(by_off):
        off = tensors[idx][3]
        end = tensors[by_off[n + 1]][3] if n + 1 < len(by_off) else total - data_start
        sizes[tensors[idx][0]] = end - off

    N = a.layers

    def keep(name):
        if not name.startswith("blk."):
            return True
        i = int(name.split(".")[1])
        return i < N

    kept = [t for t in tensors if keep(t[0])]
    # re-lay the kept tensors at align boundaries from offset 0
    new_tensors = []
    off = 0
    for name, dims, ty, _ in kept:
        sz = sizes[name]
        new_tensors.append((name, dims, ty, off))
        off = (off + sz + align - 1) // align * align
    data_bytes = off

    # metadata patch: block count, per-layer arrays truncated, no nextn layer
    patch = {}
    for k, t, v, _ in meta:
        if k == b"qwen4exp.block_count":
            patch[k] = enc_scalar(t, N)
        elif k == b"qwen4exp.nextn_predict_layers":
            patch[k] = enc_scalar(t, 0)
        elif k == b"qwen4exp.attention.recurrent_layers":
            patch[k] = enc_array(7, list(v[:N]))
        elif k == b"qwen4exp.attention.compress_ratios":
            patch[k] = enc_array(4, list(v[:N]))
        elif k == b"split.count":
            patch[k] = enc_scalar(t, 1)
        elif k == b"split.no":
            patch[k] = enc_scalar(t, 0)
        elif k == b"split.tensors.count":
            patch[k] = enc_scalar(t, len(kept))

    head = bytearray(b"GGUF" + struct.pack("<IQQ", 3, len(new_tensors), len(meta)))
    for k, t, v, raw in meta:
        if k in patch:
            head += w_str(k) + patch[k]
        else:
            head += raw
    for name, dims, ty, offset in new_tensors:
        head += w_str(name.encode()) + struct.pack("<I", len(dims))
        head += struct.pack("<%dQ" % len(dims), *dims)
        head += struct.pack("<IQ", ty, offset)
    head += bytes((-len(head)) % align)
    with open(a.out, "wb") as f:
        f.write(head)
        f.truncate(len(head) + data_bytes)
    print("%s: %s first %d layers, %d/%d tensors, %d header bytes, %d data bytes (zero, sparse)"
          % (a.out, a.real, N, len(kept), len(tensors), len(head), data_bytes))


if __name__ == "__main__":
    main()
