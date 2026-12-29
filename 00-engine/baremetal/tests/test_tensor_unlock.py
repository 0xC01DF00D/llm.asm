#!/usr/bin/env python3
"""Synthetic checks for the GA10x/AD10x tensor-core unlock.

Assembles ga10x_unlock_payload.inc standalone with NASM for both chip
variants and compares the emitted V67 "signature" images byte-for-byte
against an independent Python reference built from the documented word/slot
tables. Also verifies that the GspFwWprMeta signature fields the transaction
swaps (R610_WPR.signature_dma/.signature_size) sit at the byte offsets
72/80 the SEC2 Booter reads.

Pure host-side checks: no GPU, no firmware inputs, only nasm + python3.
"""
import pathlib
import struct
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

SIZE = 0xfa00
FILL = 0x0000019c

# Fixed chain words per chip (image offset -> dword). These are the ROP
# frame/gadget words; the (value,address) slot pairs below carry the
# privileged PLM writes, with the last write repeated to fill six slots.
GA102_WORDS = {
    0x1100: 0x00000007,   # chain entry dispatch
    0xF93C: 0x00006140,   # frame 0 canary pointer
    0xF950: 0x00001110,   # write 1 return (write gadget entry)
    0xF954: 0x00006140,
    0xF968: 0x00001110,
    0xF96C: 0x00006140,
    0xF980: 0x00001110,
    0xF984: 0x00006140,
    0xF998: 0x00001110,
    0xF99C: 0x00006140,
    0xF9B0: 0x00001110,
    0xF9B4: 0x00006140,
    0xF9C8: 0x00001110,
    0xF9CC: 0x00006140,   # frame 6 canary pointer (unused by cleanup)
    0xF9D8: 0x00000003,   # frame 6 r0 = 3
    0xF9E0: 0x0000576B,   # frame 6 return -> SE/CSB handshake
    0xF9E4: 0x000084C8,   # cleanup: r10 = r0
    0xF9F0: 0x00000D52,   # cleanup: final pass
    0xF9F4: 0x000081EE,   # HS clean exit
}
GA102_WRITES = [
    (0x001FA7CC, 0xFFFFF0FF),  # WPR2_CFG_PLM
    (0x00823804, 0xFFFFFFFF),  # FEAT_OVR_PLM
]

AD102_WORDS = {
    0x1100: 0x00000007,
    0xF93C: 0x00005F50,
    0xF950: 0x0000257E,
    0xF954: 0x00005F50,
    0xF968: 0x0000257E,
    0xF96C: 0x00005F50,
    0xF980: 0x0000257E,
    0xF984: 0x00005F50,
    0xF998: 0x0000257E,
    0xF99C: 0x00005F50,
    0xF9B0: 0x0000257E,
    0xF9B4: 0x00005F50,
    0xF9C8: 0x0000257E,
    0xF9CC: 0x00005F50,
    0xF9D8: 0x67B00001,   # completion marker for MAILBOX0
    0xF9E0: 0x00007A02,   # frame 6 return -> marker gadget
    0xF9EC: 0x000031B5,   # marker publish
    0xF9F0: 0x0000771E,   # HS clean exit
}
AD102_WRITES = [
    (0x001FA7CC, 0xFFFFF0FF),  # WPR2_CFG_PLM
    (0x009A0148, 0xFFFFFFFF),  # FBPA_PLM (optional in silicon)
    (0x001FA7C4, 0xFFFFFFFF),  # WPR_PLM
    (0x00823804, 0xFFFFFFFF),  # FEAT_OVR_PLM
]

SLOTS = [
    (0xF944, 0xF948),
    (0xF95C, 0xF960),
    (0xF974, 0xF978),
    (0xF98C, 0xF990),
    (0xF9A4, 0xF9A8),
    (0xF9BC, 0xF9C0),
]

PAYLOAD_PROBE = """\
bits 64
org 0
%include "drivers/nvidia_ga10x/ga10x_unlock_payload.inc"
"""

STRUCT_PROBE = """\
bits 64
org 0
%include "drivers/nvidia_ga10x/r610_structs.inc"
dd R610_WPR.signature_dma
dd R610_WPR.signature_size
"""


def build_reference(words, writes):
    assert 0 < len(writes) <= len(SLOTS)
    img = bytearray(struct.pack("<I", FILL) * (SIZE // 4))
    for off, val in words.items():
        img[off:off + 4] = struct.pack("<I", val)
    batch = list(writes) + [writes[-1]] * (len(SLOTS) - len(writes))
    for (voff, aoff), (addr, value) in zip(SLOTS, batch):
        img[voff:voff + 4] = struct.pack("<I", value)
        img[aoff:aoff + 4] = struct.pack("<I", addr)
    return bytes(img)


def nasm_bin(text, name, defines=()):
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    src = build / f"test_tensor_unlock_{name}.asm"
    out = build / f"test_tensor_unlock_{name}.bin"
    src.write_text(text)
    cmd = ["nasm", "-f", "bin", "-I", ".", *defines, str(src), "-o", str(out)]
    res = subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True, text=True)
    if res.stderr:
        print(res.stderr, file=sys.stderr)
    return out.read_bytes()


def check_layout(words, writes, label):
    all_offsets = list(words) + [o for pair in SLOTS for o in pair]
    for off in all_offsets:
        assert off % 4 == 0, f"{label}: offset {off:#x} not dword aligned"
        assert off < SIZE, f"{label}: offset {off:#x} outside image"
    slot_set = {o for pair in SLOTS for o in pair}
    overlap = slot_set & set(words)
    assert not overlap, f"{label}: slots collide with fixed words at {[hex(o) for o in overlap]}"
    # Every write the chain performs must target the documented PLM set.
    for addr, _ in writes:
        assert addr in (0x001FA7CC, 0x009A0148, 0x001FA7C4, 0x00823804), \
            f"{label}: unexpected PLM target {addr:#x}"


def main():
    failures = 0

    for label, words, writes, defines in (
        ("GA102", GA102_WORDS, GA102_WRITES, ()),
        ("AD102", AD102_WORDS, AD102_WRITES, ("-DGPU_TARGET_AD10X",)),
    ):
        check_layout(words, writes, label)
        expected = build_reference(words, writes)
        emitted = nasm_bin(PAYLOAD_PROBE, f"payload_{label}", defines)
        if len(emitted) != SIZE:
            print(f"FAIL {label}: emitted {len(emitted)} bytes, expected {SIZE}")
            failures += 1
        elif emitted != expected:
            diff = next(i for i in range(SIZE) if emitted[i] != expected[i])
            print(f"FAIL {label}: image differs at offset {diff:#x} "
                  f"(nasm {emitted[diff:diff+4].hex()} vs ref {expected[diff:diff+4].hex()})")
            failures += 1
        else:
            print(f"PASS {label}: V67 payload image matches reference ({SIZE} bytes)")

    # The Booter reads the swapped signature pointer/size from GspFwWprMeta
    # offsets 72/80; the transaction writes them via R610_WPR fields.
    struct_probe = nasm_bin(STRUCT_PROBE, "wpr_struct")
    got = struct.unpack_from("<II", struct_probe, 0)
    if got == (72, 80):
        print("PASS R610_WPR.signature_dma/.signature_size at offsets 72/80")
    else:
        print(f"FAIL WPR meta offsets: got {got}, expected (72, 80)")
        failures += 1

    if failures:
        print(f"{failures} failure(s)")
        return 1
    print("all tensor-unlock synthetic checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
