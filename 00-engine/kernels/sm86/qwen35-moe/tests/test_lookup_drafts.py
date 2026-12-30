"""Differential test for the prompt-lookup drafting helper (mtp_lookup.inc).

Build + run (Linux x86-64):
    nasm -Werror -f elf64 -I. -o build/lookup.o tests/test_lookup_drafts.asm
    ld -static -nostdlib -o build/lookup build/lookup.o
    python3 tests/test_lookup_drafts.py build/lookup
"""
import random
import struct
import subprocess
import sys

MTP_K = 3
LOOK_L = 4
LOOK_W = 4096


def reference(hist, p):
    """Same rule as mtp_lookup_drafts: most recent earlier occurrence of the
    last LOOK_L tokens ending at p, within LOOK_W positions."""
    if p < LOOK_L + 1:
        return []
    floor = max(0, p - LOOK_W)
    i = p - 1
    while i >= LOOK_L - 1 and i >= floor:
        if hist[i - LOOK_L + 1:i + 1] == hist[p - LOOK_L + 1:p + 1]:
            n = min(MTP_K, p - i)
            if n == 0:
                break
            return hist[i + 1:i + 1 + n]
        i -= 1
    return []


def run(binary, hist, p):
    data = struct.pack("<I", p) + struct.pack("<%dI" % (p + 1), *hist[:p + 1])
    out = subprocess.run([binary], input=data, stdout=subprocess.PIPE, check=True,
                         timeout=10).stdout
    n, = struct.unpack_from("<I", out, 0)
    return list(struct.unpack_from("<%dI" % n, out, 4))


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "build/lookup"
    rng = random.Random(1234)
    cases = 0
    for trial in range(200):
        n = rng.randint(0, 80)
        alphabet = rng.choice([2, 3, 8, 64])
        hist = [rng.randrange(alphabet) for _ in range(n)]
        # sometimes plant an exact repeat of the tail earlier
        if n > 12 and rng.random() < 0.5:
            i = rng.randrange(2, n - 8)
            hist[i:i + 8] = hist[-8:]
        p = n - 1 if n else 0
        if n == 0:
            hist = [0]
            p = 0
        got = run(binary, hist, p)
        want = reference(hist, p)
        assert got == want, (hist, p, got, want)
        cases += 1
    # long-window boundary: a match just inside and just outside LOOK_W
    for dist in (LOOK_W - 2, LOOK_W, LOOK_W + 2):
        hist = [rng.randrange(4) for _ in range(dist + 8)]
        hist[-6:] = hist[2:8]
        want = reference(hist, len(hist) - 1)
        got = run(binary, hist, len(hist) - 1)
        assert got == want, (dist, got, want)
        cases += 1
    print(f"lookup_drafts: {cases} cases match the reference")


if __name__ == "__main__":
    main()
