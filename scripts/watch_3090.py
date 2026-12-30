#!/usr/bin/env python3
"""Live monitor for the bare-metal Qwen4 engine on the 3090 (through the tunnel).

Polls GET /debug (JSON state snapshot) and GET /log (tail of the TUI/chat text
log) with the per-boot Bearer token, prints them, and appends /debug snapshots
to a JSONL file for later analysis.

    python3 scripts/watch_3090.py --token 0123...cdef
    python3 scripts/watch_3090.py --url https://asmtest.phurtivus.com \
        --token "$LLM_TOKEN" --interval 2 --out run.jsonl

/debug: model, arch, kv_mode (2 = int8 KV), pos, max_seq, layers, experts,
hdim, nhead, nkv, gqa, attn (last attention kernel family), kv_mb, wts_mb,
tps, peak_tps, gen, turns, inf, mtp, lookup, rounds, acc, logseq, tun[4].
/log:   text/plain tail (<= 32 KiB) of the log; logseq is its monotonic
        character count, so the script prints only what is new.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

DEFAULT_URL = "https://asmtest.phurtivus.com"


def fetch(url, token, path, timeout=10.0):
    req = urllib.request.Request(url.rstrip("/") + path,
                                 headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--token", required=True, help="per-boot Bearer token (32 hex)")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--out", default="", help="append /debug JSON lines here")
    ap.add_argument("--log-out", default="", help="append the /log text stream here")
    ap.add_argument("--no-debug", action="store_true", help="do not poll /debug")
    ap.add_argument("--no-log", action="store_true", help="do not poll /log")
    ap.add_argument("--quiet", action="store_true", help="only write --out / log text")
    a = ap.parse_args()

    out = open(a.out, "a", buffering=1) if a.out else None
    log_out = open(a.log_out, "a", buffering=1) if a.log_out else None

    def emit_log(text):
        if log_out:
            log_out.write(text)
        if not a.quiet:
            print(text, end="", flush=True)
    last_seq = None
    last_dbg = None
    while True:
        try:
            seq = None
            if not a.no_debug:
                dbg = json.loads(fetch(a.url, a.token, "/debug"))
                seq = dbg.get("logseq")
                if out:
                    dbg["_t"] = time.time()
                    out.write(json.dumps(dbg, sort_keys=True) + "\n")
                    out.flush()
                if not a.quiet and dbg != last_dbg:
                    print(" ".join("%s=%s" % (k, dbg[k]) for k in (
                        "kv_mode", "attn", "pos", "max_seq", "tps", "peak_tps",
                        "gen", "turns", "inf", "mtp", "lookup", "rounds", "acc",
                        "tun", "kv_mb", "wts_mb") if k in dbg), flush=True)
                last_dbg = dbg
            if not a.no_log:
                body = fetch(a.url, a.token, "/log").decode("utf-8", "replace")
                if seq is None:
                    seq = len(body)
                if last_seq is None:
                    emit_log(body[-4096:])
                else:
                    delta = seq - last_seq
                    if delta > 0:
                        if delta > len(body):
                            emit_log("\n[watch] log gap: %d chars (kept tail %d)\n"
                                     % (delta, len(body)))
                            emit_log(body)
                        else:
                            emit_log(body[-delta:])
                last_seq = seq
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as e:
            print("[watch] %s" % e, file=sys.stderr, flush=True)
        time.sleep(a.interval)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
