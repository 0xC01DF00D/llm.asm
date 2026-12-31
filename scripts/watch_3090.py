#!/usr/bin/env python3
"""Live monitor + validator for the bare-metal Qwen4 engine on the 3090.

Polls GET /debug (JSON state snapshot) and GET /log (tail of the TUI/chat text
log) with the per-boot Bearer token, prints one line per state change, appends
/debug snapshots to a JSONL file, and streams new /log text to a file.

    # one-shot verification (exit 0 = all checks pass)
    python3 scripts/watch_3090.py --token 0123...cdef --once

    # live session: watch /debug + /log over the tunnel
    python3 scripts/watch_3090.py --url https://asmtest.phurtivus.com \
        --token "$LLM_TOKEN" --interval 2 --out run-debug.jsonl \
        --log-out run-console.log --summary

    # quick check without the tunnel, straight at the LAN address
    python3 scripts/watch_3090.py --url http://192.168.1.204:8080 --token "$LLM_TOKEN" --once

/debug fields (see 00-engine/baremetal/net/http_openai.inc):
  model, arch, kv_mode (0 fp32, 1 fp16, 2 int8), pos, max_seq, layers, experts,
  hdim, nhead, nkv, gqa (log2 heads/kv-head group), attn (last attention kernel
  family 1..11), kv_mb, wts_mb, tps, peak_tps, gen, turns, inf, mtp, lookup,
  rounds, acc, logseq, net (0/1), net_stage, net_id, net_xid, tun[4].
/log: text/plain tail (<= 32 KiB) of the chat console log; logseq is its
  monotonic character count, so only new text is appended.

Exit codes (--once): 0 all checks pass, 1 a check failed, 2 HTTP/parse error.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

DEFAULT_URL = "https://asmtest.phurtivus.com"

# host_graph.asm ATTM_* attention kernel families
ATTN = {
    0: "none",
    1: "qsa_1w",
    2: "qsa_gqa8",
    3: "qsa_sparse_1w",
    4: "qsa_sp_sgqa8",
    5: "flash256",
    6: "simt_prefill",
    7: "attn_gate_128",
    8: "attn_gate_256",
    9: "stripes",
    10: "dec_gqa8",
    11: "dec_gqa8_sparse",
}

# net_diag stage codes from hal/net_ops.inc / drivers/net_rtl8125/rtl8125.inc
NET_STAGE = {
    0: "not attempted",
    1: "no PCI match",
    2: "BAR aperture unmapped",
    3: "driver init failed",
    10: "up",
    31: "unsupported XID",
    32: "bad MAC",
}

KV_MODE = {0: "fp32", 1: "fp16", 2: "int8"}


def fetch(url, token, path, timeout=10.0):
    req = urllib.request.Request(url.rstrip("/") + path,
                                 headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fmt_pci(net_id):
    """net_id is (device << 16) | vendor, e.g. 0x812510ec -> 10ec:8125."""
    if not isinstance(net_id, int):
        return str(net_id)
    return "%04x:%04x" % (net_id & 0xffff, (net_id >> 16) & 0xffff)


def decode(dbg):
    """Human-readable forms of the numeric /debug fields."""
    out = {}
    if "attn" in dbg:
        out["attn_name"] = ATTN.get(dbg["attn"], "unknown(%s)" % dbg["attn"])
    if "kv_mode" in dbg:
        out["kv_name"] = KV_MODE.get(dbg["kv_mode"], "unknown(%s)" % dbg["kv_mode"])
    if "net_stage" in dbg:
        out["net_stage_name"] = NET_STAGE.get(dbg["net_stage"],
                                              "code %s" % dbg["net_stage"])
    if "net_id" in dbg:
        out["net_pci"] = fmt_pci(dbg["net_id"])
    if "net_xid" in dbg:
        out["net_xid_hex"] = "0x%x" % dbg["net_xid"]
    if dbg.get("rounds"):
        out["accept_pct"] = round(100.0 * dbg.get("acc", 0) / dbg["rounds"], 1)
    return out


def checks(dbg, expect_kv_mode=None, expect_max_seq=65536, expect_mtp=0):
    """Verification matrix for the Qwen4-35B-A3B strata image.

    Returns a list of (ok, label, detail). Hard failures are expectations set
    by the image build flags; the NIC and throughput items are informational
    only when the serial/display diagnosis is the goal (pass --allow-net-down
    to demote them).
    """
    res = []

    def eq(key, want, label=None):
        got = dbg.get(key)
        res.append((got == want, label or key, "got %r, want %r" % (got, want)))

    eq("arch", "qwen4exp")
    if expect_kv_mode is not None:
        eq("kv_mode", expect_kv_mode,
           "kv_mode (%s KV)" % KV_MODE.get(expect_kv_mode, expect_kv_mode))
    eq("max_seq", expect_max_seq)
    eq("lookup", 1, "lookup (prompt-lookup drafts)")
    eq("mtp", expect_mtp, "mtp (MTP ready)")
    eq("layers", 41)
    eq("hdim", 256)
    eq("nhead", 16)
    eq("nkv", 2)
    eq("experts", 256)
    eq("net", 1, "net (NIC up)")
    st = dbg.get("net_stage")
    res.append((st == 10, "net_stage", "%s (%s)" % (st, NET_STAGE.get(st, "code"))))
    return res


def print_snapshot(dbg, expect_kv_mode=None, expect_max_seq=65536, expect_mtp=0):
    d = decode(dbg)
    print(json.dumps(dbg, indent=2, sort_keys=True))
    print("decoded: net=%s stage=%s pci=%s xid=%s attn=%s kv=%s" % (
        dbg.get("net"), d.get("net_stage_name", "-"), d.get("net_pci", "-"),
        d.get("net_xid_hex", "-"), d.get("attn_name", "-"), d.get("kv_name", "-")))
    for ok, label, detail in checks(dbg, expect_kv_mode, expect_max_seq, expect_mtp):
        print("%s %s: %s" % ("PASS" if ok else "FAIL", label, detail))


def summary(snaps):
    if not snaps:
        print("[watch] no snapshots collected", file=sys.stderr)
        return
    tps = [s.get("tps", 0) for s in snaps]
    pos = [s.get("pos", 0) for s in snaps]
    last = snaps[-1]
    attns = sorted({ATTN.get(s.get("attn"), s.get("attn")) for s in snaps})
    print("[summary] snapshots=%d max_pos=%d peak_tps=%s tps_min/max=%.1f/%.1f "
          "gen=%s attn_seen=%s rounds=%s acc=%s net=%s stage=%s" % (
              len(snaps), max(pos), last.get("peak_tps", "-"),
              min(tps), max(tps), last.get("gen", "-"),
              ",".join(str(a) for a in attns),
              last.get("rounds", "-"), last.get("acc", "-"),
              last.get("net", "-"),
              NET_STAGE.get(last.get("net_stage"), last.get("net_stage"))))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--token", default=os.environ.get("LLM_TOKEN", ""),
                    help="per-boot Bearer token (32 hex); default $LLM_TOKEN")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--out", default="", help="append /debug JSON lines here")
    ap.add_argument("--log-out", default="", help="append the /log text stream here")
    ap.add_argument("--no-debug", action="store_true", help="do not poll /debug")
    ap.add_argument("--no-log", action="store_true", help="do not poll /log")
    ap.add_argument("--no-checks", action="store_true", help="--once: skip checks")
    ap.add_argument("--quiet", action="store_true", help="only write --out / log text")
    ap.add_argument("--once", action="store_true",
                    help="fetch one /debug snapshot, print JSON + checks, exit")
    ap.add_argument("--log-tail", type=int, default=4096,
                    help="chars of /log printed on the first poll (default 4096)")
    ap.add_argument("--summary", action="store_true",
                    help="print a summary of collected snapshots on exit")
    ap.add_argument("--expect-kv-mode", type=int, default=None,
                    help="expected /debug kv_mode (1 fp16, 2 int8); default: report only")
    ap.add_argument("--expect-max-seq", type=int, default=65536)
    ap.add_argument("--expect-mtp", type=int, default=0,
                    help="expected /debug mtp flag (0 for the UD-IQ4_XS non-GSQ image, "
                         "1 for a -DGSQ_MMQ -DMTP_K image)")
    a = ap.parse_args()
    if not a.token:
        ap.error("--token (or $LLM_TOKEN) is required")

    if a.once:
        try:
            dbg = json.loads(fetch(a.url, a.token, "/debug"))
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as e:
            print("[watch] %s" % e, file=sys.stderr)
            return 2
        if a.no_checks:
            print(json.dumps(dbg, indent=2, sort_keys=True))
            return 0
        res = checks(dbg, a.expect_kv_mode, a.expect_max_seq, a.expect_mtp)
        print_snapshot(dbg, a.expect_kv_mode, a.expect_max_seq, a.expect_mtp)
        bad = [r for r in res if not r[0]]
        if not a.no_log and not a.quiet and a.log_tail > 0:
            try:
                body = fetch(a.url, a.token, "/log").decode("utf-8", "replace")
                print("--- /log (last %d chars) ---" % a.log_tail)
                print(body[-a.log_tail:], end="")
                if not body.endswith("\n"):
                    print()
            except (urllib.error.URLError, urllib.error.HTTPError, OSError) as e:
                print("[watch] /log: %s" % e, file=sys.stderr)
        print("[once] %d/%d checks passed" % (len(res) - len(bad), len(res)))
        return 0 if not bad else 1

    out = open(a.out, "a", buffering=1) if a.out else None
    log_out = open(a.log_out, "a", buffering=1) if a.log_out else None

    def emit_log(text):
        if log_out:
            log_out.write(text)
        if not a.quiet:
            print(text, end="", flush=True)

    snaps = []
    try:
        _poll_loop(a, out, emit_log, snaps)
    except KeyboardInterrupt:
        print()
    if a.summary:
        summary(snaps)
    return 0


def _poll_loop(a, out, emit_log, snaps):
    last_seq = None
    last_dbg = None
    while True:
        try:
            seq = None
            if not a.no_debug:
                dbg = json.loads(fetch(a.url, a.token, "/debug"))
                seq = dbg.get("logseq")
                snaps.append(dbg)
                if out:
                    rec = dict(dbg)
                    rec["_t"] = time.time()
                    out.write(json.dumps(rec, sort_keys=True) + "\n")
                    out.flush()
                if not a.quiet and dbg != last_dbg:
                    d = decode(dbg)
                    net_extra = ("(" + d["net_pci"] + " xid=" + d["net_xid_hex"] + ")")
                    line = " ".join("%s=%s" % (k, dbg[k]) for k in (
                        "kv_mode", "attn", "pos", "max_seq", "tps", "peak_tps",
                        "gen", "turns", "inf", "mtp", "lookup", "rounds", "acc",
                        "tun", "kv_mb", "wts_mb") if k in dbg)
                    line += " net=%s/%s%s" % (dbg.get("net"), dbg.get("net_stage"),
                                              net_extra if "net_pci" in d else "")
                    line += " [" + d.get("attn_name", "-") + "]"
                    print(line, flush=True)
                last_dbg = dbg
            if not a.no_log:
                body = fetch(a.url, a.token, "/log").decode("utf-8", "replace")
                if seq is None:
                    seq = len(body)
                if last_seq is None:
                    tail = body[-a.log_tail:] if a.log_tail > 0 else ""
                    if tail:
                        emit_log(tail)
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
    rc = main()
    if rc:
        sys.exit(rc)
