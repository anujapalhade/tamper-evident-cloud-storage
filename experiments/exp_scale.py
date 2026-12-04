"""Experiments E2 (concurrency) and E3 (Merkle batch size).

E2: c concurrent clients (threads) each write and then read 10 KB files.
    Models: M5 Fabric-only, M6 single, M6 batched (b = 64, tau = 250 ms).
    Reports throughput (files/s) and per-file latency percentiles.
E3: one AnchorBatch transaction carrying b manifests, b = 1 ... 512,
    repeated R times; reports transaction latency, amortised ledger cost per
    file, transaction payload and inclusion-proof size.

Output: results/e2_concurrency.csv, results/e3_batch.csv
"""
import argparse
import concurrent.futures as cf
import csv
import json
import math
import os
import statistics as st
import time
from pathlib import Path

from common import HERE, RESULTS, FabricOnly, Ledger, Proposed, new_store

HERE_NET = Path(os.environ.get("TECS_NETWORK", HERE.parent / "network"))
from tecs.primitives import merkle_root

SIZE = 10 << 10


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def ledger_bytes():
    """Size of the block files of Org1's peer (ledger growth)."""
    root = HERE_NET / "data" / "peer0org1" / "ledgersData" / "chains"
    return sum(f.stat().st_size for f in root.rglob("*") if f.is_file()) if root.exists() else 0


def e2(clients_list, per_client, min_files):
    store = new_store("e2")
    ledger = Ledger(int(os.environ.get("TECS_OWNER_PORT", 3001)))
    p = Proposed(store, ledger)
    models = [FabricOnly(store, ledger), p,
              Proposed(store, ledger, signer=p.signer, kek=p.kek, batch_size=64, batch_timeout=0.25,
                       register=False)]
    data = os.urandom(SIZE)
    rows = []
    for c in clients_list:
        for m in models:
            n = max(min_files, c * per_client)
            tag = os.urandom(3).hex()
            fids = [f"e2-{tag}-{i}" for i in range(n)]

            def w(f):
                t0 = time.perf_counter()
                m.put(f, data)
                return (time.perf_counter() - t0) * 1000

            def r(f):
                t0 = time.perf_counter()
                assert m.get(f) == data
                return (time.perf_counter() - t0) * 1000

            for op, fn in (("write", w), ("read", r)):
                b0, tx0 = ledger_bytes(), len(getattr(m, "anchor_times", []))
                t0 = time.perf_counter()
                with cf.ThreadPoolExecutor(c) as ex:
                    lat = list(ex.map(fn, fids))
                wall = time.perf_counter() - t0
                time.sleep(0.5)                    # let block files flush before measuring growth
                if op == "write":
                    txs = len(m.anchor_times) - tx0 if getattr(m, "batch_size", 1) > 1 else n
                    grow = ledger_bytes() - b0
                else:
                    txs, grow = 0, 0
                rows.append({"model": m.name, "clients": c, "op": op, "files": n, "wall_s": round(wall, 3),
                             "throughput_fps": round(n / wall, 2), "p50_ms": round(pct(lat, 50), 2),
                             "p95_ms": round(pct(lat, 95), 2), "mean_ms": round(st.mean(lat), 2),
                             "ledger_txs": txs, "ledger_bytes": grow,
                             "ledger_bytes_per_file": round(grow / n, 1) if op == "write" else 0})
                print(rows[-1], flush=True)
            if hasattr(m, "flush_logs"):
                m.flush_logs()
        store.clear(keep=("keys",))
    return rows


def e3(sizes, reps):
    store = new_store("e3")
    ledger = Ledger(int(os.environ.get("TECS_OWNER_PORT", 3001)))
    p = Proposed(store, ledger)
    data = os.urandom(1024)
    rows = []
    for b in sizes:
        for rep in range(-1, reps):           # first repetition is a warm-up
            tag = os.urandom(3).hex()
            objs = [p.build(f"e3-{b}-{tag}-{i}", data) for i in range(b)]
            root = merkle_root([o["d"] for o in objs]).hex()
            entries = json.dumps([{"m": o["m"], "sig": o["sig"]} for o in objs], separators=(",", ":"))
            t0 = time.perf_counter()
            out = ledger.submit("AnchorBatch", root, entries)
            total = (time.perf_counter() - t0) * 1000
            if rep >= 0:
                rows.append({"batch": b, "rep": rep, "tx_ms": round(total, 2),
                             "per_file_ms": round(total / b, 3),
                             "endorse_ms": round(out["timings"]["endorse_ms"], 2),
                             "order_ms": round(out["timings"]["order_ms"], 2),
                             "commit_ms": round(out["timings"]["commit_ms"], 2),
                             "payload_bytes": len(entries) + len(root),
                             "proof_bytes_per_file": 32 * math.ceil(math.log2(b)) if b > 1 else 0})
        last = [r for r in rows if r["batch"] == b]
        print(b, "median tx", st.median(r["tx_ms"] for r in last), "per file",
              st.median(r["per_file_ms"] for r in last), flush=True)
    return rows


def write_csv(name, rows):
    with open(RESULTS / name, "w", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clients", default="1,10,50,100,200")
    ap.add_argument("--per-client", type=int, default=5)
    ap.add_argument("--min-files", type=int, default=50)
    ap.add_argument("--batches", default="1,2,4,8,16,32,64,128,256,512")
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--only", choices=["e2", "e3"], default=None)
    a = ap.parse_args()
    if a.only in (None, "e3"):
        write_csv("e3_batch.csv", e3([int(x) for x in a.batches.split(",")], a.reps))
    if a.only in (None, "e2"):
        write_csv("e2_concurrency.csv", e2([int(x) for x in a.clients.split(",")], a.per_client, a.min_files))


if __name__ == "__main__":
    main()
