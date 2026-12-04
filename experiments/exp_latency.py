"""Experiment E1: end-to-end write and read latency per model and file size.

Each repetition writes a new file (fresh identifier) and then reads it back
through the model's full verification path. Ledger-backed models run fewer
repetitions because every write is a real Fabric transaction.

Output: results/e1_latency.csv  (model, size, op, rep, total_ms, phase columns)
"""
import argparse
import csv
import os
import time

from common import RESULTS, SIZES, Ledger, environment, make_models, new_store, save_json


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=100, help="repetitions for local models")
    ap.add_argument("--ledger-reps", type=int, default=30, help="repetitions for ledger models")
    ap.add_argument("--sizes", default="1KB,10KB,100KB,1MB,10MB,100MB")
    args = ap.parse_args()

    store = new_store("e1")
    ledger = Ledger(int(os.environ.get("TECS_OWNER_PORT", 3001)))
    models = make_models(store, ledger, include_batched=False)
    rows = []
    for size in args.sizes.split(","):
        data = os.urandom(SIZES[size])
        big = SIZES[size] >= (10 << 20)
        for m in models:
            on_ledger = m.name.startswith(("M5", "M6"))
            reps = args.ledger_reps if on_ledger else args.reps
            if big:
                reps = min(reps, 10 if SIZES[size] >= (100 << 20) else 20)
            for r in range(-3, reps):          # 3 warm-up repetitions are discarded
                fid = f"e1-{size}-{m.name.split()[0]}-{r}-{os.urandom(3).hex()}"
                t0 = time.perf_counter()
                ph = m.put(fid, data)
                w = (time.perf_counter() - t0) * 1000
                rt = {}
                t0 = time.perf_counter()
                out = m.get(fid, rt) if m.name.startswith("M6") else m.get(fid)
                rd = (time.perf_counter() - t0) * 1000
                assert out == data
                if r >= 0:
                    rows.append({"model": m.name, "size": size, "op": "write", "rep": r, "total_ms": w, **ph})
                    rows.append({"model": m.name, "size": size, "op": "read", "rep": r, "total_ms": rd, **rt})
            print(f"{size:>6} {m.name:<18} write {sorted(x['total_ms'] for x in rows if x['model']==m.name and x['size']==size and x['op']=='write')[reps//2]:9.2f} ms", flush=True)
        store.clear(keep=("keys",))
    for m in models:
        if hasattr(m, "flush_logs"):
            m.flush_logs()
    cols = sorted({k for r in rows for k in r} - {"model", "size", "op", "rep", "total_ms"})
    with open(RESULTS / "e1_latency.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["model", "size", "op", "rep", "total_ms"] + cols)
        w.writeheader()
        w.writerows(rows)
    save_json("env.json", environment())
    print("wrote", RESULTS / "e1_latency.csv", len(rows), "rows")


if __name__ == "__main__":
    main()
