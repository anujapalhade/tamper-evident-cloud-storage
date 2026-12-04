"""Experiment E4: executed attacks A1-A6 against all six models.

Adversaries (Section 3)
  CSP      malicious cloud provider: edits, swaps, rolls back stored objects
  insider  holds a valid Fabric identity (Org2) and, like any authorised
           reader, the symmetric keys, but not the owner's signing key
  replay   re-sends an earlier, once-valid upload of the owner

Attacks
  A1 ciphertext tampering          flip one random bit of the stored object
  A2 metadata tampering/swapping   serve file Y's objects under file X's name
  A3 replay of an earlier upload   re-send the v1 upload after v2 exists
  A4 rollback by the CSP           point "latest" back to v1
  A5 forgery / key substitution    insider replaces X with own content, signs it
                                   with own key and swaps the key in the directory
  A6 GCM nonce reuse               owner RNG fault repeats a nonce for a new version

For every (model, attack) we run N independent trials on fresh files and
record whether the forged state was rejected (at write or at read) or
accepted. N benign reads per model measure false rejections.

Output: results/e4_attacks.csv (one row per trial) and e4_summary.csv
"""
import argparse
import concurrent.futures as cf
import csv
import json
import os
import random
import time

from common import (RESULTS, AesOnly, AesSig, EcdsaP256Signer, Ed25519Signer, FabricOnly, Ledger,
                    Proposed, RsaPssSigner, new_store)
from tecs.infra import LedgerError
from tecs.models import VerificationError, _b64
from tecs.primitives import canonical, gcm_encrypt, sha256

SIZE = 4096


def read_outcome(model, fid, wrong: bytes | None = None, right: bytes | None = None) -> str:
    try:
        out = model.get(fid)
    except VerificationError as e:
        return "rejected:" + e.code
    if right is not None and out == right:
        return "accepted:correct"
    return "accepted:forged"


class Bench:
    def __init__(self, n, workers):
        self.n, self.workers = n, workers
        self.store = new_store("e4")
        self.owner_l = Ledger(int(os.environ.get("TECS_OWNER_PORT", 3001)))
        self.insider_l = Ledger(int(os.environ.get("TECS_INSIDER_PORT", 3002)))
        self.rows = []
        # one symmetric group key shared by owner and authorised readers (M1-M4)
        self.group_key = os.urandom(32)

    # ------------------------------------------------------------ model set-up
    def models(self):
        st, k = self.store, self.group_key
        p_single = Proposed(st, self.owner_l)
        p_batch = Proposed(st, self.owner_l, signer=p_single.signer, kek=p_single.kek,
                           batch_size=128, batch_timeout=0.3, register=False)
        insider = Proposed(st, self.insider_l, kek=p_single.kek)   # own Ed25519 key, registered
        return [
            ("M1", AesOnly(st, k), None),
            ("M2", AesSig(st, Ed25519Signer(), key=k), None),
            ("M3", AesSig(st, EcdsaP256Signer(), key=k), None),
            ("M4", AesSig(st, RsaPssSigner(), key=k), None),
            ("M5", FabricOnly(st, self.owner_l), FabricOnly(st, self.insider_l)),
            ("M6", p_single, {"batch": p_batch, "insider": insider}),
        ]

    def write_many(self, tag, model, extra, items):
        """Writes [(fid, data)] (in parallel for ledger models)."""
        writer = extra["batch"] if tag == "M6" else model
        if tag in ("M5", "M6"):
            with cf.ThreadPoolExecutor(self.workers) as ex:
                list(ex.map(lambda it: writer.put(*it), items))
        else:
            for fid, data in items:
                writer.put(fid, data)

    def record(self, tag, attack, trial, outcome, stage):
        self.rows.append({"model": tag, "attack": attack, "trial": trial, "stage": stage, "outcome": outcome})

    # ------------------------------------------------------------ attacks
    def run(self):
        for tag, model, extra in self.models():
            t0 = time.time()
            self.benign(tag, model, extra)
            self.a1(tag, model, extra)
            self.a2(tag, model, extra)
            self.a3_a4(tag, model, extra)
            self.a5(tag, model, extra)
            self.a6(tag, model, extra)
            print(f"{tag} done in {time.time() - t0:.0f}s", flush=True)
            if tag == "M6":
                extra["batch"].flush_logs() if extra["batch"]._log_queue else None
                model.flush_logs()
            self.store.clear(keep=("keys",))

    def fids(self, tag, attack):
        r = os.urandom(3).hex()
        return [f"{attack}-{tag}-{r}-{i}" for i in range(self.n)]

    def benign(self, tag, model, extra):
        fids = self.fids(tag, "B")
        data = {f: os.urandom(SIZE) for f in fids}
        self.write_many(tag, model, extra, [(f, data[f]) for f in fids])
        for i, f in enumerate(fids):
            self.record(tag, "benign", i, read_outcome(model, f, right=data[f]), "read")

    def a1(self, tag, model, extra):
        fids = self.fids(tag, "A1")
        data = {f: os.urandom(SIZE) for f in fids}
        self.write_many(tag, model, extra, [(f, data[f]) for f in fids])
        for i, f in enumerate(fids):
            key = f"{f}/v1/blob"
            b = bytearray(self.store.get(key))
            pos = random.randrange(len(b) * 8)
            b[pos // 8] ^= 1 << (pos % 8)
            self.store.put(key, bytes(b))
            self.record(tag, "A1", i, read_outcome(model, f, right=data[f]), "read")

    def a2(self, tag, model, extra):
        xs, ys = self.fids(tag, "A2x"), self.fids(tag, "A2y")
        data = {f: os.urandom(SIZE) for f in xs + ys}
        self.write_many(tag, model, extra, [(f, data[f]) for f in xs + ys])
        for i, (x, y) in enumerate(zip(xs, ys)):
            for part in ("blob", "meta"):
                if self.store.exists(f"{y}/v1/{part}"):
                    self.store.copy(f"{y}/v1/{part}", f"{x}/v1/{part}")
            self.record(tag, "A2", i, read_outcome(model, x, right=data[x]), "read")

    def a3_a4(self, tag, model, extra):
        for attack in ("A3", "A4"):
            fids = self.fids(tag, attack)
            v1 = {f: os.urandom(SIZE) for f in fids}
            v2 = {f: os.urandom(SIZE) for f in fids}
            m6_v1 = {}
            if tag == "M6":   # keep the v1 manifest+signature the replay attacker captured
                orig = extra["batch"].store_objects
                extra["batch"].store_objects = lambda o: (m6_v1.setdefault(o["fid"], o), orig(o))
                self.write_many(tag, model, extra, [(f, v1[f]) for f in fids])
                extra["batch"].store_objects = orig
            else:
                self.write_many(tag, model, extra, [(f, v1[f]) for f in fids])
            self.write_many(tag, model, extra, [(f, v2[f]) for f in fids])

            def trial(i_f):
                i, f = i_f
                stage = "read"
                if attack == "A3":
                    # replay the v1 upload as if it were new
                    if tag == "M5":
                        try:
                            extra.ledger.submit("PutPlain", f, sha256(v1[f]).hex())   # insider replays
                        except LedgerError:
                            stage = "write"
                    elif tag == "M6":
                        try:
                            self.owner_l.submit("Anchor", m6_v1[f]["m"], m6_v1[f]["sig"])
                            stage = "read"
                        except LedgerError as e:
                            stage = "write:" + e.code
                    self.store.put_json(f"{f}/latest", {"v": 1})      # stored copy of v1 becomes latest
                else:
                    self.store.put_json(f"{f}/latest", {"v": 1})      # A4: CSP rollback
                out = read_outcome(model, f, right=v2[f])
                if out == "accepted:forged" and model.get(f) == v1[f]:
                    out = "accepted:stale"
                return i, out, stage

            if tag in ("M5", "M6"):
                with cf.ThreadPoolExecutor(self.workers) as ex:
                    results = list(ex.map(trial, enumerate(fids)))
            else:
                results = [trial(x) for x in enumerate(fids)]
            for i, out, stage in results:
                self.record(tag, attack, i, out, stage)

    def a5(self, tag, model, extra):
        fids = self.fids(tag, "A5")
        data = {f: os.urandom(SIZE) for f in fids}
        self.write_many(tag, model, extra, [(f, data[f]) for f in fids])
        fake = os.urandom(SIZE)
        if tag in ("M2", "M3", "M4"):
            attacker = type(model.signer)()            # insider's own key pair, same scheme
        if tag == "M6":
            insider = extra["insider"]

        def trial(i_f):
            i, f = i_f
            stage = "read"
            if tag == "M1":
                # insider holds the group key: encrypts fake content
                n, blob = gcm_encrypt(self.group_key, fake)
                self.store.put(f"{f}/v1/blob", blob)
                self.store.put_json(f"{f}/v1/meta", {"n": n.hex()})
            elif tag in ("M2", "M3", "M4"):
                n, blob = gcm_encrypt(self.group_key, fake)
                sig = attacker.sign(sha256(blob))
                self.store.put(f"{f}/v1/blob", blob)
                self.store.put_json(f"{f}/v1/meta", {"n": n.hex(), "sig": _b64(sig), "owner": model.owner})
                self.store.put(f"keys/{model.owner}", attacker.public_bytes())   # key substitution
            elif tag == "M5":
                try:
                    extra.ledger.submit("PutPlain", f, sha256(fake).hex())        # insider overwrites
                except LedgerError:
                    stage = "write"
                self.store.put(f"{f}/v1/blob", fake)
            else:  # M6: insider forges a manifest claiming the victim as owner
                rec = json.loads(self.owner_l.evaluate("GetLatest", f))
                k = os.urandom(32)
                aad = canonical({"f": f, "owner": model.owner, "v": 2})
                n, blob = gcm_encrypt(k, fake, aad)
                wn, wk = gcm_encrypt(model.kek, k, canonical({"f": f, "v": 2}))
                m = {"f": f, "v": 2, "owner": model.owner, "n": n.hex(), "hc": sha256(blob).hex(),
                     "size": len(blob), "ts": int(time.time() * 1000), "prev": rec["d"]}
                mb = canonical(m)
                sig = insider.signer.sign(mb)
                try:
                    self.insider_l.submit("Anchor", mb.decode(), _b64(sig))
                except LedgerError as e:
                    stage = "write:" + e.code
                self.store.put(f"{f}/v2/blob", blob)
                self.store.put_json(f"{f}/v2/meta", {"n": n.hex(), "wn": wn.hex(), "wk": wk.hex(),
                                                     "m": mb.decode(), "sig": _b64(sig)})
                self.store.put_json(f"{f}/latest", {"v": 2})
            out = read_outcome(model, f, right=data[f])
            if tag in ("M2", "M3", "M4"):            # restore the directory for the next trial
                self.store.put(f"keys/{model.owner}", model.signer.public_bytes())
            return i, out, stage

        if tag in ("M5", "M6"):
            with cf.ThreadPoolExecutor(self.workers) as ex:
                results = list(ex.map(trial, enumerate(fids)))
        else:
            results = [trial(x) for x in enumerate(fids)]
        for i, out, stage in results:
            self.record(tag, "A5", i, out, stage)

    def a6(self, tag, model, extra):
        if tag == "M5":
            for i in range(self.n):
                self.record(tag, "A6", i, "n/a", "none")    # no encryption: nothing to reuse
            return
        fids = self.fids(tag, "A6")
        p1 = {f: os.urandom(SIZE) for f in fids}
        p2 = {f: os.urandom(SIZE) for f in fids}
        nonce = {f: os.urandom(12) for f in fids}
        if tag != "M6":
            for i, f in enumerate(fids):
                model.force_nonce = nonce[f]
                model.put(f, p1[f])
                model.put(f, p2[f])          # same key, same nonce
                model.force_nonce = None
                c1 = self.store.get(f"{f}/v1/blob")[:SIZE]
                c2 = self.store.get(f"{f}/v2/blob")[:SIZE]
                leak = bytes(a ^ b for a, b in zip(c1, c2)) == bytes(a ^ b for a, b in zip(p1[f], p2[f]))
                out = read_outcome(model, f, right=p2[f])
                self.record(tag, "A6", i, out + (":keystream-leaked" if leak else ""), "read")
            return
        batch = extra["batch"]
        # v1 with nonce N, anchored in batches
        objs = [batch.build(f, p1[f], nonce=nonce[f]) for f in fids]
        for o in objs:
            batch.store_objects(o)
        for s in range(0, len(objs), 128):
            part = objs[s:s + 128]
            from tecs.primitives import merkle_root
            root = merkle_root([o["d"] for o in part]).hex()
            self.owner_l.submit("AnchorBatch", root, json.dumps([{"m": o["m"], "sig": o["sig"]} for o in part]))

        def trial(i_f):
            i, f = i_f
            o = batch.build(f, p2[f], nonce=nonce[f])       # RNG fault: same nonce again
            c1 = self.store.get(f"{f}/v1/blob")[:SIZE]
            leak = bytes(a ^ b for a, b in zip(c1, o["blob"][:SIZE])) == bytes(a ^ b for a, b in zip(p1[f], p2[f]))
            try:
                self.owner_l.submit("Anchor", o["m"], o["sig"])
                stage = "accepted"
            except LedgerError as e:
                stage = "write:" + e.code
                batch._versions[f] = (1, objs[i]["d"].hex())
            out = ("rejected:" + stage.split(":")[1]) if stage.startswith("write") else "accepted:reused"
            return i, out + (":keystream-leaked" if leak else ""), stage

        with cf.ThreadPoolExecutor(self.workers) as ex:
            for i, out, stage in ex.map(trial, enumerate(fids)):
                self.record(tag, "A6", i, out, stage)


def summarise(rows):
    from collections import defaultdict
    agg = defaultdict(lambda: {"n": 0, "rejected": 0, "write": 0, "leak": 0, "na": 0})
    for r in rows:
        a = agg[(r["model"], r["attack"])]
        a["n"] += 1
        a["rejected"] += r["outcome"].startswith("rejected")
        a["write"] += r["stage"].startswith("write")
        a["leak"] += r["outcome"].endswith("keystream-leaked")
        a["na"] += r["outcome"] == "n/a"
    out = []
    for (m, at), a in sorted(agg.items()):
        out.append({"model": m, "attack": at, "trials": a["n"], "rejected": a["rejected"],
                    "rejected_at_write": a["write"], "keystream_leaks": a["leak"], "not_applicable": a["na"],
                    "rate": "n/a" if a["na"] == a["n"] else round(a["rejected"] / a["n"], 4)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=1000)
    ap.add_argument("--workers", type=int, default=32)
    args = ap.parse_args()
    b = Bench(args.trials, args.workers)
    b.run()
    with open(RESULTS / "e4_attacks.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["model", "attack", "trial", "stage", "outcome"])
        w.writeheader()
        w.writerows(b.rows)
    summ = summarise(b.rows)
    with open(RESULTS / "e4_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, list(summ[0]))
        w.writeheader()
        w.writerows(summ)
    for s in summ:
        print(s)


if __name__ == "__main__":
    main()
