"""The six storage models compared in the paper.

    M1  AesOnly       AES-256-GCM with one long-term key per owner
    M2  AesSig(Ed25519)   AES-GCM + Ed25519 signature over SHA-256(C||T)
    M3  AesSig(ECDSA)     same, ECDSA-P256
    M4  AesSig(RSA)       same, RSA-2048-PSS
    M5  FabricOnly    plaintext in the cloud, SHA-256 of the file on Fabric
    M6  Proposed      Section 4: per-version keys, AAD binding, signed JCS
                      manifest, version-checked chaincode, optional Merkle batching

Every model offers put(file_id, data) -> dict of phase timings (ms) and
get(file_id) -> plaintext, raising VerificationError(code) when a read is
rejected. All models use the same object store and the same crypto backend.
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time

from .infra import Ledger, LedgerError, ObjectStore
from .primitives import (Ed25519Signer, InvalidTag, Signer, canonical, ed25519_verify,
                         gcm_decrypt, gcm_encrypt, merkle_proof, merkle_root, merkle_verify,
                         new_key, sha256)


class VerificationError(Exception):
    """A read that the model rejects. `code` names the failed check."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code} {detail}".strip())
        self.code = code


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000.0


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


# ====================================================================== M1
class AesOnly:
    """M1: client-side AES-256-GCM only (one long-term key, random nonce)."""
    name = "M1 AES-GCM"

    def __init__(self, store: ObjectStore, key: bytes | None = None):
        self.store = store
        self.key = key or new_key()
        self.force_nonce: bytes | None = None      # used only by attack A6

    def put(self, fid: str, data: bytes) -> dict:
        t = {}
        t0 = time.perf_counter()
        nonce, blob = gcm_encrypt(self.key, data, None, self.force_nonce)
        t["encrypt_ms"] = _ms(t0)
        t0 = time.perf_counter()
        v = self._next_version(fid)
        self.store.put(f"{fid}/v{v}/blob", blob)
        self.store.put_json(f"{fid}/v{v}/meta", {"n": nonce.hex()})
        self.store.put_json(f"{fid}/latest", {"v": v})
        t["store_ms"] = _ms(t0)
        return t

    def _next_version(self, fid):
        return self.store.get_json(f"{fid}/latest")["v"] + 1 if self.store.exists(f"{fid}/latest") else 1

    def get(self, fid: str) -> bytes:
        v = self.store.get_json(f"{fid}/latest")["v"]
        meta = self.store.get_json(f"{fid}/v{v}/meta")
        try:
            return gcm_decrypt(self.key, bytes.fromhex(meta["n"]), self.store.get(f"{fid}/v{v}/blob"))
        except InvalidTag:
            raise VerificationError("E_TAG")


# ====================================================================== M2-M4
class AesSig(AesOnly):
    """M2-M4: AES-GCM plus a signature over SHA-256(ciphertext||tag).

    This mirrors the common AES + signature designs (e.g. ref. [43]): only the
    ciphertext is signed; file name, version and nonce are not bound.
    Readers obtain the owner's public key from a key directory kept next to
    the data (no PKI), unless `pinned_pk` is given."""

    def __init__(self, store: ObjectStore, signer: Signer, owner: str | None = None,
                 key: bytes | None = None, pinned_pk: bytes | None = None):
        super().__init__(store, key)
        self.signer = signer
        self.owner = owner or f"owner-{signer.name}"
        self.pinned_pk = pinned_pk
        self.name = {"Ed25519": "M2 AES+Ed25519", "ECDSA-P256": "M3 AES+ECDSA",
                     "RSA-2048-PSS": "M4 AES+RSA"}[signer.name]
        store.put(f"keys/{self.owner}", signer.public_bytes())

    def put(self, fid: str, data: bytes) -> dict:
        t = {}
        t0 = time.perf_counter()
        nonce, blob = gcm_encrypt(self.key, data, None, self.force_nonce)
        t["encrypt_ms"] = _ms(t0)
        t0 = time.perf_counter()
        sig = self.signer.sign(sha256(blob))
        t["sign_ms"] = _ms(t0)
        t0 = time.perf_counter()
        v = self._next_version(fid)
        self.store.put(f"{fid}/v{v}/blob", blob)
        self.store.put_json(f"{fid}/v{v}/meta", {"n": nonce.hex(), "sig": _b64(sig), "owner": self.owner})
        self.store.put_json(f"{fid}/latest", {"v": v})
        t["store_ms"] = _ms(t0)
        return t

    def _verify_with(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        if pk == self.signer.public_bytes():
            return self.signer.verify(msg, sig)
        # A substituted key: verify with a fresh object of the same scheme.
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from cryptography.exceptions import InvalidSignature
        try:
            if self.signer.name == "Ed25519":
                return ed25519_verify(pk, msg, sig)
            if self.signer.name == "ECDSA-P256":
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).verify(
                    sig, msg, ec.ECDSA(hashes.SHA256()))
                return True
            serialization.load_der_public_key(pk).verify(
                sig, msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                      salt_length=padding.PSS.DIGEST_LENGTH), hashes.SHA256())
            return True
        except (InvalidSignature, ValueError):
            return False

    def get(self, fid: str) -> bytes:
        v = self.store.get_json(f"{fid}/latest")["v"]
        meta = self.store.get_json(f"{fid}/v{v}/meta")
        blob = self.store.get(f"{fid}/v{v}/blob")
        pk = self.pinned_pk or self.store.get(f"keys/{meta['owner']}")
        if not self._verify_with(pk, sha256(blob), _unb64(meta["sig"])):
            raise VerificationError("E_SIG")
        try:
            return gcm_decrypt(self.key, bytes.fromhex(meta["n"]), blob)
        except InvalidTag:
            raise VerificationError("E_TAG")


# ====================================================================== M5
class FabricOnly:
    """M5: plaintext in the cloud, SHA-256 of each version recorded on Fabric
    (PutPlain/GetPlain, no owner, signature or version checks)."""
    name = "M5 Fabric-only"

    def __init__(self, store: ObjectStore, ledger: Ledger):
        self.store, self.ledger = store, ledger

    def put(self, fid: str, data: bytes) -> dict:
        t = {}
        t0 = time.perf_counter()
        h = sha256(data).hex()
        t["hash_ms"] = _ms(t0)
        t0 = time.perf_counter()
        v = self.store.get_json(f"{fid}/latest")["v"] + 1 if self.store.exists(f"{fid}/latest") else 1
        self.store.put(f"{fid}/v{v}/blob", data)
        self.store.put_json(f"{fid}/latest", {"v": v})
        t["store_ms"] = _ms(t0)
        t0 = time.perf_counter()
        out = self.ledger.submit("PutPlain", fid, h)
        t["ledger_ms"] = _ms(t0)
        t.update({k: out["timings"][k] for k in ("endorse_ms", "order_ms", "commit_ms")})
        return t

    def get(self, fid: str) -> bytes:
        v = self.store.get_json(f"{fid}/latest")["v"]
        data = self.store.get(f"{fid}/v{v}/blob")
        rec = json.loads(self.ledger.evaluate("GetPlain", fid))
        if sha256(data).hex() != rec["h"]:
            raise VerificationError("E_HASH")
        return data


# ====================================================================== M6
class Proposed:
    """M6: the proposed framework of Section 4.

    batch_size == 1  -> one Anchor transaction per file (single mode)
    batch_size  > 1  -> Merkle-batched AnchorBatch; a background timer flushes
                        a partial batch after `batch_timeout` seconds.
    """

    def __init__(self, store: ObjectStore, ledger: Ledger, signer: Ed25519Signer | None = None,
                 kek: bytes | None = None, batch_size: int = 1, batch_timeout: float = 0.5,
                 register: bool = True):
        self.store, self.ledger = store, ledger
        self.signer = signer or Ed25519Signer()
        self.kek = kek or new_key()
        self.batch_size, self.batch_timeout = batch_size, batch_timeout
        self.name = "M6 Proposed" + (f" (b={batch_size})" if batch_size > 1 else " (single)")
        self.owner = ledger.evaluate("WhoAmI")
        self._versions: dict[str, tuple[int, str]] = {}   # fid -> (v, digest hex), own writes
        self._lock = threading.Lock()
        self._queue: list[dict] = []
        self._waiters: list[threading.Event] = []
        self._timer: threading.Timer | None = None
        self._key_cache: dict[str, bytes] = {}
        self._log_queue: list[dict] = []
        self.anchor_times: list[dict] = []
        if register:
            self.ledger.submit("RegisterKey", self.signer.public_bytes().hex(), "true")

    # ------------------------------------------------------------ write path
    def _prev(self, fid: str) -> tuple[int, str]:
        try:
            rec = json.loads(self.ledger.evaluate("GetLatest", fid))
            return rec["v"], rec["d"]
        except LedgerError as e:
            if e.code == "E_NOT_FOUND":
                return 0, ""
            raise

    def build(self, fid: str, data: bytes, v: int | None = None, prev: str | None = None,
              nonce: bytes | None = None) -> dict:
        """Steps 1-5 of Algorithm 1: encrypt, build and sign the manifest.
        Returns the stored objects without writing anything."""
        t = {}
        # The version lookup is a network call: keep it outside the lock so
        # concurrent writers of different files do not serialise on it.
        with self._lock:
            cached = self._versions.get(fid)
        pv, pd = cached if cached is not None else self._prev(fid)
        v = pv + 1 if v is None else v
        prev = pd if prev is None else prev
        t0 = time.perf_counter()
        k = new_key()
        aad = canonical({"f": fid, "owner": self.owner, "v": v})
        nonce, blob = gcm_encrypt(k, data, aad, nonce)
        wn, wk = gcm_encrypt(self.kek, k, canonical({"f": fid, "v": v}))
        t["encrypt_ms"] = _ms(t0)
        t0 = time.perf_counter()
        m = {"f": fid, "v": v, "owner": self.owner, "n": nonce.hex(), "hc": sha256(blob).hex(),
             "size": len(blob), "ts": int(time.time() * 1000), "prev": prev}
        mb = canonical(m)
        sig = self.signer.sign(mb)
        d = sha256(mb)
        t["sign_ms"] = _ms(t0)
        with self._lock:
            self._versions[fid] = (v, d.hex())
        return {"fid": fid, "v": v, "blob": blob, "m": mb.decode(), "sig": _b64(sig), "d": d,
                "meta": {"n": nonce.hex(), "wn": wn.hex(), "wk": wk.hex(), "m": mb.decode(),
                         "sig": _b64(sig)}, "t": t}

    def store_objects(self, obj: dict) -> None:
        fid, v = obj["fid"], obj["v"]
        self.store.put(f"{fid}/v{v}/blob", obj["blob"])
        self.store.put_json(f"{fid}/v{v}/meta", obj["meta"])
        self.store.put_json(f"{fid}/latest", {"v": v})

    def put(self, fid: str, data: bytes) -> dict:
        obj = self.build(fid, data)
        t = obj["t"]
        t0 = time.perf_counter()
        self.store_objects(obj)
        t["store_ms"] = _ms(t0)
        t0 = time.perf_counter()
        if self.batch_size <= 1:
            try:
                out = self.ledger.submit("Anchor", obj["m"], obj["sig"])
            except LedgerError:
                self._forget(fid)
                raise
            t.update({k: out["timings"][k] for k in ("endorse_ms", "order_ms", "commit_ms")})
        else:
            ev = self._enqueue(obj)
            ev.wait()
            if getattr(ev, "error", None):
                raise ev.error
            t.update(ev.timings)
        t["ledger_ms"] = _ms(t0)
        return t

    def _forget(self, fid):
        with self._lock:
            self._versions.pop(fid, None)

    def _enqueue(self, obj: dict) -> threading.Event:
        ev = threading.Event()
        with self._lock:
            self._queue.append(obj)
            self._waiters.append(ev)
            full = len(self._queue) >= self.batch_size
            if not full and self._timer is None:
                self._timer = threading.Timer(self.batch_timeout, self.flush)
                self._timer.daemon = True
                self._timer.start()
        if full:
            self.flush()
        return ev

    def flush(self) -> None:
        """Steps 7-9 of Algorithm 1: Merkle root, one AnchorBatch, store proofs."""
        while True:
            with self._lock:
                if self._timer is not None:
                    self._timer.cancel()
                    self._timer = None
                b = self.batch_size
                batch, waiters = self._queue[:b], self._waiters[:b]
                self._queue, self._waiters = self._queue[b:], self._waiters[b:]
            if not batch:
                return
            self._anchor_batch(batch, waiters)
            with self._lock:
                if len(self._queue) < self.batch_size:
                    if self._queue and self._timer is None:
                        self._timer = threading.Timer(self.batch_timeout, self.flush)
                        self._timer.daemon = True
                        self._timer.start()
                    return

    def _anchor_batch(self, batch: list, waiters: list) -> None:
        digests = [o["d"] for o in batch]
        root = merkle_root(digests)
        entries = json.dumps([{"m": o["m"], "sig": o["sig"]} for o in batch], separators=(",", ":"))
        err, timings = None, {}
        try:
            out = self.ledger.submit("AnchorBatch", root.hex(), entries)
            timings = {k: out["timings"][k] for k in ("endorse_ms", "order_ms", "commit_ms")}
            self.anchor_times.append({"n": len(batch), **out["timings"]})
            for i, o in enumerate(batch):
                meta = dict(o["meta"], root=root.hex(), idx=i, nleaf=len(batch),
                            proof=[p.hex() for p in merkle_proof(digests, i)])
                self.store.put_json(f"{o['fid']}/v{o['v']}/meta", meta)
        except LedgerError as e:
            err = e
            for o in batch:
                self._forget(o["fid"])
        for ev in waiters:
            ev.timings, ev.error = timings, err
            ev.set()

    # ------------------------------------------------------------ read path
    def _owner_key(self, owner: str) -> bytes:
        if owner not in self._key_cache:
            self._key_cache[owner] = bytes.fromhex(json.loads(self.ledger.evaluate("GetKey", owner))["pk"])
        return self._key_cache[owner]

    def get(self, fid: str, timings: dict | None = None, log: bool = True) -> bytes:
        """Section 4 read path: hash, signature, ledger freshness, then GCM."""
        t = timings if timings is not None else {}
        v = self.store.get_json(f"{fid}/latest")["v"]
        meta = self.store.get_json(f"{fid}/v{v}/meta")
        blob = self.store.get(f"{fid}/v{v}/blob")
        mb = meta["m"].encode()
        m = json.loads(mb)
        outcome = "OK"
        try:
            # Check 1: ciphertext hash bound in the signed manifest
            t0 = time.perf_counter()
            if sha256(blob).hex() != m["hc"] or len(blob) != m["size"]:
                raise VerificationError("E_HASH")
            t["check_hash_ms"] = _ms(t0)
            # Check 2: manifest is for this file and signed by the registered owner key
            t0 = time.perf_counter()
            if m["f"] != fid or canonical(m) != mb:
                raise VerificationError("E_META")
            if not ed25519_verify(self._owner_key(m["owner"]), mb, _unb64(meta["sig"])):
                raise VerificationError("E_SIG")
            t["check_sig_ms"] = _ms(t0)
            # Check 3: freshness against the ledger (and Merkle proof if batched)
            t0 = time.perf_counter()
            rec = json.loads(self.ledger.evaluate("GetLatest", fid))
            if rec["owner"] != m["owner"]:
                raise VerificationError("E_OWNER")
            if rec["v"] != m["v"] or rec["d"] != sha256(mb).hex():
                raise VerificationError("E_STALE")
            if rec.get("root"):
                ok = "proof" in meta and meta.get("root") == rec["root"] and merkle_verify(
                    sha256(mb), meta["idx"], meta["nleaf"], [bytes.fromhex(p) for p in meta["proof"]],
                    bytes.fromhex(rec["root"]))
                if not ok:
                    raise VerificationError("E_PROOF")
            t["check_ledger_ms"] = _ms(t0)
            # Check 4: unwrap the data key and decrypt with AAD rebuilt from m
            t0 = time.perf_counter()
            try:
                k = gcm_decrypt(self.kek, bytes.fromhex(meta["wn"]), bytes.fromhex(meta["wk"]),
                                canonical({"f": m["f"], "v": m["v"]}))
                aad = canonical({"f": m["f"], "owner": m["owner"], "v": m["v"]})
                plain = gcm_decrypt(k, bytes.fromhex(m["n"]), blob, aad)
            except InvalidTag:
                raise VerificationError("E_TAG")
            t["decrypt_ms"] = _ms(t0)
            return plain
        except VerificationError as e:
            outcome = e.code
            raise
        except LedgerError as e:
            outcome = e.code
            raise VerificationError(e.code)
        finally:
            if log:
                with self._lock:
                    self._log_queue.append({"f": fid, "v": m.get("v", 0), "outcome": outcome})

    def flush_logs(self) -> int:
        """Writes queued read outcomes to the ledger access log (one transaction)."""
        with self._lock:
            q, self._log_queue = self._log_queue, []
        if q:
            self.ledger.submit("LogAccessBatch", json.dumps(q, separators=(",", ":")))
        return len(q)
