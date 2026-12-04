"""Micro-benchmarks: AES-256-GCM, SHA-256 and four signature schemes on one OpenSSL backend.

Writes raw per-iteration samples to results/micro_sig.csv and results/micro_aes.csv
so that every statistic in the paper can be recomputed.
Usage: python 01_crypto_microbenchmark.py [--quick]
Install: pip install -r requirements.txt
ML-DSA is measured only if your cryptography build supports it (it is skipped otherwise).
"""
import csv, gc, os, sys, time, platform, json, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ed25519, ec, rsa, padding
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    mldsa.MLDSA65PrivateKey.generate()
    HAS_MLDSA = True
except Exception:
    HAS_MLDSA = False
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends.openssl.backend import backend
import cryptography

QUICK = "--quick" in sys.argv
OUT = os.environ.get("TECS_RESULTS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results"))
os.makedirs(OUT, exist_ok=True)
ns = time.perf_counter_ns

def timed(fn, n, warm):
    for _ in range(warm):
        fn()
    gc.disable()
    s = []
    for _ in range(n):
        t = ns(); fn(); s.append(ns() - t)
    gc.enable()
    return s

# A realistic manifest (~180 bytes) is what the framework signs
MANIFEST = json.dumps({"fid": "f" * 36, "ver": 1, "owner": "o" * 44, "ts": 1764567890,
                       "nonce": "n" * 24, "ct_hash": "h" * 64}, separators=(",", ":")).encode()

def schemes():
    sk = ed25519.Ed25519PrivateKey.generate()
    yield "Ed25519", (lambda: ed25519.Ed25519PrivateKey.generate()), sk, (lambda m: sk.sign(m)), \
        (lambda s, m: sk.public_key().verify(s, m)), sk.public_key()
    k = ec.generate_private_key(ec.SECP256R1())
    yield "ECDSA-P256", (lambda: ec.generate_private_key(ec.SECP256R1())), k, \
        (lambda m: k.sign(m, ec.ECDSA(hashes.SHA256()))), \
        (lambda s, m: k.public_key().verify(s, m, ec.ECDSA(hashes.SHA256()))), k.public_key()
    r = rsa.generate_private_key(65537, 2048)
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
    yield "RSA-2048-PSS", (lambda: rsa.generate_private_key(65537, 2048)), r, \
        (lambda m: r.sign(m, pss, hashes.SHA256())), \
        (lambda s, m: r.public_key().verify(s, m, pss, hashes.SHA256())), r.public_key()
    if not HAS_MLDSA:
        print('ML-DSA not available in this cryptography build: skipped')
        return
    q = mldsa.MLDSA65PrivateKey.generate()
    yield "ML-DSA-65", (lambda: mldsa.MLDSA65PrivateKey.generate()), q, (lambda m: q.sign(m)), \
        (lambda s, m: q.public_key().verify(s, m)), q.public_key()

def pub_len(pk):
    try:
        return len(pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    except Exception:
        return len(pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

def main():
    try:
        os.sched_setaffinity(0, {0})
    except Exception:
        pass
    n_sig = 200 if QUICK else 1000
    rows, summary = [], []
    for name, keygen, _, sign, verify, pk in schemes():
        sig = sign(MANIFEST)
        n_kg = 20 if name.startswith("RSA") else n_sig
        for op, fn, n in (("keygen", keygen, n_kg), ("sign", lambda: sign(MANIFEST), n_sig),
                          ("verify", lambda: verify(sig, MANIFEST), n_sig)):
            for v in timed(fn, n, 50 if op != "keygen" else 2):
                rows.append([name, "OpenSSL " + backend.openssl_version_text().split()[1], op, v])
        summary.append({"scheme": name, "sig_bytes": len(sig), "pub_bytes": pub_len(pk)})
        print(name, "sig", len(sig), "pub", pub_len(pk), flush=True)
    # library effect: pure-Python ecdsa package (as used in Objective 1)
    import ecdsa
    psk = ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)
    psig = psk.sign(MANIFEST, hashfunc=hashlib.sha256)
    for op, fn in (("sign", lambda: psk.sign(MANIFEST, hashfunc=hashlib.sha256)),
                   ("verify", lambda: psk.verifying_key.verify(psig, MANIFEST, hashfunc=hashlib.sha256))):
        for v in timed(fn, 100 if QUICK else 300, 10):
            rows.append(["ECDSA-P256", "pure-Python ecdsa " + ecdsa.__version__, op, v])
    with open(os.path.join(OUT, "micro_sig.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["scheme", "library", "op", "ns"]); w.writerows(rows)
    with open(os.path.join(OUT, "sizes.json"), "w") as f:
        json.dump(summary, f, indent=1)

    # AES-256-GCM and SHA-256 by size
    key = AESGCM.generate_key(256); aes = AESGCM(key)
    sizes = [1 << 10, 10 << 10, 100 << 10, 1 << 20, 10 << 20, 100 << 20]
    reps = {1 << 10: 1000, 10 << 10: 1000, 100 << 10: 500, 1 << 20: 200, 10 << 20: 50, 100 << 20: 20}
    arows = []
    for sz in sizes:
        data = os.urandom(sz); nonce = os.urandom(12)
        ct = aes.encrypt(nonce, data, None)
        n = max(5, reps[sz] // (5 if QUICK else 1))
        for op, fn in (("encrypt", lambda: aes.encrypt(nonce, data, None)),
                       ("decrypt", lambda: aes.decrypt(nonce, ct, None)),
                       ("sha256", lambda: hashlib.sha256(ct).digest())):
            for v in timed(fn, n, 3):
                arows.append([sz, op, v])
        print("aes", sz, flush=True)
    with open(os.path.join(OUT, "micro_aes.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["bytes", "op", "ns"]); w.writerows(arows)
    env = {"python": platform.python_version(), "cryptography": cryptography.__version__,
           "openssl": backend.openssl_version_text(), "ecdsa_pure": ecdsa.__version__,
           "cpu": platform.processor() or open("/proc/cpuinfo").read().split("model name")[1].split("\n")[0].strip(": "),
           "os": platform.platform(), "logical_cpus": os.cpu_count()}
    with open(os.path.join(OUT, "env_micro.json"), "w") as f:
        json.dump(env, f, indent=1)
    print(env)

if __name__ == "__main__":
    main()
