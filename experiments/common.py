"""Shared setup for the experiments: model factory, environment capture, output paths."""
from __future__ import annotations

import json
import os
import platform
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "client"))

from tecs.infra import Ledger, ObjectStore                      # noqa: E402
from tecs.models import AesOnly, AesSig, FabricOnly, Proposed    # noqa: E402
from tecs.primitives import EcdsaP256Signer, Ed25519Signer, RsaPssSigner  # noqa: E402

RESULTS = Path(os.environ.get("TECS_RESULTS", HERE.parent / "results"))
RESULTS.mkdir(parents=True, exist_ok=True)
OWNER_PORT = int(os.environ.get("TECS_OWNER_PORT", 3001))     # Org1 User1 sidecar
INSIDER_PORT = int(os.environ.get("TECS_INSIDER_PORT", 3002))  # Org2 User1 sidecar

SIZES = {"1KB": 1 << 10, "10KB": 10 << 10, "100KB": 100 << 10, "1MB": 1 << 20, "10MB": 10 << 20,
         "100MB": 100 << 20}


def new_store(tag: str) -> ObjectStore:
    root = Path(os.environ.get("TECS_STORE", tempfile.gettempdir())) / f"tecs-store-{tag}"
    st = ObjectStore(root)
    st.clear()
    return st


def make_models(store: ObjectStore, ledger: Ledger, batch_size: int = 64, include_batched=True):
    """The six models (M6 in single and batched mode) over one store and ledger."""
    ms = [AesOnly(store), AesSig(store, Ed25519Signer()), AesSig(store, EcdsaP256Signer()),
          AesSig(store, RsaPssSigner()), FabricOnly(store, ledger)]
    p = Proposed(store, ledger)
    ms.append(p)
    if include_batched:
        ms.append(Proposed(store, ledger, signer=p.signer, kek=p.kek, batch_size=batch_size,
                           batch_timeout=0.25, register=False))
    return ms


def environment() -> dict:
    import cryptography
    import psutil
    from cryptography.hazmat.backends.openssl.backend import backend
    return {
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "openssl": backend.openssl_version_text(),
        "os": platform.platform(),
        "cpu": platform.processor() or platform.machine(),
        "cpu_count": psutil.cpu_count(logical=True),
        "ram_gb": round(psutil.virtual_memory().total / 2 ** 30, 1),
        "fabric": "2.5 (native processes: 2 orgs x 1 peer, 3 Raft orderers, BatchTimeout 250 ms)",
    }


def save_json(name: str, obj) -> Path:
    p = RESULTS / name
    p.write_text(json.dumps(obj, indent=2))
    return p
