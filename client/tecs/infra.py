"""Untrusted cloud object store and the Fabric ledger client.

ObjectStore stands in for the cloud storage provider (CSP): it stores bytes
under keys and is deliberately easy to tamper with, so the attack experiments
can act exactly as a malicious CSP would.
"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import threading
from pathlib import Path


class ObjectStore:
    """Directory-backed object store (the untrusted CSP)."""

    def __init__(self, root: str | os.PathLike):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        p = self.root / key
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def put(self, key: str, data: bytes) -> None:
        tmp = self._path(f"{key}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, self._path(key))

    def get(self, key: str) -> bytes:
        return (self.root / key).read_bytes()

    def exists(self, key: str) -> bool:
        return (self.root / key).exists()

    def put_json(self, key: str, obj) -> None:
        self.put(key, json.dumps(obj).encode())

    def get_json(self, key: str):
        return json.loads(self.get(key))

    def copy(self, src: str, dst: str) -> None:
        shutil.copyfile(self.root / src, self._path(dst))

    def clear(self, keep: tuple = ()) -> None:
        """Deletes all objects except the top-level folders named in `keep`."""
        for p in list(self.root.iterdir()) if self.root.exists() else []:
            if p.name in keep:
                continue
            shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True)
        self.root.mkdir(parents=True, exist_ok=True)


class LedgerError(Exception):
    """A chaincode or gateway error; `.code` holds the E_* reason if any."""

    def __init__(self, msg: str):
        super().__init__(msg)
        self.code = msg.split(":")[0] if msg.startswith("E_") else "E_LEDGER"


class Ledger:
    """Talks to one gateway sidecar (= one Fabric client identity) over HTTP.

    One keep-alive connection per thread, so it is safe to share between
    worker threads in the concurrency experiments."""

    def __init__(self, port: int, host: str = "127.0.0.1", timeout: float = 180):
        self.host, self.port, self.timeout = host, port, timeout
        self._local = threading.local()

    def _conn(self) -> http.client.HTTPConnection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            self._local.conn = c
        return c

    def _call(self, path: str, fn: str, args: list) -> dict:
        body = json.dumps({"fn": fn, "args": [str(a) for a in args]})
        for attempt in (1, 2):
            try:
                c = self._conn()
                c.request("POST", path, body, {"Content-Type": "application/json"})
                return json.loads(c.getresponse().read())
            except (http.client.HTTPException, ConnectionError, OSError):
                self._local.conn = None
                if attempt == 2:
                    raise

    def submit(self, fn: str, *args) -> dict:
        """Endorse, order and commit a transaction; returns result and timings."""
        out = self._call("/submit", fn, list(args))
        if not out.get("ok"):
            raise LedgerError(out.get("error") or f"transaction invalid (code {out.get('code')})")
        return out

    def evaluate(self, fn: str, *args) -> str:
        """Query a peer without creating a transaction."""
        out = self._call("/evaluate", fn, list(args))
        if not out.get("ok"):
            raise LedgerError(out.get("error", "evaluate failed"))
        return out["result"]
