"""Cryptographic building blocks: AES-256-GCM, SHA-256, Ed25519, ECDSA-P256,
RSA-2048-PSS, JCS canonical JSON and RFC 6962 Merkle trees.

Every primitive uses the `cryptography` package (OpenSSL backend), so the
comparison between signature schemes is not distorted by library differences.
"""
from __future__ import annotations

import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12          # 96-bit GCM nonce, as recommended by NIST SP 800-38D
KEY_LEN = 32            # AES-256


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---------------------------------------------------------------- AES-GCM
def gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None,
                nonce: bytes | None = None) -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext||tag)."""
    nonce = nonce if nonce is not None else os.urandom(NONCE_LEN)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def gcm_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes | None = None) -> bytes:
    """Raises InvalidTag if the ciphertext, tag, nonce or AAD was changed."""
    return AESGCM(key).decrypt(nonce, ct_tag, aad)


def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


# ---------------------------------------------------------------- JCS
def canonical(obj) -> bytes:
    """RFC 8785 canonical JSON for manifests (objects, strings, integers).

    Matches lib/util.js canonicalize() in the chaincode byte for byte:
    sorted keys, no whitespace, UTF-8, and ensure_ascii=False so non-ASCII
    characters are emitted as-is (JCS requirement)."""
    def check(o):
        if isinstance(o, bool) or o is None or isinstance(o, str):
            return
        if isinstance(o, int):
            if abs(o) > 2 ** 53 - 1:
                raise ValueError("integer outside the I-JSON safe range")
            return
        if isinstance(o, dict):
            for k, v in o.items():
                if not isinstance(k, str):
                    raise ValueError("JSON keys must be strings")
                check(v)
            return
        if isinstance(o, list):
            for v in o:
                check(v)
            return
        raise ValueError(f"type {type(o).__name__} is not allowed in a manifest")
    check(obj)
    # sort_keys sorts by Python code points; for the ASCII field names used in
    # manifests this equals JCS's UTF-16 ordering.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------- signatures
class Signer:
    """Common interface for the signature schemes compared in the paper."""
    name = ""

    def sign(self, msg: bytes) -> bytes: ...
    def verify(self, msg: bytes, sig: bytes) -> bool: ...
    def public_bytes(self) -> bytes: ...


class Ed25519Signer(Signer):
    name = "Ed25519"

    def __init__(self, sk: ed25519.Ed25519PrivateKey | None = None):
        self.sk = sk or ed25519.Ed25519PrivateKey.generate()
        self.pk = self.sk.public_key()

    def sign(self, msg):
        return self.sk.sign(msg)

    def verify(self, msg, sig):
        return ed25519_verify(self.public_bytes(), msg, sig)

    def public_bytes(self):
        return self.pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed25519_verify(pk_raw: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pk_raw).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


class EcdsaP256Signer(Signer):
    name = "ECDSA-P256"

    def __init__(self):
        self.sk = ec.generate_private_key(ec.SECP256R1())
        self.pk = self.sk.public_key()

    def sign(self, msg):
        return self.sk.sign(msg, ec.ECDSA(hashes.SHA256()))

    def verify(self, msg, sig):
        try:
            self.pk.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False

    def public_bytes(self):
        return self.pk.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class RsaPssSigner(Signer):
    name = "RSA-2048-PSS"

    def __init__(self):
        self.sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pk = self.sk.public_key()
        self._pad = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

    def sign(self, msg):
        return self.sk.sign(msg, self._pad, hashes.SHA256())

    def verify(self, msg, sig):
        try:
            self.pk.verify(sig, msg, self._pad, hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    def public_bytes(self):
        return self.pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


# ---------------------------------------------------------------- Merkle (RFC 6962)
def _leaf(d: bytes) -> bytes:
    return sha256(b"\x00" + d)


def _node(l: bytes, r: bytes) -> bytes:
    return sha256(b"\x01" + l + r)


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(digests: list[bytes]) -> bytes:
    if not digests:
        return sha256(b"")
    if len(digests) == 1:
        return _leaf(digests[0])
    k = _split(len(digests))
    return _node(merkle_root(digests[:k]), merkle_root(digests[k:]))


def merkle_proof(digests: list[bytes], index: int) -> list[bytes]:
    """RFC 6962 audit path for leaf `index` (bottom-up order)."""
    n = len(digests)
    if n <= 1:
        return []
    k = _split(n)
    if index < k:
        return merkle_proof(digests[:k], index) + [merkle_root(digests[k:])]
    return merkle_proof(digests[k:], index - k) + [merkle_root(digests[:k])]


def merkle_verify(d: bytes, index: int, n: int, proof: list[bytes], root: bytes) -> bool:
    """Recomputes the root from a leaf digest and its audit path."""
    def rec(idx, size, path):
        if size == 1:
            if path:
                raise ValueError("proof too long")
            return _leaf(d)
        k = _split(size)
        if not path:
            raise ValueError("proof too short")
        sibling, rest = path[-1], path[:-1]
        if idx < k:
            return _node(rec(idx, k, rest), sibling)
        return _node(sibling, rec(idx - k, size - k, rest))
    try:
        return 0 <= index < n and rec(index, n, list(proof)) == root
    except ValueError:
        return False


__all__ = [
    "InvalidTag", "NONCE_LEN", "KEY_LEN", "sha256", "gcm_encrypt", "gcm_decrypt", "new_key",
    "canonical", "Signer", "Ed25519Signer", "EcdsaP256Signer", "RsaPssSigner", "ed25519_verify",
    "merkle_root", "merkle_proof", "merkle_verify",
]
