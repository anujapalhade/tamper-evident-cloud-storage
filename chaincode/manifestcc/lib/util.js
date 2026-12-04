'use strict';
/*
 * Helpers shared by ManifestCC: JSON canonicalisation (RFC 8785 subset),
 * SHA-256, Ed25519 verification and RFC 6962 Merkle trees.
 */
const crypto = require('crypto');

// RFC 8785 (JCS) for the value types a manifest uses: objects, strings,
// safe integers, booleans and null. Keys are sorted by UTF-16 code units,
// which is what Array.prototype.sort does on JS strings.
function canonicalize(value) {
    if (value === null || typeof value === 'boolean') {
        return JSON.stringify(value);
    }
    if (typeof value === 'number') {
        if (!Number.isSafeInteger(value)) {
            throw new Error('only safe integers are allowed in a manifest');
        }
        return String(value);
    }
    if (typeof value === 'string') {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
        return '[' + value.map(canonicalize).join(',') + ']';
    }
    if (typeof value === 'object') {
        const keys = Object.keys(value).sort();
        return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
    }
    throw new Error('unsupported type in manifest: ' + typeof value);
}

function sha256(buf) {
    return crypto.createHash('sha256').update(buf).digest();
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function ed25519Verify(publicKeyRaw, message, signature) {
    if (publicKeyRaw.length !== 32 || signature.length !== 64) {
        return false;
    }
    const key = crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, publicKeyRaw]),
        format: 'der',
        type: 'spki',
    });
    try {
        return crypto.verify(null, message, key, signature);
    } catch (e) {
        return false;
    }
}

// RFC 6962 Merkle Tree Hash: leaf = H(0x00 || d), node = H(0x01 || l || r),
// with the split at the largest power of two smaller than n.
function leafHash(d) {
    return sha256(Buffer.concat([Buffer.from([0x00]), d]));
}

function nodeHash(l, r) {
    return sha256(Buffer.concat([Buffer.from([0x01]), l, r]));
}

function largestPow2Below(n) {
    let k = 1;
    while (k * 2 < n) {
        k *= 2;
    }
    return k;
}

function merkleRoot(digests) {
    if (digests.length === 0) {
        return sha256(Buffer.alloc(0));
    }
    if (digests.length === 1) {
        return leafHash(digests[0]);
    }
    const k = largestPow2Below(digests.length);
    return nodeHash(merkleRoot(digests.slice(0, k)), merkleRoot(digests.slice(k)));
}

module.exports = { canonicalize, sha256, ed25519Verify, merkleRoot, leafHash, nodeHash };
