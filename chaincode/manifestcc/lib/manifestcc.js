'use strict';
/*
 * ManifestCC: anchors signed file manifests with version and freshness checks.
 *
 * State layout
 *   KEY~<owner>            {pk, fp, ts}                registered Ed25519 key
 *   REC~<fileID>           {v, d, sig, fp, owner, root, txid}
 *   NONCE~<owner>~<nonce>  "1"                         used GCM nonces
 *   ROOT~<root>            {n, owner, txid}            batch roots
 *   PLAIN~<fileID>         {v, h, txid}                baseline M5 (Fabric-only)
 *   log~<fileID>~<txid>    {reader, v, outcome, ts}    access log (composite key)
 *
 * The owner of a file is "<mspid>/<first 16 hex of SHA-256(client id)>", so it is
 * derived from the caller's MSP certificate and cannot be chosen by the caller.
 */
const { Contract } = require('fabric-contract-api');
const { canonicalize, sha256, ed25519Verify, merkleRoot } = require('./util');

const MANIFEST_FIELDS = ['f', 'hc', 'n', 'owner', 'prev', 'size', 'ts', 'v'];

class ManifestCC extends Contract {
    constructor() {
        super('ManifestCC');
    }

    _owner(ctx) {
        const id = ctx.clientIdentity.getID();
        const mspid = ctx.clientIdentity.getMSPID();
        return mspid + '/' + sha256(Buffer.from(id)).toString('hex').slice(0, 16);
    }

    async _get(ctx, key) {
        const raw = await ctx.stub.getState(key);
        return raw && raw.length ? JSON.parse(raw.toString()) : null;
    }

    async _put(ctx, key, obj) {
        await ctx.stub.putState(key, Buffer.from(JSON.stringify(obj)));
    }

    // Returns the owner string the caller must put in its manifests.
    async WhoAmI(ctx) {
        return this._owner(ctx);
    }

    // Binds an Ed25519 public key (hex, 32 bytes) to the caller's MSP identity.
    // A second call is refused unless rotate == "true".
    async RegisterKey(ctx, pkHex, rotate) {
        const owner = this._owner(ctx);
        const pk = Buffer.from(pkHex, 'hex');
        if (pk.length !== 32) {
            throw new Error('E_KEY_FORMAT: Ed25519 public key must be 32 bytes');
        }
        const existing = await this._get(ctx, 'KEY~' + owner);
        if (existing && existing.pk !== pkHex && rotate !== 'true') {
            throw new Error('E_KEY_EXISTS: a key is already registered for ' + owner);
        }
        const fp = sha256(pk).toString('hex').slice(0, 16);
        await this._put(ctx, 'KEY~' + owner, { pk: pkHex, fp, ts: this._ts(ctx) });
        return JSON.stringify({ owner, fp });
    }

    async GetKey(ctx, owner) {
        const k = await this._get(ctx, 'KEY~' + owner);
        if (!k) {
            throw new Error('E_NO_KEY: no key registered for ' + owner);
        }
        return JSON.stringify(k);
    }

    _ts(ctx) {
        const t = ctx.stub.getTxTimestamp();
        return Number(t.seconds) * 1000 + Math.floor(t.nanos / 1e6);
    }

    // Parses a manifest, insists it is in canonical form and has exactly the
    // expected fields, and returns {m, bytes, digest}.
    _parseManifest(manifestStr) {
        let m;
        try {
            m = JSON.parse(manifestStr);
        } catch (e) {
            throw new Error('E_MANIFEST_JSON: manifest is not valid JSON');
        }
        const keys = Object.keys(m).sort();
        if (keys.join(',') !== MANIFEST_FIELDS.join(',')) {
            throw new Error('E_MANIFEST_FIELDS: unexpected manifest fields');
        }
        if (canonicalize(m) !== manifestStr) {
            throw new Error('E_MANIFEST_CANON: manifest is not in JCS canonical form');
        }
        if (!Number.isSafeInteger(m.v) || m.v < 1) {
            throw new Error('E_MANIFEST_VERSION: version must be a positive integer');
        }
        const bytes = Buffer.from(manifestStr, 'utf8');
        return { m, bytes, digest: sha256(bytes) };
    }

    // The four write-time checks of Section 4. `pending` holds records written
    // earlier in the same transaction (Fabric does not read its own writes).
    async _check(ctx, owner, key, entry, pending, pendingNonces) {
        const { m, bytes, digest } = this._parseManifest(entry.m);
        // (1) caller identity matches the manifest owner
        if (m.owner !== owner) {
            throw new Error('E_OWNER: caller ' + owner + ' is not manifest owner ' + m.owner);
        }
        // (2) signature verifies under the owner's registered key
        const sig = Buffer.from(entry.sig, 'base64');
        if (!ed25519Verify(Buffer.from(key.pk, 'hex'), bytes, sig)) {
            throw new Error('E_SIG: signature does not verify for ' + m.f + ' v' + m.v);
        }
        // (3) version is exactly stored + 1 and chains to the stored digest
        const rec = pending.has(m.f) ? pending.get(m.f) : await this._get(ctx, 'REC~' + m.f);
        const expectV = rec ? rec.v + 1 : 1;
        const expectPrev = rec ? rec.d : '';
        if (rec && rec.owner !== owner) {
            throw new Error('E_OWNER: file ' + m.f + ' belongs to ' + rec.owner);
        }
        if (m.v !== expectV || m.prev !== expectPrev) {
            throw new Error('E_VERSION: ' + m.f + ' expected v' + expectV + ', got v' + m.v);
        }
        // (4) nonce never used before by this owner
        const nk = 'NONCE~' + owner + '~' + m.n;
        if (pendingNonces.has(nk) || (await ctx.stub.getState(nk)).length) {
            throw new Error('E_NONCE: nonce reused by ' + owner);
        }
        pendingNonces.add(nk);
        return { m, digest, sig: entry.sig, fp: key.fp };
    }

    async _ownerKey(ctx, owner) {
        const key = await this._get(ctx, 'KEY~' + owner);
        if (!key) {
            throw new Error('E_NO_KEY: register a key before anchoring');
        }
        return key;
    }

    // Single-file anchoring (one transaction per file).
    async Anchor(ctx, manifestStr, sigB64) {
        const owner = this._owner(ctx);
        const key = await this._ownerKey(ctx, owner);
        const c = await this._check(ctx, owner, key, { m: manifestStr, sig: sigB64 }, new Map(), new Set());
        const txid = ctx.stub.getTxID();
        const rec = { v: c.m.v, d: c.digest.toString('hex'), sig: c.sig, fp: c.fp, owner, root: '', txid };
        await this._put(ctx, 'REC~' + c.m.f, rec);
        await ctx.stub.putState('NONCE~' + owner + '~' + c.m.n, Buffer.from('1'));
        return JSON.stringify({ f: c.m.f, v: c.m.v, d: rec.d, txid });
    }

    // Batched anchoring: entriesJson = [{m, sig}, ...]; rootHex must equal the
    // RFC 6962 root over the manifest digests in the given order.
    async AnchorBatch(ctx, rootHex, entriesJson) {
        const owner = this._owner(ctx);
        const key = await this._ownerKey(ctx, owner);
        const entries = JSON.parse(entriesJson);
        if (!Array.isArray(entries) || entries.length === 0) {
            throw new Error('E_BATCH: empty batch');
        }
        const pending = new Map();
        const pendingNonces = new Set();
        const checked = [];
        for (const e of entries) {
            const c = await this._check(ctx, owner, key, e, pending, pendingNonces);
            const rec = { v: c.m.v, d: c.digest.toString('hex'), sig: c.sig, fp: c.fp, owner, root: rootHex };
            pending.set(c.m.f, rec);
            checked.push(c);
        }
        const root = merkleRoot(checked.map(c => c.digest)).toString('hex');
        if (root !== rootHex) {
            throw new Error('E_ROOT: Merkle root does not match the batch');
        }
        const txid = ctx.stub.getTxID();
        for (const [f, rec] of pending) {
            rec.txid = txid;
            await this._put(ctx, 'REC~' + f, rec);
        }
        for (const nk of pendingNonces) {
            await ctx.stub.putState(nk, Buffer.from('1'));
        }
        await this._put(ctx, 'ROOT~' + rootHex, { n: entries.length, owner, txid });
        return JSON.stringify({ root: rootHex, n: entries.length, txid });
    }

    async GetLatest(ctx, fileID) {
        const rec = await this._get(ctx, 'REC~' + fileID);
        if (!rec) {
            throw new Error('E_NOT_FOUND: ' + fileID);
        }
        return JSON.stringify(rec);
    }

    async GetRoot(ctx, rootHex) {
        const r = await this._get(ctx, 'ROOT~' + rootHex);
        if (!r) {
            throw new Error('E_NOT_FOUND: root ' + rootHex);
        }
        return JSON.stringify(r);
    }

    // Access log: one entry per verified read (outcome = OK or a reason code).
    async LogAccess(ctx, fileID, version, outcome) {
        const txid = ctx.stub.getTxID();
        const key = ctx.stub.createCompositeKey('log', [fileID, txid]);
        await this._put(ctx, key, { reader: this._owner(ctx), v: Number(version), outcome, ts: this._ts(ctx) });
        return txid;
    }

    // Several log entries in one transaction: entriesJson = [{f, v, outcome}, ...]
    async LogAccessBatch(ctx, entriesJson) {
        const txid = ctx.stub.getTxID();
        const reader = this._owner(ctx);
        const ts = this._ts(ctx);
        const entries = JSON.parse(entriesJson);
        for (let i = 0; i < entries.length; i++) {
            const e = entries[i];
            const key = ctx.stub.createCompositeKey('log', [e.f, txid + '.' + i]);
            await this._put(ctx, key, { reader, v: Number(e.v), outcome: e.outcome, ts });
        }
        return String(entries.length);
    }

    async GetAccessLog(ctx, fileID) {
        const it = await ctx.stub.getStateByPartialCompositeKey('log', [fileID]);
        const out = [];
        let r = await it.next();
        while (!r.done) {
            out.push(JSON.parse(r.value.value.toString()));
            r = await it.next();
        }
        await it.close();
        return JSON.stringify(out);
    }

    // ---- Baseline M5 (Fabric-only): stores a plaintext hash with no owner,
    // signature or version checks beyond Fabric's own endorsement.
    async PutPlain(ctx, fileID, hashHex) {
        const prev = await this._get(ctx, 'PLAIN~' + fileID);
        const rec = { v: prev ? prev.v + 1 : 1, h: hashHex, txid: ctx.stub.getTxID() };
        await this._put(ctx, 'PLAIN~' + fileID, rec);
        return JSON.stringify(rec);
    }

    async GetPlain(ctx, fileID) {
        const rec = await this._get(ctx, 'PLAIN~' + fileID);
        if (!rec) {
            throw new Error('E_NOT_FOUND: ' + fileID);
        }
        return JSON.stringify(rec);
    }
}

module.exports = ManifestCC;
