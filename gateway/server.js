'use strict';
/*
 * HTTP sidecar for the Fabric Gateway (Python has no official Gateway SDK).
 *
 *   POST /submit    {"fn": "...", "args": ["..."]}  -> {ok, result, timings}
 *   POST /evaluate  {"fn": "...", "args": ["..."]}  -> {ok, result}
 *   GET  /health
 *
 * One sidecar = one client identity. Start one per org/user, e.g.
 *   ORG=1 PORT=3001 node server.js      (Org1 User1, the data owner)
 *   ORG=2 PORT=3002 node server.js      (Org2 User1, used as the insider)
 * Endorsement is collected from both organisations (MAJORITY policy).
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const grpc = require('@grpc/grpc-js');
const { connect, signers } = require('@hyperledger/fabric-gateway');

const ORG = process.env.ORG || '1';
const USER = process.env.USER_NAME || 'User1';
const PORT = Number(process.env.PORT || 3000 + Number(ORG));
const NET = process.env.NETWORK_DIR || path.join(__dirname, '..', 'network');
const CHANNEL = process.env.CHANNEL || 'tecs';
const CHAINCODE = process.env.CHAINCODE || 'manifestcc';
const PEER_PORT = ORG === '1' ? 7051 : 9051;

const orgDir = path.join(NET, 'crypto', 'peerOrganizations', `org${ORG}.example.com`);
const userMsp = path.join(orgDir, 'users', `${USER}@org${ORG}.example.com`, 'msp');

function firstFile(dir) {
    return path.join(dir, fs.readdirSync(dir)[0]);
}

async function main() {
    const tlsCert = fs.readFileSync(path.join(orgDir, 'peers', `peer0.org${ORG}.example.com`, 'tls', 'ca.crt'));
    const client = new grpc.Client(`localhost:${PEER_PORT}`, grpc.credentials.createSsl(tlsCert), {
        'grpc.ssl_target_name_override': `peer0.org${ORG}.example.com`,
        'grpc.max_send_message_length': 64 * 1024 * 1024,
        'grpc.max_receive_message_length': 64 * 1024 * 1024,
    });
    const identity = {
        mspId: `Org${ORG}MSP`,
        credentials: fs.readFileSync(firstFile(path.join(userMsp, 'signcerts'))),
    };
    const privateKey = crypto.createPrivateKey(fs.readFileSync(firstFile(path.join(userMsp, 'keystore'))));
    const gateway = connect({
        client,
        identity,
        signer: signers.newPrivateKeySigner(privateKey),
        evaluateOptions: () => ({ deadline: Date.now() + 30000 }),
        endorseOptions: () => ({ deadline: Date.now() + 60000 }),
        submitOptions: () => ({ deadline: Date.now() + 60000 }),
        commitStatusOptions: () => ({ deadline: Date.now() + 120000 }),
    });
    const contract = gateway.getNetwork(CHANNEL).getContract(CHAINCODE);
    const td = new TextDecoder();

    async function submit(fn, args) {
        const t0 = process.hrtime.bigint();
        const proposal = contract.newProposal(fn, { arguments: args });
        const tx = await proposal.endorse();
        const t1 = process.hrtime.bigint();
        const commit = await tx.submit();
        const t2 = process.hrtime.bigint();
        const status = await commit.getStatus();
        const t3 = process.hrtime.bigint();
        const ms = (a, b) => Number(b - a) / 1e6;
        return {
            ok: status.successful,
            code: status.code,
            txid: tx.getTransactionId(),
            result: td.decode(tx.getResult()),
            timings: { endorse_ms: ms(t0, t1), order_ms: ms(t1, t2), commit_ms: ms(t2, t3), total_ms: ms(t0, t3) },
        };
    }

    async function evaluate(fn, args) {
        return { ok: true, result: td.decode(await contract.evaluateTransaction(fn, ...args)) };
    }

    function errorText(err) {
        // Chaincode errors arrive in err.details[].message; keep the E_* code.
        const parts = [err.message || String(err)];
        for (const d of err.details || []) {
            parts.push(d.message);
        }
        const joined = parts.join(' | ');
        const m = joined.match(/E_[A-Z_]+[^|]*/);
        return m ? m[0].trim() : joined;
    }

    const server = http.createServer((req, res) => {
        if (req.method === 'GET' && req.url === '/health') {
            res.end(JSON.stringify({ ok: true, org: ORG, user: USER }));
            return;
        }
        let body = '';
        req.on('data', c => { body += c; });
        req.on('end', async () => {
            let out;
            try {
                const { fn, args = [] } = JSON.parse(body || '{}');
                if (req.url === '/submit') {
                    out = await submit(fn, args.map(String));
                } else if (req.url === '/evaluate') {
                    out = await evaluate(fn, args.map(String));
                } else {
                    res.statusCode = 404;
                    out = { ok: false, error: 'unknown path' };
                }
            } catch (err) {
                out = { ok: false, error: errorText(err) };
            }
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify(out));
        });
    });
    server.keepAliveTimeout = 60000;
    server.listen(PORT, '127.0.0.1', () => console.log(`gateway sidecar Org${ORG}/${USER} on :${PORT}`));
}

main().catch(e => { console.error(e); process.exit(1); });
