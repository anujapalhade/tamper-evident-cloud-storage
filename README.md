# Tamper-evident cloud storage with AES-GCM, Ed25519 and Hyperledger Fabric

Code for the paper *"A Verifiable AES-GCM, Ed25519 and Hyperledger Fabric Framework
for Tamper-Evident Cloud Storage: Design, Implementation and Comparative Evaluation"*
(A. Palhade, P. Vikhar).

Everything runs as ordinary processes on **Linux or Windows 10/11 with WSL2 (Ubuntu)**.
**Docker is not needed.**

## Folder layout

| Folder | What it contains |
|---|---|
| `network/` | `network.sh` brings up Fabric 2.5: 2 organisations, 3 Raft orderers, channel `tecs` |
| `chaincode/manifestcc/` | ManifestCC chaincode (Node.js): RegisterKey, Anchor, AnchorBatch, GetLatest, LogAccess |
| `gateway/` | Small Node.js HTTP sidecar around the Fabric Gateway (one per client identity) |
| `client/tecs/` | Python library: `primitives.py` (crypto, JCS, Merkle), `infra.py` (object store, ledger client), `models.py` (M1–M6) |
| `experiments/` | `exp_micro.py` (E0), `exp_latency.py` (E1), `exp_scale.py` (E2, E3), `exp_attacks.py` (E4), `analyze.py` (statistics and figures) |
| `results/` | CSV output of every experiment (the numbers used in the paper) |
| `figs/` | Black-and-white figures (SVG + 600-dpi PNG) |

## 1. One-time setup (Ubuntu or WSL2)

```bash
sudo apt update && sudo apt install -y python3 python3-pip nodejs npm curl git
# Node.js 18 or newer is required:  node -v

# Fabric 2.5 binaries (peer, orderer, cryptogen, configtxgen, osnadmin + ccaas builder)
cd network
curl -sSLO https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh
chmod +x install-fabric.sh
./install-fabric.sh --fabric-version 2.5.12 binary
mkdir -p fabric && mv bin config builders fabric/ 2>/dev/null || true
cd ..

# Node and Python dependencies
(cd chaincode/manifestcc && npm install)
(cd gateway && npm install)
pip3 install -r requirements.txt
```

After this, `network/fabric/` must contain `bin/`, `config/` and `builders/ccaas/`.
If your Fabric files are somewhere else, run `export FABRIC_HOME=/path/to/fabric` instead.

## 2. Start the network and the chaincode

```bash
cd network
./network.sh up        # crypto material, 3 orderers, 2 peers, channel "tecs"
./network.sh deploy    # package, install, approve, commit and start ManifestCC
./network.sh status    # every component should say "running"
cd ..
```

## 3. Start the two gateway sidecars

```bash
cd gateway
ORG=1 PORT=3001 nohup node server.js > ../network/logs/gw1.log 2>&1 &   # Org1 user = data owner
ORG=2 PORT=3002 nohup node server.js > ../network/logs/gw2.log 2>&1 &   # Org2 user = insider
curl -s localhost:3001/health
cd ..
```

## 4. Run the experiments

```bash
cd experiments
python3 exp_micro.py                 # E0  signature + AES-GCM micro-benchmarks   (~2 min)
python3 exp_latency.py               # E1  latency, 1 KB to 100 MB, all models   (~8 min)
python3 exp_scale.py --only e3       # E3  Merkle batch size 1..512              (~3 min)
python3 exp_scale.py --only e2       # E2  1..200 concurrent clients            (~5 min)
python3 exp_attacks.py               # E4  attacks A1-A6, 1000 trials each      (~8 min)
python3 analyze.py                   # statistics + Fig. 3 to Fig. 6
```

Run the experiments **one at a time**. They measure time, so running two together
distorts both. Close other heavy programs while they run.

## 5. Stop everything

```bash
pkill -f "node server.js"
cd network && ./network.sh down
```

## Using the library in your own code

```python
from tecs.infra import ObjectStore, Ledger
from tecs.models import Proposed, VerificationError

store = ObjectStore("/tmp/my-cloud")            # stands in for the cloud provider
client = Proposed(store, Ledger(3001))          # registers an Ed25519 key on first use
client.put("report.pdf", open("report.pdf", "rb").read())
data = client.get("report.pdf")                 # hash, signature, ledger and GCM checks
client.flush_logs()                             # write the access log to the ledger
```

Batched mode: `Proposed(store, Ledger(3001), batch_size=64, batch_timeout=0.25)`.

## Troubleshooting

- **`address already in use`** → a previous run is still alive. Run `./network.sh down`,
  then `pkill -f fabric-chaincode-node; pkill -f "node server.js"`.
- **`endorsement timeout`** → the chaincode service stopped. Run `./network.sh cc`.
- **Ports used:** 7050/8050/9050 (orderers), 7053/8053/9053 (orderer admin),
  7051/9051 (peers), 9999 (chaincode), 3001/3002 (sidecars).
