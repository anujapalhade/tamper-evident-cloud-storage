#!/usr/bin/env bash
# Native Hyperledger Fabric v2.5 network for the tamper-evident storage framework.
#   2 peer organisations (Org1, Org2), 3 Raft orderers, channel "tecs",
#   ManifestCC chaincode run as an external service (no Docker needed).
#
# Usage:  ./network.sh up | deploy | cc | down | status   (cc = restart chaincode server)
# Needs:  FABRIC_HOME pointing to an extracted Fabric 2.5 release
#         (folders bin/, config/, builders/ccaas/). Default: ./fabric
set -euo pipefail
cd "$(dirname "$0")"
NET=$(pwd)
FABRIC_HOME=${FABRIC_HOME:-$NET/fabric}
BIN=$FABRIC_HOME/bin
export PATH=$BIN:$PATH
CRYPTO=$NET/crypto
DATA=$NET/data
LOGS=$NET/logs
CHANNEL=tecs
CC_NAME=manifestcc
CC_LABEL=manifestcc_1.0
CC_ADDR=127.0.0.1:9999
CC_DIR=$NET/../chaincode/manifestcc
ORD_TLS_CA=$CRYPTO/ordererOrganizations/example.com/tlsca/tlsca.example.com-cert.pem

wait_port() {  # host:port, seconds
  local hp=$1 t=${2:-30}
  for _ in $(seq 1 "$t"); do
    (echo > /dev/tcp/${hp%:*}/${hp#*:}) 2>/dev/null && return 0
    sleep 1
  done
  echo "timeout waiting for $hp" >&2; return 1
}

start_bg() {  # name, command...
  local name=$1; shift
  nohup "$@" > "$LOGS/$name.log" 2>&1 &
  echo $! > "$DATA/$name.pid"
}

orderer_env() {  # n listen-port admin-port ops-port
  local n=$1 p=$2 a=$3 o=$4
  local d=$CRYPTO/ordererOrganizations/example.com/orderers/orderer$n.example.com
  echo FABRIC_CFG_PATH=$FABRIC_HOME/config \
    ORDERER_GENERAL_LISTENADDRESS=0.0.0.0 ORDERER_GENERAL_LISTENPORT=$p \
    ORDERER_GENERAL_LOCALMSPID=OrdererMSP ORDERER_GENERAL_LOCALMSPDIR=$d/msp \
    ORDERER_GENERAL_TLS_ENABLED=true \
    ORDERER_GENERAL_TLS_PRIVATEKEY=$d/tls/server.key \
    ORDERER_GENERAL_TLS_CERTIFICATE=$d/tls/server.crt \
    ORDERER_GENERAL_TLS_ROOTCAS=[$d/tls/ca.crt] \
    ORDERER_GENERAL_CLUSTER_CLIENTCERTIFICATE=$d/tls/server.crt \
    ORDERER_GENERAL_CLUSTER_CLIENTPRIVATEKEY=$d/tls/server.key \
    ORDERER_GENERAL_CLUSTER_ROOTCAS=[$d/tls/ca.crt] \
    ORDERER_GENERAL_BOOTSTRAPMETHOD=none \
    ORDERER_CHANNELPARTICIPATION_ENABLED=true \
    ORDERER_ADMIN_LISTENADDRESS=127.0.0.1:$a \
    ORDERER_ADMIN_TLS_ENABLED=true \
    ORDERER_ADMIN_TLS_PRIVATEKEY=$d/tls/server.key \
    ORDERER_ADMIN_TLS_CERTIFICATE=$d/tls/server.crt \
    ORDERER_ADMIN_TLS_ROOTCAS=[$d/tls/ca.crt] \
    ORDERER_ADMIN_TLS_CLIENTAUTHREQUIRED=true \
    ORDERER_ADMIN_TLS_CLIENTROOTCAS=[$d/tls/ca.crt] \
    ORDERER_FILELEDGER_LOCATION=$DATA/orderer$n \
    ORDERER_CONSENSUS_WALDIR=$DATA/orderer$n/etcdraft/wal \
    ORDERER_CONSENSUS_SNAPDIR=$DATA/orderer$n/etcdraft/snapshot \
    ORDERER_OPERATIONS_LISTENADDRESS=127.0.0.1:$o \
    ORDERER_METRICS_PROVIDER=disabled
}

peer_cfg_dir() {  # org -> folder with a core.yaml whose external builder points at ccaas
  local org=$1 dir=$DATA/cfg-$1
  mkdir -p "$dir"
  sed "s#/opt/hyperledger/ccaas_builder#$FABRIC_HOME/builders/ccaas#" \
      "$FABRIC_HOME/config/core.yaml" > "$dir/core.yaml"
  echo "$dir"
}

peer_env() {  # org(1|2) port cc-port ops-port
  local o=$1 p=$2 c=$3 ops=$4
  local d=$CRYPTO/peerOrganizations/org$o.example.com/peers/peer0.org$o.example.com
  echo FABRIC_CFG_PATH=$(peer_cfg_dir org$o) \
    CORE_PEER_ID=peer0.org$o.example.com \
    CORE_PEER_ADDRESS=localhost:$p CORE_PEER_LISTENADDRESS=0.0.0.0:$p \
    CORE_PEER_CHAINCODEADDRESS=localhost:$c CORE_PEER_CHAINCODELISTENADDRESS=0.0.0.0:$c \
    CORE_PEER_GOSSIP_BOOTSTRAP=localhost:$p CORE_PEER_GOSSIP_EXTERNALENDPOINT=localhost:$p \
    CORE_PEER_LOCALMSPID=Org${o}MSP CORE_PEER_MSPCONFIGPATH=$d/msp \
    CORE_PEER_TLS_ENABLED=true CORE_PEER_TLS_CERT_FILE=$d/tls/server.crt \
    CORE_PEER_TLS_KEY_FILE=$d/tls/server.key CORE_PEER_TLS_ROOTCERT_FILE=$d/tls/ca.crt \
    CORE_PEER_FILESYSTEMPATH=$DATA/peer0org$o \
    CORE_LEDGER_SNAPSHOTS_ROOTDIR=$DATA/peer0org$o/snapshots \
    CORE_OPERATIONS_LISTENADDRESS=127.0.0.1:$ops CORE_METRICS_PROVIDER=disabled \
    CORE_VM_ENDPOINT= CORE_CHAINCODE_EXECUTETIMEOUT=60s
}

admin_env() {  # org(1|2): env for running peer CLI as that org's admin
  local o=$1 p
  [ "$o" = 1 ] && p=7051 || p=9051
  local base=$CRYPTO/peerOrganizations/org$o.example.com
  echo FABRIC_CFG_PATH=$(peer_cfg_dir org$o) CORE_PEER_TLS_ENABLED=true \
    CORE_PEER_LOCALMSPID=Org${o}MSP \
    CORE_PEER_TLS_ROOTCERT_FILE=$base/peers/peer0.org$o.example.com/tls/ca.crt \
    CORE_PEER_MSPCONFIGPATH=$base/users/Admin@org$o.example.com/msp \
    CORE_PEER_ADDRESS=localhost:$p
}

up() {
  mkdir -p "$DATA" "$LOGS" "$NET/artifacts"
  echo "== generating crypto material and channel block"
  cryptogen generate --config=crypto-config.yaml --output="$CRYPTO" > /dev/null
  FABRIC_CFG_PATH=$NET configtxgen -profile TecsChannel -channelID $CHANNEL \
      -outputBlock "$NET/artifacts/$CHANNEL.block" 2> "$LOGS/configtxgen.log"

  echo "== starting 3 Raft orderers"
  start_bg orderer1 env $(orderer_env 1 7050 7053 8443) orderer
  start_bg orderer2 env $(orderer_env 2 8050 8053 8444) orderer
  start_bg orderer3 env $(orderer_env 3 9050 9053 8445) orderer
  for a in 7053 8053 9053; do wait_port 127.0.0.1:$a; done
  for n in 1 2 3; do
    local d=$CRYPTO/ordererOrganizations/example.com/orderers/orderer$n.example.com
    local a=$((6053 + n * 1000))
    osnadmin channel join --channelID $CHANNEL --config-block "$NET/artifacts/$CHANNEL.block" \
      -o localhost:$a --ca-file "$ORD_TLS_CA" \
      --client-cert "$d/tls/server.crt" --client-key "$d/tls/server.key" > /dev/null
  done

  echo "== starting peers"
  start_bg peer0org1 env $(peer_env 1 7051 7052 9444) peer node start
  start_bg peer0org2 env $(peer_env 2 9051 9052 9445) peer node start
  wait_port 127.0.0.1:7051; wait_port 127.0.0.1:9051
  sleep 3
  for o in 1 2; do
    for _ in $(seq 1 10); do
      env $(admin_env $o) peer channel join -b "$NET/artifacts/$CHANNEL.block" \
        > "$LOGS/join$o.log" 2>&1 && break
      sleep 2
    done
  done
  echo "== network is up (channel $CHANNEL)"
}

start_chaincode() {  # package-id
  pushd "$CC_DIR" > /dev/null
  CHAINCODE_ID=$1 CHAINCODE_SERVER_ADDRESS=$CC_ADDR \
    nohup node node_modules/.bin/fabric-chaincode-node server \
      --chaincode-address=$CC_ADDR --chaincode-id="$1" \
      < /dev/null > "$LOGS/chaincode.log" 2>&1 &
  echo $! > "$DATA/chaincode.pid"
  popd > /dev/null
  wait_port $CC_ADDR
}

deploy() {
  echo "== packaging $CC_NAME as chaincode-as-a-service"
  local pkg=$NET/artifacts/$CC_NAME.tgz tmp
  tmp=$(mktemp -d)
  printf '{"address":"%s","dial_timeout":"10s","tls_required":false}' "$CC_ADDR" > "$tmp/connection.json"
  printf '{"type":"ccaas","label":"%s"}' "$CC_LABEL" > "$tmp/metadata.json"
  tar -C "$tmp" -czf "$tmp/code.tar.gz" connection.json
  tar -C "$tmp" -czf "$pkg" metadata.json code.tar.gz
  rm -rf "$tmp"

  for o in 1 2; do
    env $(admin_env $o) peer lifecycle chaincode install "$pkg" > "$LOGS/install$o.log" 2>&1 || true
  done
  local pkgid
  pkgid=$(env $(admin_env 1) peer lifecycle chaincode queryinstalled \
          | sed -n "s/^Package ID: \(${CC_LABEL}:[0-9a-f]*\), Label.*/\1/p" | head -1)
  echo "   package id: $pkgid"
  echo "$pkgid" > "$NET/artifacts/package_id"

  echo "== starting chaincode server on $CC_ADDR"
  start_chaincode "$pkgid"

  local org2tls=$CRYPTO/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt
  local org1tls=$CRYPTO/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt
  for o in 1 2; do
    env $(admin_env $o) peer lifecycle chaincode approveformyorg -o localhost:7050 \
      --tls --cafile "$ORD_TLS_CA" --channelID $CHANNEL --name $CC_NAME --version 1.0 \
      --package-id "$pkgid" --sequence 1 > "$LOGS/approve$o.log" 2>&1
  done
  env $(admin_env 1) peer lifecycle chaincode commit -o localhost:7050 --tls --cafile "$ORD_TLS_CA" \
    --channelID $CHANNEL --name $CC_NAME --version 1.0 --sequence 1 \
    --peerAddresses localhost:7051 --tlsRootCertFiles "$org1tls" \
    --peerAddresses localhost:9051 --tlsRootCertFiles "$org2tls" > "$LOGS/commit.log" 2>&1
  sleep 3
  env $(admin_env 1) peer lifecycle chaincode querycommitted --channelID $CHANNEL --name $CC_NAME
  echo "== $CC_NAME deployed"
}

down() {
  for f in "$DATA"/*.pid; do
    [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
  done
  pkill -f "chaincode-id=${CC_LABEL}" 2>/dev/null || true
  sleep 2
  rm -rf "$DATA" "$CRYPTO" "$NET/artifacts" "$LOGS"
  echo "== network removed"
}

status() {
  for f in "$DATA"/*.pid; do
    [ -f "$f" ] || continue
    local n; n=$(basename "$f" .pid)
    kill -0 "$(cat "$f")" 2>/dev/null && echo "$n: running" || echo "$n: STOPPED"
  done
}

case "${1:-}" in
  up) up ;;
  deploy) deploy ;;
  cc) start_chaincode "$(cat "$NET/artifacts/package_id")" ;;
  down) down ;;
  status) status ;;
  *) echo "usage: $0 up|deploy|cc|down|status"; exit 1 ;;
esac
