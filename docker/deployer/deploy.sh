#!/bin/sh
# ---------------------------------------------------------------------------------------
# LOCAL DEVELOPMENT ONLY. NOT FOR PRODUCTION (see docs/DEPLOYMENT.md for a public network).
# Deploys the v3 BdnsRegistry + BdnsRegistrar to the compose Anvil node using Anvil's
# publicly documented test accounts, derived from the well-known mnemonic below. Those keys
# are public; anyone can spend from them on any real network. The script refuses to run
# unless chain id is 31337 (Anvil).
# ---------------------------------------------------------------------------------------
set -eu

RPC="${RPC_URL:-http://anvil:8545}"
OUT="${SHARED_DIR:-/shared}"
MNEMONIC="test test test test test test test test test test test junk"

echo "waiting for $RPC ..."
i=0
until cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "anvil not reachable" >&2; exit 1; }
  sleep 1
done

CHAIN_ID="$(cast chain-id --rpc-url "$RPC")"
if [ "$CHAIN_ID" != "31337" ]; then
  echo "refusing to deploy with public dev keys to chain $CHAIN_ID (expected 31337)" >&2
  exit 1
fi

DEPLOYER_KEY="$(cast wallet private-key --mnemonic "$MNEMONIC" --mnemonic-index 0)"
DEMO_KEY="$(cast wallet private-key --mnemonic "$MNEMONIC" --mnemonic-index 1)"
LOG="${TMPDIR:-/tmp}/deploy.log"

DEPLOY_BLOCK="$(cast block-number --rpc-url "$RPC")"
forge script script/DeployV3.s.sol --rpc-url "$RPC" --broadcast --private-key "$DEPLOYER_KEY" \
  | tee "$LOG"
REG="$(sed -n 's/.*BdnsRegistry deployed at \(0x[0-9a-fA-F]\{40\}\).*/\1/p' "$LOG" | tail -n1)"
RAR="$(sed -n 's/.*BdnsRegistrar deployed at \(0x[0-9a-fA-F]\{40\}\).*/\1/p' "$LOG" | tail -n1)"
[ -n "$REG" ] && [ -n "$RAR" ] || { echo "could not find deployed addresses" >&2; exit 1; }
CODE="$(cast code "$REG" --rpc-url "$RPC")"
[ "$CODE" != "0x" ] || { echo "no code at $REG" >&2; exit 1; }
CODE_HASH="$(cast keccak "$CODE")"
echo "registry: $REG  registrar: $RAR  (from block $DEPLOY_BLOCK, code hash $CODE_HASH)"

if [ "${SEED_DEMO:-1}" = "1" ]; then
  # Demo data through the real registrar flow: commit, wait the 60 s minimum (by advancing
  # Anvil's clock), reveal paying rent, then set records as the owner.
  DEMO="$(cast wallet address "$DEMO_KEY")"
  YEAR=31536000
  for label in example ipv6; do
    SALT="$(cast keccak "demo-salt-$label")"
    C="$(cast call "$RAR" "makeCommitment(string,address,bytes32)(bytes32)" "$label" "$DEMO" "$SALT" --rpc-url "$RPC")"
    cast send "$RAR" "commit(bytes32)" "$C" --private-key "$DEMO_KEY" --rpc-url "$RPC" >/dev/null
  done
  cast rpc evm_increaseTime 61 --rpc-url "$RPC" >/dev/null
  cast rpc evm_mine --rpc-url "$RPC" >/dev/null
  for label in example ipv6; do
    SALT="$(cast keccak "demo-salt-$label")"
    PRICE="$(cast call "$RAR" "rentPrice(string,uint256)(uint256)" "$label" "$YEAR" --rpc-url "$RPC" | cut -d' ' -f1)"
    cast send "$RAR" "register(string,uint256,bytes32)" "$label" "$YEAR" "$SALT" \
      --value "$PRICE" --private-key "$DEMO_KEY" --rpc-url "$RPC" >/dev/null
    echo "registered $label.bdns for 1 year ($PRICE wei)"
  done
  set_rrset() { # name type hex-encoded RRset (uint16 length + RDATA per record)
    NODE="$(cast keccak "$1")"
    cast send "$REG" "setRRset(bytes32,uint16,bytes)" "$NODE" "$2" "$3" \
      --private-key "$DEMO_KEY" --rpc-url "$RPC" >/dev/null
    echo "set type $2 on $1"
  }
  set_rrset example.bdns 1 0x0004c000020a                                   # A 192.0.2.10
  set_rrset ipv6.bdns 28 0x001020010db8000000000000000000000010               # AAAA 2001:db8::10
  set_rrset example.bdns 16 0x00100f68656c6c6f2066726f6d2062646e73          # TXT "hello from bdns"
  cast send "$REG" "setSubname(string,string,address)" example.bdns www "$DEMO" \
    --private-key "$DEMO_KEY" --rpc-url "$RPC" >/dev/null
  set_rrset www.example.bdns 5 0x000e076578616d706c650462646e7300          # CNAME example.bdns.
fi

# Atomic writes: consumers never see a half-written file.
printf '%s\n' "$REG" > "$OUT/registry-address.tmp"
mv "$OUT/registry-address.tmp" "$OUT/registry-address"
printf '%s\n' "$CODE_HASH" > "$OUT/registry-codehash.tmp"
mv "$OUT/registry-codehash.tmp" "$OUT/registry-codehash"
cat > "$OUT/config.json.tmp" <<EOF
{
  "rpcUrl": "${PUBLIC_RPC_URL:-http://127.0.0.1:8545}",
  "chainId": $CHAIN_ID,
  "registry": "$REG",
  "registrar": "$RAR",
  "zone": "${ZONE:-bdns}",
  "deployBlock": $DEPLOY_BLOCK
}
EOF
mv "$OUT/config.json.tmp" "$OUT/config.json"
# CSP connect-src for the dashboard, derived from the RPC URL it will use (G-24).
printf "set \$bdns_rpc_origin \"%s\";\n" "$(echo "${PUBLIC_RPC_URL:-http://127.0.0.1:8545}" | sed 's|^\([a-z]*://[^/]*\).*|\1|')" \
  > "$OUT/csp-origin.conf.tmp"
mv "$OUT/csp-origin.conf.tmp" "$OUT/csp-origin.conf"
echo "wrote $OUT/registry-address, registry-codehash, config.json and csp-origin.conf"
