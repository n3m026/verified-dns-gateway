#!/bin/sh
# ---------------------------------------------------------------------------------------
# LOCAL DEVELOPMENT ONLY. NOT FOR PRODUCTION.
# Deploys SecureDNSRegistry to the compose Anvil node using Anvil's publicly documented
# test accounts, derived from the well-known mnemonic below. Those keys are public; anyone
# can spend from them on any real network. The script refuses to run unless chain id is
# 31337 (Anvil).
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

DEPLOY_BLOCK="$(cast block-number --rpc-url "$RPC")"
forge script script/Deploy.s.sol --rpc-url "$RPC" --broadcast --private-key "$DEPLOYER_KEY" \
  | tee /tmp/deploy.log
ADDR="$(sed -n 's/.*SecureDNSRegistry deployed at \(0x[0-9a-fA-F]\{40\}\).*/\1/p' /tmp/deploy.log | tail -n1)"
[ -n "$ADDR" ] || { echo "could not find deployed address" >&2; exit 1; }
[ "$(cast code "$ADDR" --rpc-url "$RPC")" != "0x" ] || { echo "no code at $ADDR" >&2; exit 1; }
echo "registry: $ADDR (from block $DEPLOY_BLOCK)"

if [ "${SEED_DEMO:-1}" = "1" ]; then
  # Demo data through the real commit-reveal flow: commit, wait the 60 s reveal delay
  # (by advancing Anvil's clock), then reveal with the deposit.
  DEMO="$(cast wallet address "$DEMO_KEY")"
  for entry in "example.bdns 192.0.2.10" "v6.bdns 2001:db8::10"; do
    set -- $entry
    SALT="$(cast keccak "demo-salt-$1")"
    C="$(cast call "$ADDR" "makeCommitment(string,address,bytes32)(bytes32)" "$1" "$DEMO" "$SALT" --rpc-url "$RPC")"
    cast send "$ADDR" "commit(bytes32)" "$C" --private-key "$DEMO_KEY" --rpc-url "$RPC" >/dev/null
  done
  cast rpc evm_increaseTime 61 --rpc-url "$RPC" >/dev/null
  cast rpc evm_mine --rpc-url "$RPC" >/dev/null
  for entry in "example.bdns 192.0.2.10" "v6.bdns 2001:db8::10"; do
    set -- $entry
    SALT="$(cast keccak "demo-salt-$1")"
    cast send "$ADDR" "register(string,string,uint256,bytes32)" "$1" "$2" 2592000 "$SALT" \
      --value 0.01ether --private-key "$DEMO_KEY" --rpc-url "$RPC" >/dev/null
    echo "seeded $1 -> $2"
  done
fi

# Atomic writes: consumers never see a half-written file.
printf '%s\n' "$ADDR" > "$OUT/registry-address.tmp"
mv "$OUT/registry-address.tmp" "$OUT/registry-address"
cat > "$OUT/config.json.tmp" <<EOF
{
  "rpcUrl": "${PUBLIC_RPC_URL:-http://127.0.0.1:8545}",
  "chainId": $CHAIN_ID,
  "registry": "$ADDR",
  "zone": "${ZONE:-bdns}",
  "deployBlock": $DEPLOY_BLOCK
}
EOF
mv "$OUT/config.json.tmp" "$OUT/config.json"
echo "wrote $OUT/registry-address and $OUT/config.json"
