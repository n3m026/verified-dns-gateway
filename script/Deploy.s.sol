// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {SecureDNSRegistry} from "../src/SecureDNSRegistry.sol";

/// @notice Deploys the registry. The signer comes from the CLI (--private-key / --account),
/// never from source code. Optional env: REGISTRY_OWNER (defaults to the broadcaster),
/// REGISTRATION_DEPOSIT_WEI (defaults to 0.01 ether).
contract Deploy is Script {
    function run() external returns (SecureDNSRegistry reg) {
        address owner = vm.envOr("REGISTRY_OWNER", msg.sender);
        uint256 deposit = vm.envOr("REGISTRATION_DEPOSIT_WEI", uint256(0.01 ether));
        vm.startBroadcast();
        reg = new SecureDNSRegistry(owner, deposit);
        vm.stopBroadcast();
        console2.log("SecureDNSRegistry deployed at", address(reg));
        console2.log("owner", owner);
    }
}
