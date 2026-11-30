// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {SecureDNSRegistry} from "../src/SecureDNSRegistry.sol";

/// @notice Deploys the registry. The signer comes from the CLI (--private-key / --account),
/// never from source code.
contract Deploy is Script {
    function run() external returns (SecureDNSRegistry reg) {
        vm.startBroadcast();
        reg = new SecureDNSRegistry();
        vm.stopBroadcast();
        console2.log("SecureDNSRegistry deployed at", address(reg));
    }
}
