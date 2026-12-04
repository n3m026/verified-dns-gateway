// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {BdnsRegistry} from "../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../src/v3/BdnsRegistrar.sol";

/// @notice Deploys the v3 registry + registrar. The signer comes from the CLI (--account /
/// --ledger / --private-key), never from source code.
///
/// Env (all optional):
///   BDNS_TLD           managed TLD label                      (default "bdns")
///   PRICE_3/4/5        rent per year in wei for 3, 4, 5+ char labels
///   START_PREMIUM      premium in wei when a name leaves grace (default 100 ether)
///   TIMELOCK_DELAY     seconds; > 0 deploys a TimelockController that owns both contracts
///   TIMELOCK_PROPOSER  who may schedule admin actions (intended: a Safe multisig)
/// With TIMELOCK_DELAY = 0 (local development only) the broadcaster is the admin.
contract DeployV3 is Script {
    struct Config {
        string tld;
        uint256[3] prices;
        uint256 startPremium;
        uint256 timelockDelay;
        address proposer; // address(0) = the broadcaster
    }

    function run() external returns (BdnsRegistry, BdnsRegistrar, TimelockController) {
        Config memory cfg = Config({
            tld: vm.envOr("BDNS_TLD", string("bdns")),
            prices: [
                vm.envOr("PRICE_3", uint256(0.5 ether)),
                vm.envOr("PRICE_4", uint256(0.1 ether)),
                vm.envOr("PRICE_5", uint256(0.005 ether))
            ],
            startPremium: vm.envOr("START_PREMIUM", uint256(100 ether)),
            timelockDelay: vm.envOr("TIMELOCK_DELAY", uint256(0)),
            proposer: vm.envOr("TIMELOCK_PROPOSER", address(0))
        });
        return deploy(cfg);
    }

    function deploy(Config memory cfg)
        public
        returns (BdnsRegistry reg, BdnsRegistrar rar, TimelockController tl)
    {
        vm.startBroadcast();
        // The account that actually sends the transactions (and so performs every CREATE).
        (, address deployer,) = vm.readCallers();
        address admin = deployer;
        if (cfg.timelockDelay > 0) {
            address[] memory proposers = new address[](1);
            proposers[0] = cfg.proposer == address(0) ? deployer : cfg.proposer;
            address[] memory executors = new address[](1);
            executors[0] = address(0); // anyone may execute once the delay has passed
            tl = new TimelockController(cfg.timelockDelay, proposers, executors, address(0));
            admin = address(tl); // the timelock has no separate admin role holder
        }
        // The registry is told the registrar's address up front (its CREATE address), so no
        // post-deployment admin call is needed and the timelock can own everything from block 0.
        address predicted = vm.computeCreateAddress(deployer, vm.getNonce(deployer) + 1);
        reg = new BdnsRegistry(cfg.tld, admin, predicted);
        rar = new BdnsRegistrar(reg, admin, cfg.prices, cfg.startPremium);
        vm.stopBroadcast();
        require(address(rar) == predicted, "registrar address prediction failed");

        console2.log("BdnsRegistry deployed at", address(reg));
        console2.log("BdnsRegistrar deployed at", address(rar));
        console2.log("admin", admin);
        console2.log("registry code hash");
        console2.logBytes32(address(reg).codehash);
    }
}
