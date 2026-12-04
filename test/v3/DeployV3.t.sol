// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {BdnsRegistry} from "../../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../../src/v3/BdnsRegistrar.sol";
import {DeployV3} from "../../script/DeployV3.s.sol";

/// The deploy script wires registry and registrar correctly and, with a timelock, every admin
/// action must be scheduled and wait out the delay (G-13: no single key can act instantly).
contract DeployV3Test is Test {
    address internal proposer = makeAddr("safe-multisig");

    function _cfg(uint256 delay) internal view returns (DeployV3.Config memory) {
        return DeployV3.Config({
            tld: "bdns",
            prices: [uint256(0.5 ether), 0.1 ether, 0.005 ether],
            startPremium: 100 ether,
            timelockDelay: delay,
            proposer: proposer
        });
    }

    function test_RunReadsDefaultsFromEnv() public {
        (BdnsRegistry reg, BdnsRegistrar rar,) = new DeployV3().run();
        assertEq(reg.registrar(), address(rar));
    }

    function test_LocalDeployWiresRegistrar() public {
        (BdnsRegistry reg, BdnsRegistrar rar, TimelockController tl) =
            new DeployV3().deploy(_cfg(0));
        assertEq(reg.registrar(), address(rar));
        assertEq(address(rar.registry()), address(reg));
        assertEq(address(tl), address(0));
        assertEq(reg.tld(), "bdns");
        assertEq(rar.pricePerYear(2), 0.005 ether);
    }

    function test_TimelockOwnsEverythingAndDelaysAdminActions() public {
        (BdnsRegistry reg, BdnsRegistrar rar, TimelockController tl) =
            new DeployV3().deploy(_cfg(172800)); // 48 h
        assertEq(reg.owner(), address(tl));
        assertEq(rar.owner(), address(tl));
        assertEq(tl.getMinDelay(), 172800);

        // the deployer key has no power any more
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(this))
        );
        rar.pause();

        bytes memory call = abi.encodeCall(BdnsRegistrar.pause, ());
        vm.prank(proposer);
        tl.schedule(address(rar), 0, call, bytes32(0), bytes32(0), 172800);
        vm.expectRevert(); // too early
        tl.execute(address(rar), 0, call, bytes32(0), bytes32(0));
        vm.warp(block.timestamp + 172800);
        tl.execute(address(rar), 0, call, bytes32(0), bytes32(0)); // anyone executes after the delay
        assertTrue(rar.paused());

        // nobody but the proposer can schedule
        vm.prank(makeAddr("mallory"));
        vm.expectRevert();
        tl.schedule(address(rar), 0, call, bytes32(0), bytes32("x"), 172800);
    }
}
