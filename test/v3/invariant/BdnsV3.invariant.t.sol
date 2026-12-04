// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {BdnsRegistry} from "../../../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../../../src/v3/BdnsRegistrar.sol";
import {V3Handler} from "./V3Handler.sol";

/// Stateful invariants for the v3 registry + registrar (6 actors, 8 labels, 8 subnames).
///   V1  every call's outcome matches the model (no unauthorised success, no authorised failure)
///   V2  on-chain liveness, control, owner, expiry, generation and A records equal the model
///   V3  the registrar holds exactly the revenue it was paid minus withdrawals
///   V4  ERC-721 balances add up to the number of existing names
///   V5  a live subname always has a live parent of the generation it was created under
contract BdnsV3InvariantTest is Test {
    BdnsRegistry internal reg;
    BdnsRegistrar internal rar;
    V3Handler internal h;
    address internal admin = makeAddr("v3admin");

    function setUp() public {
        vm.warp(1_700_000_000);
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        reg = new BdnsRegistry("bdns", admin, predicted);
        rar = new BdnsRegistrar(reg, admin, [uint256(0.5 ether), 0.1 ether, 0.005 ether], 100 ether);
        h = new V3Handler(reg, rar, admin);
        targetContract(address(h));
    }

    function invariant_V1_outcomesMatchModel() public view {
        assertEq(h.violations(), 0, "a call succeeded or failed against the model");
    }

    function invariant_V2_stateMatchesModel() public view {
        uint64 grace = 7 days;
        for (uint256 i; i < 8; ++i) {
            for (uint256 s; s < 2; ++s) {
                bool sub = s == 1;
                bytes32 node = h.nodeOf(i, sub);
                assertEq(reg.isLive(node), h.modelAlive(i, sub, 0), "isLive");
                bool ctl = h.modelAlive(i, sub, grace);
                assertEq(reg.controllable(node), ctl, "controllable");
                if (h.modelExists(i, sub)) {
                    assertEq(reg.generation(node), h.modelGen(i, sub), "gen");
                }
                if (ctl) assertEq(reg.ownerOf(uint256(node)), h.modelOwner(i, sub), "owner");
                bytes memory rr = reg.rrset(node, 1);
                bytes32 got = rr.length == 0 ? bytes32(0) : keccak256(rr);
                assertEq(got, h.modelAlive(i, sub, 0) ? h.modelRec(i, sub) : bytes32(0), "A rrset");
            }
        }
    }

    function invariant_V3_revenueAccounting() public view {
        assertEq(
            address(rar).balance, h.ghostRevenue(), "registrar balance == revenue - withdrawals"
        );
        assertEq(address(reg).balance, 0, "registry never holds ETH");
    }

    function invariant_V4_tokenSupply() public view {
        uint256 sum;
        for (uint256 a; a < 6; ++a) {
            sum += reg.balanceOf(h.actors(a));
        }
        assertEq(sum, h.tokenCount(), "ERC-721 balances == existing names");
    }

    function invariant_V5_subnameLivenessImpliesParent() public view {
        for (uint256 i; i < 8; ++i) {
            bytes32 sub = h.nodeOf(i, true);
            if (reg.isLive(sub)) {
                BdnsRegistry.NameRecord memory n = reg.nameRecord(sub);
                assertTrue(reg.isLive(n.parent), "parent live");
                assertEq(reg.generation(n.parent), n.parentGeneration, "parent generation");
            }
        }
    }

    function afterInvariant() external view {
        console2.log("successful calls", h.successes());
        console2.log("buy/renew/setA", h.calls("buy"), h.calls("renew"), h.calls("setA"));
        console2.log(
            "setSub/transfer/release", h.calls("setSub"), h.calls("transfer"), h.calls("release")
        );
    }
}
