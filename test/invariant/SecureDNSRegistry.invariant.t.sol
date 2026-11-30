// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {SecureDNSRegistry} from "../../src/SecureDNSRegistry.sol";
import {Handler} from "./Handler.sol";

/// @notice Stateful invariants over randomized multi-actor call sequences.
///   (a) no unauthorised modification of an active domain; on-chain state == ghost model
///   (b) solvency: balance >= totalActiveDeposits + forfeitedWei
///   (c) deposit bookkeeping matches stored domains; sliding-window rate limit holds
contract SecureDNSRegistryInvariantTest is Test {
    SecureDNSRegistry internal reg;
    Handler internal handler;
    address internal admin = makeAddr("admin");

    function setUp() public {
        vm.warp(1_700_000_000);
        reg = new SecureDNSRegistry(admin, 0.01 ether);
        handler = new Handler(reg, admin);
        targetContract(address(handler));

        bytes4[] memory sel = new bytes4[](16);
        sel[0] = Handler.commit.selector;
        sel[1] = Handler.reveal.selector;
        sel[2] = Handler.frontRunReveal.selector;
        sel[3] = Handler.update.selector;
        sel[4] = Handler.transfer.selector;
        sel[5] = Handler.updateWithSig.selector;
        sel[6] = Handler.replaySig.selector;
        sel[7] = Handler.release.selector;
        sel[8] = Handler.sweep.selector;
        sel[9] = Handler.warp.selector;
        sel[10] = Handler.warpFar.selector;
        sel[11] = Handler.togglePause.selector;
        sel[12] = Handler.setDeposit.selector;
        sel[13] = Handler.withdrawForfeited.selector;
        sel[14] = Handler.forceETH.selector;
        sel[15] = Handler.registerFlow.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// (a) Every successful call was authorised by the pre-state (owner, expiry, admin, pause,
    ///     commitment binding, signature nonce). See Handler for each check.
    function invariant_A_noUnauthorisedStateChange() public view {
        assertEq(handler.violation(), "", handler.violation());
    }

    /// (a) The registry's storage equals the ghost model for every name.
    function invariant_A_stateMatchesModel() public view {
        for (uint256 i; i < handler.nameCount(); ++i) {
            bytes32 h = handler.nameHashAt(i);
            SecureDNSRegistry.Domain memory d = reg.getDomain(h);
            Handler.Ghost memory g = handler.ghostOf(h);
            assertEq(d.owner, g.owner, "owner");
            assertEq(d.expiresAt, g.expiresAt, "expiresAt");
            assertEq(d.deposit, g.deposit, "deposit");
            if (d.owner != address(0)) {
                assertEq(keccak256(bytes(d.record)), g.recordHash, "record");
            }
        }
    }

    /// (b) Solvency, plus the exact form: the only ETH that can enter outside deposits is forced.
    function invariant_B_solvency() public view {
        uint256 owed = reg.totalActiveDeposits() + reg.forfeitedWei();
        assertGe(address(reg).balance, owed, "insolvent");
        assertEq(address(reg).balance, owed + handler.ghostForced(), "unexplained ETH");
    }

    /// (c) totalActiveDeposits == sum of deposits of all stored domains (active, or expired but
    ///     not yet swept/reclaimed); forfeitedWei matches the model.
    function invariant_C_depositBookkeeping() public view {
        uint256 sum;
        for (uint256 i; i < handler.nameCount(); ++i) {
            sum += reg.getDomain(handler.nameHashAt(i)).deposit;
        }
        assertEq(reg.totalActiveDeposits(), sum, "active deposit sum");
        assertEq(reg.forfeitedWei(), handler.ghostForfeited(), "forfeited pool");
    }

    /// (c) No actor ever completed more than MAX_REGS_PER_WINDOW registrations in any rolling
    ///     RATE_WINDOW.
    function invariant_C_slidingRateLimit() public view {
        uint256 k = reg.MAX_REGS_PER_WINDOW();
        uint256 w = reg.RATE_WINDOW();
        for (uint256 a; a < handler.actorCount(); ++a) {
            uint256[] memory ts = handler.regTimesOf(handler.actors(a));
            for (uint256 i = k; i < ts.length; ++i) {
                assertGe(ts[i] - ts[i - k], w, "rate window exceeded");
            }
        }
    }

    /// Shows which paths the fuzzer actually exercised successfully (not just reverted).
    function afterInvariant() external view {
        string[12] memory ops = [
            "commit",
            "register",
            "reclaimExpired",
            "update",
            "transfer",
            "updateWithSig",
            "release",
            "sweep",
            "pause",
            "unpause",
            "withdrawForfeited",
            "forceETH"
        ];
        for (uint256 i; i < ops.length; ++i) {
            console2.log(ops[i], handler.successes(ops[i]));
        }
    }
}
