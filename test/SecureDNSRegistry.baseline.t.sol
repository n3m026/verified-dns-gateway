// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureDNSRegistry} from "../src/SecureDNSRegistry.sol";

/// @notice Baseline tests for the ported v1.0 contract.
/// Tests named `test_KnownDefect_*` assert CURRENT (flawed) behaviour on purpose;
/// M2 hardening must flip each of them into a test of the fixed behaviour.
contract SecureDNSRegistryBaselineTest is Test {
    SecureDNSRegistry internal reg;

    address internal alice = makeAddr("alice");
    address internal mallory = makeAddr("mallory");

    uint256 internal constant DEPOSIT = 0.01 ether;
    uint256 internal constant TTL = 1 days;

    function setUp() public {
        reg = new SecureDNSRegistry();
        vm.deal(alice, 10 ether);
        vm.deal(mallory, 10 ether);
    }

    function _register(address who, string memory name) internal {
        vm.prank(who);
        reg.registerDomain{value: DEPOSIT}(name, "192.0.2.10", TTL);
    }

    function test_RegisterThenResolve() public {
        _register(alice, "example.dns");
        assertEq(reg.resolveDomain("example.dns"), "192.0.2.10");
        (address owner,,,,, uint256 dep) = reg.getDomainInfo("example.dns");
        assertEq(owner, alice);
        assertEq(dep, DEPOSIT);
        assertEq(address(reg).balance, DEPOSIT);
    }

    function test_RevertWhen_DepositTooLow() public {
        vm.prank(alice);
        vm.expectRevert(bytes("Insufficient deposit"));
        reg.registerDomain{value: DEPOSIT - 1}("example.dns", "192.0.2.10", TTL);
    }

    function test_RevertWhen_NameTaken() public {
        _register(alice, "example.dns");
        vm.prank(mallory);
        vm.expectRevert(bytes("Domain already registered"));
        reg.registerDomain{value: DEPOSIT}("example.dns", "198.51.100.66", TTL);
    }

    function test_RevertWhen_NonOwnerUpdates() public {
        _register(alice, "example.dns");
        vm.prank(mallory);
        vm.expectRevert(bytes("Not domain owner"));
        reg.updateDomain("example.dns", "198.51.100.66", TTL);
    }

    function test_RevertWhen_NonOwnerTransfers() public {
        _register(alice, "example.dns");
        vm.prank(mallory);
        vm.expectRevert(bytes("Not domain owner"));
        reg.transferDomain("example.dns", mallory);
    }

    function test_RevertWhen_ResolvingExpired() public {
        _register(alice, "example.dns");
        vm.warp(block.timestamp + TTL + 1);
        vm.expectRevert(bytes("Domain expired"));
        reg.resolveDomain("example.dns");
    }

    function test_ReleaseRefundsDeposit() public {
        _register(alice, "example.dns");
        uint256 before = alice.balance;
        vm.prank(alice);
        reg.releaseDomain("example.dns");
        assertEq(alice.balance, before + DEPOSIT);
        assertEq(address(reg).balance, 0);
    }

    function test_RevertWhen_RateLimitExceeded() public {
        for (uint256 i; i < reg.maxRegsPerHour(); ++i) {
            _register(alice, string.concat("n", vm.toString(i), ".dns"));
        }
        vm.prank(alice);
        vm.expectRevert(bytes("Rate limit exceeded"));
        reg.registerDomain{value: DEPOSIT}("overflow.dns", "192.0.2.10", TTL);
    }

    // ---------------- Known v1.0 defects (to be fixed in M2) ----------------

    /// Expired names stay locked until someone calls sweepExpired().
    function test_KnownDefect_ExpiredNameBlocksReRegistration() public {
        _register(alice, "example.dns");
        vm.warp(block.timestamp + TTL + 1);
        vm.prank(mallory);
        vm.expectRevert(bytes("Domain already registered"));
        reg.registerDomain{value: DEPOSIT}("example.dns", "198.51.100.66", TTL);
    }

    /// Swept deposits stay in the contract with no withdrawal path.
    function test_KnownDefect_SweptDepositIsLocked() public {
        _register(alice, "example.dns");
        vm.warp(block.timestamp + TTL + 1);
        string[] memory batch = new string[](1);
        batch[0] = "example.dns";
        reg.sweepExpired(batch);
        (address owner,,,,,) = reg.getDomainInfo("example.dns");
        assertEq(owner, address(0));
        assertEq(address(reg).balance, DEPOSIT, "forfeited ETH has no exit");
    }

    /// Any account can emit SuspiciousActivity, so on-chain "alerts" are unauthenticated.
    function test_KnownDefect_AnyoneCanForgeSuspiciousActivity() public {
        vm.expectEmit(true, false, false, false, address(reg));
        emit SecureDNSRegistry.SuspiciousActivity("", alice, 0);
        vm.prank(mallory);
        reg.logSuspicious(alice, "alice is attacking");
    }

    /// Names are not normalised: case variants register as distinct domains.
    function test_KnownDefect_CaseVariantsAreDistinct() public {
        _register(alice, "example.dns");
        _register(mallory, "EXAMPLE.dns");
        assertEq(reg.resolveDomain("EXAMPLE.dns"), "192.0.2.10");
        (address owner,,,,,) = reg.getDomainInfo("EXAMPLE.dns");
        assertEq(owner, mallory);
    }
}
