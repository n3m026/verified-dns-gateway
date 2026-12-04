// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {BdnsRegistry} from "../../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../../src/v3/BdnsRegistrar.sol";
import {V3Fixture} from "./V3Fixture.sol";

/// Re-enters the registrar from the refund callback.
contract ReentrantBuyer {
    BdnsRegistrar internal rar;
    bool internal attack;
    string internal label;

    constructor(BdnsRegistrar r) {
        rar = r;
    }

    function commit(string calldata l) external {
        rar.commit(rar.makeCommitment(l, address(this), bytes32("s")));
    }

    function buy(string calldata l, bool reenter) external payable {
        attack = reenter;
        label = l;
        rar.register{value: msg.value}(l, 365 days, bytes32("s"));
    }

    receive() external payable {
        if (attack) {
            attack = false;
            rar.renew{value: msg.value}(label, 30 days); // must be blocked by nonReentrant
        }
    }
}

/// Cannot receive refunds.
contract RejectsETH {
    BdnsRegistrar internal rar;

    constructor(BdnsRegistrar r) {
        rar = r;
    }

    function commit(string calldata l) external {
        rar.commit(rar.makeCommitment(l, address(this), bytes32("s")));
    }

    function buy(string calldata l) external payable {
        rar.register{value: msg.value}(l, 365 days, bytes32("s"));
    }
}

contract BdnsRegistrarTest is V3Fixture {
    /* ------------------------------ commit-reveal --------------------------- */

    function test_CopiedRevealFails() public {
        _commit(alice, LABEL);
        vm.warp(_now() + 60);
        uint256 cost = rar.rentPrice(LABEL, YEAR);
        // mallory saw alice's reveal (label + salt) in the mempool and copies it
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistrar.NoCommitment.selector);
        rar.register{value: cost}(LABEL, YEAR, _salt(alice, LABEL));
        _reveal(alice, LABEL, YEAR);
        assertEq(reg.ownerOf(uint256(_node(NAME))), alice);
    }

    function test_RevealWindow() public {
        _commit(alice, LABEL);
        uint256 cost = rar.rentPrice(LABEL, YEAR);
        vm.warp(_now() + 59);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistrar.RevealTooEarly.selector);
        rar.register{value: cost}(LABEL, YEAR, _salt(alice, LABEL));
        vm.warp(_now() + 1 days);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistrar.CommitmentExpired.selector);
        rar.register{value: cost}(LABEL, YEAR, _salt(alice, LABEL));
    }

    function test_CommitmentReuseRules() public {
        bytes32 c = rar.makeCommitment(LABEL, alice, _salt(alice, LABEL));
        vm.prank(alice);
        rar.commit(c);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistrar.CommitmentExists.selector);
        rar.commit(c);
        vm.warp(_now() + 1 days + 1);
        vm.prank(alice);
        rar.commit(c); // stale commitment can be refreshed
        vm.warp(_now() + 60);
        _reveal(alice, LABEL, YEAR);
        assertEq(rar.commitments(c), 0, "consumed");
    }

    function test_CannotBuyOwnedName() public {
        _buy(alice, LABEL);
        _commit(mallory, LABEL);
        vm.warp(_now() + 60);
        uint256 cost = rar.rentPrice(LABEL, YEAR);
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistry.NameUnavailable.selector);
        rar.register{value: cost}(LABEL, YEAR, _salt(mallory, LABEL));
        // still unavailable at the last second of grace
        vm.warp(uint256(reg.nameRecord(_node(NAME)).expiresAt) + GRACE - 61);
        _commit(mallory, LABEL);
        vm.warp(_now() + 60);
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistry.NameUnavailable.selector);
        rar.register{value: cost}(LABEL, YEAR, _salt(mallory, LABEL));
    }

    /* --------------------------------- pricing ------------------------------ */

    function test_RentTiersAndProRata() public view {
        assertEq(rar.rentPrice("abc", YEAR), P3);
        assertEq(rar.rentPrice("abcd", YEAR), P4);
        assertEq(rar.rentPrice("abcde", YEAR), P5);
        assertEq(rar.rentPrice("abcdefghijk", YEAR), P5);
        assertEq(rar.rentPrice("abcde", YEAR / 2), P5 / 2);
    }

    function test_RevertWhen_LabelTooShort() public {
        vm.expectRevert(BdnsRegistrar.LabelTooShort.selector);
        rar.rentPrice("ab", YEAR);
    }

    function test_DurationBounds() public {
        _commit(alice, LABEL);
        vm.warp(_now() + 60);
        vm.startPrank(alice);
        vm.expectRevert(BdnsRegistrar.InvalidDuration.selector);
        rar.register{value: 1 ether}(LABEL, 28 days - 1, _salt(alice, LABEL));
        vm.expectRevert(BdnsRegistrar.InvalidDuration.selector);
        rar.register{value: 1 ether}(LABEL, 5 * YEAR + 1, _salt(alice, LABEL));
        vm.stopPrank();
    }

    function test_InsufficientPaymentAndExactRefund() public {
        _commit(alice, LABEL);
        vm.warp(_now() + 60);
        uint256 cost = rar.rentPrice(LABEL, YEAR);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistrar.InsufficientPayment.selector);
        rar.register{value: cost - 1}(LABEL, YEAR, _salt(alice, LABEL));
        uint256 before = alice.balance;
        vm.prank(alice);
        rar.register{value: cost + 3 ether}(LABEL, YEAR, _salt(alice, LABEL));
        assertEq(alice.balance, before - cost, "overpayment refunded");
        assertEq(address(rar).balance, cost, "registrar keeps exactly the price");
    }

    function test_RefundToContractThatRejectsETHReverts() public {
        RejectsETH buyer = new RejectsETH(rar);
        vm.deal(address(buyer), 10 ether);
        buyer.commit(LABEL);
        vm.warp(_now() + 60);
        uint256 cost = rar.rentPrice(LABEL, YEAR);
        vm.expectRevert(BdnsRegistrar.TransferFailed.selector);
        buyer.buy{value: cost + 1}(LABEL);
        buyer.buy{value: cost}(LABEL); // exact payment needs no refund
        assertEq(reg.ownerOf(uint256(_node(NAME))), address(buyer));
    }

    function test_ReentrancyFromRefundBlocked() public {
        ReentrantBuyer buyer = new ReentrantBuyer(rar);
        vm.deal(address(this), 10 ether);
        buyer.commit(LABEL);
        vm.warp(_now() + 60);
        uint256 cost = rar.rentPrice(LABEL, YEAR);
        // the reentrant renew reverts, so the refund fails and the whole purchase reverts
        vm.expectRevert(BdnsRegistrar.TransferFailed.selector);
        buyer.buy{value: cost + 1 ether}(LABEL, true);
    }

    /* --------------------------------- premium ------------------------------ */

    function _lapse() internal returns (uint256 releasedAt) {
        bytes32 node = _buy(alice, LABEL);
        releasedAt = uint256(reg.nameRecord(node).expiresAt) + GRACE;
    }

    function test_PremiumDecaysToZero() public {
        uint256 releasedAt = _lapse();
        vm.warp(releasedAt);
        assertEq(rar.premium(LABEL), 0, "no premium while still owned");
        vm.warp(releasedAt + 1);
        uint256 p0 = rar.premium(LABEL);
        assertApproxEqRel(p0, START_PREMIUM, 0.0001e18);
        vm.warp(releasedAt + 1 days);
        assertApproxEqRel(rar.premium(LABEL), START_PREMIUM / 2, 0.0001e18);
        vm.warp(releasedAt + 10 days);
        assertApproxEqRel(rar.premium(LABEL), START_PREMIUM / 1024, 0.001e18);
        vm.warp(releasedAt + 21 days - 1);
        assertLt(rar.premium(LABEL), START_PREMIUM >> 21);
        vm.warp(releasedAt + 21 days);
        assertEq(rar.premium(LABEL), 0);
        assertEq(rar.premium("neverregistered"), 0);
    }

    function testFuzz_PremiumNonIncreasing(uint256 a, uint256 b) public {
        uint256 releasedAt = _lapse();
        a = bound(a, 1, 22 days);
        b = bound(b, a, 22 days);
        vm.warp(releasedAt + a);
        uint256 pa = rar.premium(LABEL);
        vm.warp(releasedAt + b);
        assertLe(rar.premium(LABEL), pa);
        assertLe(pa, START_PREMIUM);
    }

    function test_LapsedNameCostsRentPlusPremium() public {
        uint256 releasedAt = _lapse();
        vm.warp(releasedAt + 3 days);
        _commit(bob, LABEL);
        vm.warp(_now() + 60);
        uint256 rent = rar.rentPrice(LABEL, YEAR);
        uint256 prem = rar.premium(LABEL);
        assertGt(prem, 1 ether);
        vm.prank(bob);
        vm.expectRevert(BdnsRegistrar.InsufficientPayment.selector);
        rar.register{value: rent}(LABEL, YEAR, _salt(bob, LABEL));
        _reveal(bob, LABEL, YEAR);
        assertEq(reg.ownerOf(uint256(_node(NAME))), bob);
    }

    /* --------------------------------- renewal ------------------------------ */

    function test_AnyoneCanRenewAndTermIsBounded() public {
        bytes32 node = _buy(alice, LABEL);
        uint64 exp = reg.nameRecord(node).expiresAt;
        uint256 rent = rar.rentPrice(LABEL, YEAR);
        vm.prank(bob);
        rar.renew{value: rent}(LABEL, YEAR);
        assertEq(reg.nameRecord(node).expiresAt, exp + YEAR);
        assertEq(reg.ownerOf(uint256(node)), alice, "renewal does not change the owner");
        vm.prank(bob);
        vm.expectRevert(BdnsRegistrar.InvalidDuration.selector);
        rar.renew{value: 10 ether}(LABEL, 4 * YEAR); // would exceed MAX_TERM
        vm.prank(bob);
        vm.expectRevert(BdnsRegistrar.InsufficientPayment.selector);
        rar.renew{value: rent - 1}(LABEL, YEAR);
    }

    function test_RenewDuringGraceButNotAfter() public {
        bytes32 node = _buy(alice, LABEL);
        uint256 exp = reg.nameRecord(node).expiresAt;
        uint256 rent = rar.rentPrice(LABEL, 30 days);
        vm.warp(exp + GRACE);
        vm.prank(alice);
        rar.renew{value: rent}(LABEL, 30 days);
        assertTrue(reg.isLive(node));
        vm.warp(uint256(reg.nameRecord(node).expiresAt) + GRACE + 1);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistry.NotControllable.selector);
        rar.renew{value: rent}(LABEL, 30 days);
    }

    /* -------------------------------- rate limit ---------------------------- */

    function test_SlidingRateLimit() public {
        string[6] memory labels = ["aaaaa", "bbbbb", "ccccc", "ddddd", "eeeee", "fffff"];
        for (uint256 i; i < 5; ++i) {
            _buy(alice, labels[i]);
        }
        _commit(alice, labels[5]);
        vm.warp(_now() + 60);
        uint256 cost = rar.rentPrice(labels[5], YEAR);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistrar.RateLimited.selector);
        rar.register{value: cost}(labels[5], YEAR, _salt(alice, labels[5]));
        vm.warp(_now() + 1 hours);
        _reveal(alice, labels[5], YEAR);
    }

    /* ---------------------------------- admin ------------------------------- */

    function test_PriceChangesAreBounded() public {
        vm.prank(admin);
        vm.expectRevert(BdnsRegistrar.PriceCooldown.selector);
        rar.setPrices([P3, P4, P5]);
        vm.warp(_now() + 30 days);
        vm.startPrank(admin);
        vm.expectRevert(BdnsRegistrar.PriceOutOfBounds.selector);
        rar.setPrices([P3 * 2 + 1, P4, P5]);
        vm.expectRevert(BdnsRegistrar.PriceOutOfBounds.selector);
        rar.setPrices([P3, P4 / 2 - 1, P5]);
        vm.expectRevert(BdnsRegistrar.PriceOutOfBounds.selector);
        rar.setPrices([P3, P4, 0]);
        rar.setPrices([P3 * 2, P4 / 2, P5]);
        vm.expectRevert(BdnsRegistrar.PriceCooldown.selector);
        rar.setPrices([P3, P4, P5]);
        vm.stopPrank();
        assertEq(rar.pricePerYear(0), P3 * 2);
        vm.prank(mallory);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, mallory)
        );
        rar.setPrices([P3, P4, P5]);
    }

    function test_PauseIsBoundedAndSparesRenewals() public {
        bytes32 node = _buy(alice, LABEL);
        vm.prank(admin);
        rar.pause();
        assertTrue(rar.paused());
        vm.prank(bob);
        vm.expectRevert(BdnsRegistrar.IsPaused.selector);
        rar.commit(bytes32("x"));
        uint256 rent = rar.rentPrice(LABEL, YEAR);
        vm.prank(alice);
        rar.renew{value: rent}(LABEL, YEAR); // renewals never paused
        _setA(alice, node, _a(1, 2, 3, 4)); // records never paused
        vm.warp(_now() + 14 days);
        assertFalse(rar.paused(), "pause expires on its own");
        vm.prank(admin);
        vm.expectRevert(BdnsRegistrar.PauseCooldown.selector);
        rar.pause();
        vm.warp(_now() + 7 days);
        vm.prank(admin);
        rar.pause();
        vm.prank(admin);
        rar.unpause();
        assertFalse(rar.paused());
        vm.prank(mallory);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, mallory)
        );
        rar.pause();
    }

    function test_WithdrawRevenue() public {
        _buy(alice, LABEL);
        uint256 bal = address(rar).balance;
        assertEq(bal, rar.rentPrice(LABEL, YEAR));
        vm.prank(mallory);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, mallory)
        );
        rar.withdraw(payable(mallory), bal);
        vm.prank(admin);
        vm.expectRevert(BdnsRegistrar.ZeroAddress.selector);
        rar.withdraw(payable(address(0)), bal);
        vm.prank(admin);
        vm.expectRevert(BdnsRegistrar.TransferFailed.selector);
        rar.withdraw(payable(carol), bal + 1);
        vm.prank(admin);
        rar.withdraw(payable(carol), bal);
        assertEq(carol.balance, 1_000 ether + bal);
        assertEq(address(rar).balance, 0);
    }

    function test_RejectsUnsolicitedETHAndRenounce() public {
        vm.prank(alice);
        (bool ok,) = address(rar).call{value: 1}("");
        assertFalse(ok);
        vm.prank(admin);
        vm.expectRevert(BdnsRegistrar.RenounceDisabled.selector);
        rar.renounceOwnership();
    }

    function test_RevertWhen_RenewZeroDurationOrFallbackETH() public {
        _buy(alice, LABEL);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistrar.InvalidDuration.selector);
        rar.renew(LABEL, 0);
        vm.prank(alice);
        (bool ok,) = address(rar).call{value: 1}(hex"deadbeef");
        assertFalse(ok);
    }

    function test_RevertWhen_ZeroInitialPrice() public {
        vm.expectRevert(BdnsRegistrar.PriceOutOfBounds.selector);
        new BdnsRegistrar(reg, admin, [P3, 0, P5], START_PREMIUM);
    }
}
