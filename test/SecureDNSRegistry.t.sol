// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {SecureDNSRegistry} from "../src/SecureDNSRegistry.sol";
import {RegistryFixture} from "./utils/RegistryFixture.sol";

/// @notice Functional unit tests + the four v1.0 `test_KnownDefect_*` tests, flipped.
contract SecureDNSRegistryTest is RegistryFixture {
    /* ------------------------------ happy paths ----------------------------- */

    function test_RegisterThenResolve() public {
        _register(alice, NAME);
        (bool active, string memory rec, uint64 exp) = reg.resolve(NAME);
        assertTrue(active);
        assertEq(rec, REC);
        assertEq(exp, vm.getBlockTimestamp() + LEASE);
        SecureDNSRegistry.Domain memory d = reg.getDomain(_h(NAME));
        assertEq(d.owner, alice);
        assertEq(d.deposit, DEPOSIT);
        assertEq(reg.totalActiveDeposits(), DEPOSIT);
        assertEq(address(reg).balance, DEPOSIT);
    }

    function test_RegisterEmitsPlaintextName() public {
        bytes32 salt = _salt(alice, NAME);
        vm.prank(alice);
        reg.commit(reg.makeCommitment(NAME, alice, salt));
        vm.warp(vm.getBlockTimestamp() + 60);
        vm.expectEmit(address(reg));
        emit SecureDNSRegistry.DomainRegistered(
            _h(NAME), NAME, alice, REC, uint64(vm.getBlockTimestamp() + LEASE), DEPOSIT
        );
        vm.prank(alice);
        reg.register{value: DEPOSIT}(NAME, REC, LEASE, salt);
    }

    function test_ResolveMissingNameIsInactive() public view {
        (bool active, string memory rec,) = reg.resolve("nothing.dns");
        assertFalse(active);
        assertEq(bytes(rec).length, 0);
    }

    function test_UpdateChangesRecordAndExtendsLease() public {
        _register(alice, NAME);
        vm.warp(vm.getBlockTimestamp() + 10 days);
        vm.prank(alice);
        reg.update(NAME, EVIL, 90 days);
        (, string memory rec, uint64 exp) = reg.resolve(NAME);
        assertEq(rec, EVIL);
        assertEq(exp, vm.getBlockTimestamp() + 90 days);
    }

    function test_ReleaseRefundsDepositExactlyOnce() public {
        _register(alice, NAME);
        uint256 before = alice.balance;
        vm.prank(alice);
        reg.release(NAME);
        assertEq(alice.balance, before + DEPOSIT);
        assertEq(reg.totalActiveDeposits(), 0);
        assertEq(address(reg).balance, 0);
        vm.prank(alice);
        vm.expectRevert(SecureDNSRegistry.NotActiveOwner.selector);
        reg.release(NAME);
    }

    function test_TransferMovesRefundRight() public {
        _register(alice, NAME);
        vm.prank(alice);
        reg.transfer(NAME, bob);
        uint256 before = bob.balance;
        vm.prank(bob);
        reg.release(NAME);
        assertEq(bob.balance, before + DEPOSIT);
    }

    function test_DepositChangeDoesNotAffectExistingRefunds() public {
        _register(alice, NAME);
        vm.prank(admin);
        reg.setRegistrationDeposit(1 ether);
        uint256 before = alice.balance;
        vm.prank(alice);
        reg.release(NAME);
        assertEq(alice.balance, before + DEPOSIT);
    }

    /* ------------------------------ input checks ---------------------------- */

    function test_RevertWhen_DepositNotExact() public {
        bytes32 salt = _salt(alice, NAME);
        vm.prank(alice);
        reg.commit(reg.makeCommitment(NAME, alice, salt));
        vm.warp(vm.getBlockTimestamp() + 60);
        vm.startPrank(alice);
        vm.expectRevert(SecureDNSRegistry.WrongDeposit.selector);
        reg.register{value: DEPOSIT - 1}(NAME, REC, LEASE, salt);
        vm.expectRevert(SecureDNSRegistry.WrongDeposit.selector);
        reg.register{value: DEPOSIT + 1}(NAME, REC, LEASE, salt);
        vm.stopPrank();
    }

    function test_RevertWhen_RecordInvalid() public {
        _commit(reg, alice, NAME);
        vm.warp(vm.getBlockTimestamp() + 60);
        vm.startPrank(alice);
        vm.expectRevert(SecureDNSRegistry.InvalidRecord.selector);
        reg.register{value: DEPOSIT}(NAME, "", LEASE, _salt(alice, NAME));
        string memory tooLong = "00000000000000000000000000000000000000000000000000000000000000000"; // 65 bytes
        vm.expectRevert(SecureDNSRegistry.InvalidRecord.selector);
        reg.register{value: DEPOSIT}(NAME, tooLong, LEASE, _salt(alice, NAME));
        vm.stopPrank();
    }

    function testFuzz_RevertWhen_LeaseOutOfBounds(uint256 lease) public {
        vm.assume(lease < reg.MIN_LEASE() || lease > reg.MAX_LEASE());
        _commit(reg, alice, NAME);
        vm.warp(vm.getBlockTimestamp() + 60);
        vm.prank(alice);
        vm.expectRevert(SecureDNSRegistry.InvalidLease.selector);
        reg.register{value: DEPOSIT}(NAME, REC, lease, _salt(alice, NAME));
    }

    function test_AcceptsCanonicalNames() public {
        _register(alice, "a.dns");
        _register(alice, "my-site.example9.dns");
        _register(alice, "x");
    }

    /* --------------------------------- admin -------------------------------- */

    function test_PauseBlocksWritesButNotRelease() public {
        _register(alice, NAME);
        vm.prank(admin);
        reg.pause();

        vm.prank(bob);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        reg.commit(bytes32(uint256(1)));

        vm.prank(alice);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        reg.update(NAME, EVIL, LEASE);

        vm.prank(alice);
        reg.release(NAME); // exit stays open while paused
    }

    function test_RevertWhen_NonAdminCallsAdmin() public {
        vm.startPrank(mallory);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, mallory)
        );
        reg.pause();
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, mallory)
        );
        reg.setRegistrationDeposit(0);
        vm.stopPrank();
    }

    function test_RenounceOwnershipDisabled() public {
        vm.prank(admin);
        vm.expectRevert(SecureDNSRegistry.ZeroAddress.selector);
        reg.renounceOwnership();
        assertEq(reg.owner(), admin);
    }

    function test_RevertWhen_SweepBatchTooLarge() public {
        string[] memory batch = new string[](reg.MAX_SWEEP_BATCH() + 1);
        vm.expectRevert(SecureDNSRegistry.BatchTooLarge.selector);
        reg.sweepExpired(batch);
    }

    /* ------------- v1.0 known defects, flipped into security tests ---------- */

    /// v1.0: expired names stayed locked until someone swept them. Now reclaimable once the
    /// grace period has passed.
    function test_Fixed_ExpiredNameIsReclaimable_DepositForfeited() public {
        _register(alice, NAME);
        uint256 lapse = uint256(reg.getDomain(_h(NAME)).expiresAt) + GRACE;
        vm.warp(lapse - 1 hours); // commit inside the 24h reveal window
        _commit(reg, mallory, NAME);
        vm.warp(lapse + 1);

        vm.expectEmit(address(reg));
        emit SecureDNSRegistry.DomainExpired(_h(NAME), alice, DEPOSIT);
        _reveal(reg, mallory, NAME);

        assertEq(reg.getDomain(_h(NAME)).owner, mallory);
        assertEq(reg.totalActiveDeposits(), DEPOSIT); // mallory's
        assertEq(reg.forfeitedWei(), DEPOSIT); // alice's
        _assertAccounting();
    }

    /// v1.0: swept deposits had no exit. Now: admin-only withdrawal bounded by forfeitedWei.
    function test_Fixed_ForfeitedWithdrawableByAdminOnly_ActiveDepositsUntouchable() public {
        _register(alice, NAME);
        _register(bob, "bob.dns");
        vm.warp(vm.getBlockTimestamp() + LEASE + GRACE + 1);
        string[] memory batch = new string[](1);
        batch[0] = NAME;
        reg.sweepExpired(batch); // forfeits alice; bob's grace also elapsed but is not swept
        assertEq(reg.forfeitedWei(), DEPOSIT);
        assertEq(reg.totalActiveDeposits(), DEPOSIT);

        vm.prank(mallory);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, mallory)
        );
        reg.withdrawForfeited(payable(mallory), DEPOSIT);

        vm.prank(admin);
        vm.expectRevert(SecureDNSRegistry.InsufficientForfeited.selector);
        reg.withdrawForfeited(payable(admin), 2 * DEPOSIT); // would eat bob's deposit

        vm.prank(admin);
        reg.withdrawForfeited(payable(admin), DEPOSIT);
        assertEq(admin.balance, DEPOSIT);
        assertEq(reg.forfeitedWei(), 0);
        assertEq(address(reg).balance, reg.totalActiveDeposits());
    }

    /// v1.0: anyone could emit SuspiciousActivity. The function no longer exists.
    function test_Fixed_ForgeableAlertFunctionRemoved() public {
        vm.prank(mallory);
        (bool ok, bytes memory ret) = address(reg)
            .call(
                abi.encodeWithSignature(
                    "logSuspicious(address,string)", alice, "alice is attacking"
                )
            );
        assertFalse(ok);
        assertEq(bytes4(ret), SecureDNSRegistry.UnsolicitedETH.selector); // hits fallback()
    }

    /// v1.0: "EXAMPLE.dns" and "example.dns" were distinct. Non-canonical names now revert.
    function test_Fixed_NonCanonicalNamesRejected() public {
        string[9] memory bad = [
            "EXAMPLE.dns",
            "",
            "ex ample.dns",
            ".example",
            "example.",
            "a..b",
            "-a.dns",
            "a-.dns",
            "a.-b"
        ];
        for (uint256 i; i < bad.length; ++i) {
            _commit(reg, mallory, bad[i]);
            vm.warp(vm.getBlockTimestamp() + 60);
            vm.prank(mallory);
            vm.expectRevert(SecureDNSRegistry.InvalidName.selector);
            reg.register{value: DEPOSIT}(bad[i], REC, LEASE, _salt(mallory, bad[i]));
        }
    }

    function test_RevertWhen_TransferToZeroOrSelf() public {
        _register(alice, NAME);
        vm.startPrank(alice);
        vm.expectRevert(SecureDNSRegistry.ZeroAddress.selector);
        reg.transfer(NAME, address(0));
        vm.expectRevert(SecureDNSRegistry.ZeroAddress.selector);
        reg.transfer(NAME, address(reg));
        vm.stopPrank();
    }

    function test_UnpauseRestoresWrites() public {
        vm.startPrank(admin);
        reg.pause();
        reg.unpause();
        vm.stopPrank();
        _register(alice, NAME);
        assertEq(reg.getDomain(_h(NAME)).owner, alice);
    }

    function test_WithdrawForfeitedRecipientChecks() public {
        _register(alice, NAME);
        vm.warp(vm.getBlockTimestamp() + LEASE + GRACE + 1);
        string[] memory batch = new string[](1);
        batch[0] = NAME;
        reg.sweepExpired(batch);

        vm.startPrank(admin);
        vm.expectRevert(SecureDNSRegistry.ZeroAddress.selector);
        reg.withdrawForfeited(payable(address(0)), DEPOSIT);
        // The registry itself rejects plain ETH, so it doubles as a rejecting recipient.
        vm.expectRevert(SecureDNSRegistry.TransferFailed.selector);
        reg.withdrawForfeited(payable(address(reg)), DEPOSIT);
        vm.stopPrank();
        assertEq(reg.forfeitedWei(), DEPOSIT, "failed withdrawal rolled back");
    }

    /// The resolver's eth_getProof verifier and the Halmos symbolic-state helper both hard-code
    /// these storage slots. Any layout change (new inherited state, reordered variables) fails
    /// here first.
    function test_StorageLayoutPinned() public {
        _register(alice, NAME);
        bytes32 base = keccak256(abi.encode(_h(NAME), uint256(5))); // _domains
        SecureDNSRegistry.Domain memory d = reg.getDomain(_h(NAME));
        uint256 packed = uint256(vm.load(address(reg), base));
        assertEq(address(uint160(packed)), d.owner, "owner @ base, offset 0");
        assertEq(uint64(packed >> 160), d.expiresAt, "expiresAt @ base, offset 20");
        assertEq(uint256(vm.load(address(reg), bytes32(uint256(base) + 1))), d.deposit, "deposit");
        // short string (< 32 bytes): data left-aligned, length * 2 in the lowest byte
        bytes32 rec = vm.load(address(reg), bytes32(uint256(base) + 2));
        assertEq(uint8(uint256(rec)), bytes(REC).length * 2, "record length");
        assertEq(uint256(vm.load(address(reg), bytes32(uint256(10)))), reg.totalActiveDeposits());
        assertEq(uint256(vm.load(address(reg), bytes32(uint256(11)))), reg.forfeitedWei());
    }
}
