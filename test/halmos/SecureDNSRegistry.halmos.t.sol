// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureDNSRegistry} from "../../src/SecureDNSRegistry.sol";

/// @notice Halmos symbolic tests. Every `check_*` parameter is a fully symbolic value, so each
/// property holds for ALL callers / times / amounts / salts within the stated bounds, not only
/// for sampled inputs. Run: `halmos --contract SecureDNSRegistryHalmosTest`.
/// (forge ignores `check_*`; these do not run under `forge test`.)
contract SecureDNSRegistryHalmosTest is Test {
    SecureDNSRegistry internal reg;

    address internal constant ADMIN = address(0xAD);
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);

    uint256 internal constant DEPOSIT = 0.01 ether;
    uint256 internal constant LEASE = 30 days;
    uint256 internal constant T0 = 1_700_000_000;
    string internal constant NAME = "a.dns";
    string internal constant REC = "192.0.2.10";

    uint256 internal expiresAt;

    function setUp() public {
        vm.warp(T0);
        reg = new SecureDNSRegistry(ADMIN, DEPOSIT);
        vm.deal(ALICE, 1 ether);
        vm.deal(BOB, 1 ether);
        _register(ALICE, NAME, bytes32("alice-salt"));
        expiresAt = reg.getDomain(keccak256(bytes(NAME))).expiresAt;
    }

    function _register(address who, string memory name, bytes32 salt) internal {
        vm.prank(who);
        reg.commit(reg.makeCommitment(name, who, salt));
        vm.warp(block.timestamp + reg.MIN_REVEAL_DELAY());
        vm.prank(who);
        reg.register{value: DEPOSIT}(name, REC, LEASE, salt);
    }

    function _owner(string memory name) internal view returns (address) {
        return reg.getDomain(keccak256(bytes(name))).owner;
    }

    function _solvent() internal view returns (bool) {
        return address(reg).balance >= reg.totalActiveDeposits() + reg.forfeitedWei();
    }

    /* ------------------------------- ownership ------------------------------ */

    /// No address other than the owner can update an active domain, at any time in its lease.
    function check_nonOwnerCannotUpdateActive(address caller, uint256 t) public {
        vm.assume(caller != ALICE);
        vm.assume(t >= block.timestamp && t <= expiresAt);
        vm.warp(t);
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.update, (NAME, "198.51.100.66", LEASE)));
        assert(!ok);
        assert(_owner(NAME) == ALICE);
    }

    function check_nonOwnerCannotTransferActive(address caller, address to, uint256 t) public {
        vm.assume(caller != ALICE);
        vm.assume(t >= block.timestamp && t <= expiresAt);
        vm.warp(t);
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.transfer, (NAME, to)));
        assert(!ok);
        assert(_owner(NAME) == ALICE);
    }

    /// release succeeds iff caller is the owner and the lease is active; when it succeeds the
    /// caller receives exactly the deposit and the contract stays solvent.
    function check_releaseIffActiveOwner(address caller, uint256 t) public {
        vm.assume(caller != address(reg));
        vm.assume(t >= block.timestamp && t <= type(uint64).max);
        vm.warp(t);
        uint256 before = caller.balance;
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.release, (NAME)));
        if (caller == ALICE && t <= expiresAt) {
            assert(ok);
            assert(caller.balance == before + DEPOSIT);
            assert(reg.totalActiveDeposits() == 0);
        } else {
            assert(!ok);
            assert(_owner(NAME) == ALICE);
        }
        assert(_solvent());
    }

    /* ---------------------------- expiry / TTL lock -------------------------- */

    /// Nobody (not even the owner) can re-register an ACTIVE name, for any salt and any reveal
    /// time inside the valid commit-reveal window.
    function check_noReRegistrationWhileActive(address attacker, bytes32 salt, uint256 d) public {
        vm.assume(attacker != address(0));
        vm.deal(attacker, DEPOSIT);
        vm.prank(attacker);
        reg.commit(reg.makeCommitment(NAME, attacker, salt));
        vm.assume(d >= reg.MIN_REVEAL_DELAY() && d <= reg.MAX_REVEAL_WINDOW());
        vm.warp(block.timestamp + d); // stays < expiresAt because LEASE (30d) > window (24h)
        vm.prank(attacker);
        (bool ok,) = address(reg).call{value: DEPOSIT}(
            abi.encodeCall(reg.register, (NAME, "198.51.100.66", LEASE, salt))
        );
        assert(!ok);
        assert(_owner(NAME) == ALICE);
    }

    /// After expiry, a valid reveal reclaims the name and moves exactly the old deposit from the
    /// active pool to the forfeited pool.
    function check_expiredNameReclaimForfeitsDeposit(address claimant, bytes32 salt, uint256 d)
        public
    {
        vm.assume(claimant != address(0) && claimant != address(reg));
        vm.deal(claimant, DEPOSIT);
        vm.warp(expiresAt - 1 hours);
        vm.prank(claimant);
        reg.commit(reg.makeCommitment(NAME, claimant, salt));
        vm.assume(d > 1 hours && d <= reg.MAX_REVEAL_WINDOW()); // lands strictly after expiry
        vm.warp(expiresAt - 1 hours + d);
        vm.prank(claimant);
        reg.register{value: DEPOSIT}(NAME, REC, LEASE, salt);
        assert(_owner(NAME) == claimant);
        assert(reg.totalActiveDeposits() == DEPOSIT);
        assert(reg.forfeitedWei() == DEPOSIT);
        assert(address(reg).balance == 2 * DEPOSIT);
    }

    /// A front-runner cannot use someone else's commitment, whatever salt they observed.
    function check_commitmentBindsSender(address frontRunner, bytes32 salt, uint256 d) public {
        vm.assume(frontRunner != BOB);
        vm.deal(frontRunner, DEPOSIT);
        vm.prank(BOB);
        reg.commit(reg.makeCommitment("b.dns", BOB, salt));
        vm.assume(d >= reg.MIN_REVEAL_DELAY() && d <= reg.MAX_REVEAL_WINDOW());
        vm.warp(block.timestamp + d);
        vm.prank(frontRunner);
        (bool ok,) = address(reg).call{value: DEPOSIT}(
            abi.encodeCall(reg.register, ("b.dns", REC, LEASE, salt))
        );
        assert(!ok);
        assert(_owner("b.dns") == address(0));
    }

    /* --------------------------- deposit accounting -------------------------- */

    /// withdrawForfeited can never pay out more than the forfeited pool, so active deposits stay
    /// fully backed; and any amount within the pool is withdrawable.
    function check_withdrawBoundedByForfeited(uint256 amount) public {
        _register(BOB, "b.dns", bytes32("bob-salt")); // stays active
        vm.warp(expiresAt + 1);
        string[] memory batch = new string[](1);
        batch[0] = NAME;
        reg.sweepExpired(batch); // alice's deposit -> forfeited
        // bob registered 60s after alice, so his lease is still active here
        assert(reg.forfeitedWei() == DEPOSIT);
        assert(reg.totalActiveDeposits() == DEPOSIT);

        vm.prank(ADMIN);
        (bool ok,) =
            address(reg).call(abi.encodeCall(reg.withdrawForfeited, (payable(ADMIN), amount)));
        if (amount <= DEPOSIT) assert(ok);
        else assert(!ok);
        assert(reg.totalActiveDeposits() == DEPOSIT);
        assert(address(reg).balance >= reg.totalActiveDeposits());
        assert(_solvent());
    }

    /// Plain ETH of any amount from any sender is rejected.
    function check_unsolicitedEthRejected(address sender, uint256 amount) public {
        vm.assume(sender != address(reg) && amount <= 100 ether);
        vm.deal(sender, amount);
        vm.prank(sender);
        (bool ok,) = address(reg).call{value: amount}("");
        assert(!ok);
        assert(address(reg).balance == DEPOSIT);
    }

    /// Only the admin can pause, and pausing never blocks the owner's exit via release.
    function check_onlyAdminPauses_releaseAlwaysOpen(address caller) public {
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.pause, ()));
        if (caller != ADMIN) assert(!ok);
        vm.prank(ADMIN);
        (ok,) = address(reg).call(abi.encodeCall(reg.pause, ()));
        // pause() reverts when already paused; either way the contract is now paused
        assert(reg.paused());
        vm.prank(ALICE);
        reg.release(NAME);
        assert(_owner(NAME) == address(0));
        assert(_solvent());
    }
}
