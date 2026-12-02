// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureDNSRegistry} from "../../src/SecureDNSRegistry.sol";

/// @notice Halmos symbolic tests. Every `check_*` parameter is a fully symbolic value, so each
/// property holds for ALL callers / times / amounts / salts within the stated bounds, not only
/// for sampled inputs. Most checks also replace the domain and accounting storage slots with
/// symbolic values (`_symbolicState`), so they cover every state satisfying the accounting
/// invariants rather than only the concrete setUp() state.
/// Run: `halmos --contract SecureDNSRegistryHalmosTest`.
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

    function setUp() public {
        vm.warp(T0);
        reg = new SecureDNSRegistry(ADMIN, DEPOSIT);
        vm.deal(ALICE, 1 ether);
        vm.deal(BOB, 1 ether);
        _register(ALICE, NAME, bytes32("alice-salt"));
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

    /* ----------------------- symbolic storage state ------------------------ */

    // Storage slots pinned by test_StorageLayoutPinned (forge) so they cannot drift silently.
    uint256 internal constant DOMAINS_SLOT = 5;
    uint256 internal constant ACTIVE_SLOT = 10;
    uint256 internal constant FORFEITED_SLOT = 11;
    uint256 internal constant GRACE = 7 days;

    function _base() internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(keccak256(bytes(NAME)), DOMAINS_SLOT)));
    }

    /// Overwrite NAME's domain (owner, expiresAt, deposit) and the accounting slots with
    /// symbolic values constrained only by the accounting invariants (deposit <= active pool,
    /// balance == active + forfeited + forced ETH). Every such state is covered, not just the
    /// one setUp() built. The record string keeps its concrete setUp() value.
    function _symbolicState(
        address owner,
        uint64 exp,
        uint256 dep,
        uint256 active,
        uint256 forfeited,
        uint256 forced
    ) internal {
        vm.assume(owner != address(0));
        vm.assume(dep <= active && active <= type(uint128).max);
        vm.assume(forfeited <= type(uint128).max && forced <= type(uint128).max);
        uint256 base = _base();
        vm.store(
            address(reg), bytes32(base), bytes32(uint256(uint160(owner)) | (uint256(exp) << 160))
        );
        vm.store(address(reg), bytes32(base + 1), bytes32(dep));
        vm.store(address(reg), bytes32(ACTIVE_SLOT), bytes32(active));
        vm.store(address(reg), bytes32(FORFEITED_SLOT), bytes32(forfeited));
        vm.deal(address(reg), active + forfeited + forced);
    }

    /* ------------------------------- ownership ------------------------------ */

    /// For any symbolic owner, expiry and accounting state: no other address can update the
    /// name, at any time.
    function check_nonOwnerCannotUpdate(
        address owner,
        uint64 exp,
        uint256 dep,
        uint256 active,
        address caller,
        uint256 t
    ) public {
        _symbolicState(owner, exp, dep, active, 0, 0);
        vm.assume(caller != owner);
        vm.assume(t >= block.timestamp && t <= type(uint64).max);
        vm.warp(t);
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.update, (NAME, "198.51.100.66", LEASE)));
        assert(!ok);
        assert(reg.getDomain(keccak256(bytes(NAME))).owner == owner);
        assert(reg.getDomain(keccak256(bytes(NAME))).expiresAt == exp);
    }

    function check_nonOwnerCannotTransfer(
        address owner,
        uint64 exp,
        uint256 dep,
        uint256 active,
        address caller,
        address to,
        uint256 t
    ) public {
        _symbolicState(owner, exp, dep, active, 0, 0);
        vm.assume(caller != owner);
        vm.assume(t >= block.timestamp && t <= type(uint64).max);
        vm.warp(t);
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.transfer, (NAME, to)));
        assert(!ok);
        assert(reg.getDomain(keccak256(bytes(NAME))).owner == owner);
    }

    /// release succeeds iff the caller is the owner and t <= expiresAt + GRACE; on success the
    /// owner receives exactly the stored deposit, the active pool shrinks by exactly that, and
    /// the contract stays solvent. Accounting and expiry are symbolic; the owner is ALICE because
    /// the refund is a CALL, which Halmos cannot target at a symbolic address.
    function check_releaseIffOwnerWithinGrace(
        uint64 exp,
        uint256 dep,
        uint256 active,
        uint256 forfeited,
        uint256 forced,
        address caller,
        uint256 t
    ) public {
        _symbolicState(ALICE, exp, dep, active, forfeited, forced);
        vm.assume(caller != address(reg));
        vm.assume(t >= block.timestamp && t <= type(uint64).max);
        vm.warp(t);
        uint256 before = ALICE.balance;
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.release, (NAME)));
        if (caller == ALICE && t <= uint256(exp) + GRACE) {
            assert(ok);
            assert(ALICE.balance == before + dep);
            assert(reg.totalActiveDeposits() == active - dep);
            assert(reg.getDomain(keccak256(bytes(NAME))).owner == address(0));
        } else {
            assert(!ok);
            assert(reg.getDomain(keccak256(bytes(NAME))).owner == ALICE);
        }
        assert(_solvent());
    }

    /// Liveness: the owner can renew at any time up to expiresAt + GRACE, after which the name
    /// resolves again.
    function check_ownerCanRenewWithinGrace(uint64 exp, uint256 dep, uint256 active, uint256 t)
        public
    {
        _symbolicState(ALICE, exp, dep, active, 0, 0);
        vm.assume(t >= block.timestamp && t <= uint256(exp) + GRACE);
        vm.assume(t + LEASE <= type(uint64).max);
        vm.warp(t);
        vm.prank(ALICE);
        reg.update(NAME, REC, LEASE);
        (bool live,,) = reg.resolve(NAME);
        assert(live);
    }

    /* --------------------------- expiry / grace lock ------------------------- */

    /// For any symbolic owner and expiry: nobody (not even the owner) can re-register the name
    /// while it is active or in grace, for any salt and any valid reveal time. The revert is
    /// specifically NameTaken.
    function check_noReRegistrationWhileOwned(
        address owner,
        uint64 exp,
        uint256 dep,
        uint256 active,
        address attacker,
        bytes32 salt,
        uint256 t1,
        uint256 d
    ) public {
        _symbolicState(owner, exp, dep, active, 0, 0);
        vm.assume(attacker != address(0));
        vm.assume(t1 >= block.timestamp && t1 <= type(uint64).max);
        vm.assume(d >= reg.MIN_REVEAL_DELAY() && d <= reg.MAX_REVEAL_WINDOW());
        vm.assume(t1 + d <= uint256(exp) + GRACE);
        vm.deal(attacker, DEPOSIT);
        vm.warp(t1);
        vm.prank(attacker);
        reg.commit(reg.makeCommitment(NAME, attacker, salt));
        vm.warp(t1 + d);
        vm.prank(attacker);
        (bool ok, bytes memory ret) = address(reg).call{value: DEPOSIT}(
            abi.encodeCall(reg.register, (NAME, "198.51.100.66", LEASE, salt))
        );
        assert(!ok);
        assert(bytes4(ret) == SecureDNSRegistry.NameTaken.selector);
        assert(reg.getDomain(keccak256(bytes(NAME))).owner == owner);
    }

    /// For any symbolic previous owner, expiry and accounting: once past expiresAt + GRACE a
    /// valid reveal reclaims the name, moves exactly the old deposit from the active pool to the
    /// forfeited pool, and keeps balance == active + forfeited + forced exactly.
    function check_lapsedNameReclaimForfeitsExactDeposit(
        address oldOwner,
        uint64 exp,
        uint256 dep,
        uint256 active,
        uint256 forfeited,
        uint256 forced,
        address claimant,
        bytes32 salt,
        uint256 t1,
        uint256 d
    ) public {
        _symbolicState(oldOwner, exp, dep, active, forfeited, forced);
        vm.assume(claimant != address(0) && claimant != address(reg));
        vm.assume(t1 >= block.timestamp && t1 <= type(uint64).max / 2);
        vm.assume(d >= reg.MIN_REVEAL_DELAY() && d <= reg.MAX_REVEAL_WINDOW());
        vm.assume(t1 + d > uint256(exp) + GRACE);
        vm.deal(claimant, DEPOSIT);
        vm.warp(t1);
        vm.prank(claimant);
        reg.commit(reg.makeCommitment(NAME, claimant, salt));
        vm.warp(t1 + d);
        vm.prank(claimant);
        reg.register{value: DEPOSIT}(NAME, REC, LEASE, salt);
        assert(reg.getDomain(keccak256(bytes(NAME))).owner == claimant);
        assert(reg.totalActiveDeposits() == active - dep + DEPOSIT);
        assert(reg.forfeitedWei() == forfeited + dep);
        assert(address(reg).balance == reg.totalActiveDeposits() + reg.forfeitedWei() + forced);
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

    /// For any symbolic active pool, forfeited pool and forced ETH: withdrawForfeited(amount)
    /// succeeds iff amount <= forfeitedWei, so active deposits and forced ETH stay unreachable.
    function check_withdrawBoundedByForfeited(
        uint64 exp,
        uint256 dep,
        uint256 active,
        uint256 forfeited,
        uint256 forced,
        uint256 amount
    ) public {
        _symbolicState(ALICE, exp, dep, active, forfeited, forced);
        uint256 adminBefore = ADMIN.balance;
        vm.prank(ADMIN);
        (bool ok,) =
            address(reg).call(abi.encodeCall(reg.withdrawForfeited, (payable(ADMIN), amount)));
        if (amount <= forfeited) {
            assert(ok);
            assert(ADMIN.balance == adminBefore + amount);
            assert(reg.forfeitedWei() == forfeited - amount);
        } else {
            assert(!ok);
        }
        assert(reg.totalActiveDeposits() == active);
        assert(address(reg).balance == reg.totalActiveDeposits() + reg.forfeitedWei() + forced);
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
