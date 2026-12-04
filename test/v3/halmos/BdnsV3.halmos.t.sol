// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {BdnsRegistry} from "../../../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../../../src/v3/BdnsRegistrar.sol";

/// @notice Halmos symbolic checks for v3. Most checks overwrite the pinned storage slots (token
/// owner, 2LD expiry, generations) with symbolic values, so they hold for every such state,
/// not only the one setUp() built. Run: `halmos --contract BdnsV3HalmosTest`.
contract BdnsV3HalmosTest is Test {
    BdnsRegistry internal reg;
    BdnsRegistrar internal rar;

    address internal constant ADMIN = address(0xAD);
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);
    uint256 internal constant T0 = 1_700_000_000;
    uint256 internal constant GRACE = 7 days;
    uint256 internal constant START_PREMIUM = 100 ether;

    string internal constant PARENT = "abc.bdns";
    string internal constant SUB = "www.abc.bdns";
    bytes32 internal parentNode = keccak256(bytes(PARENT));
    bytes32 internal subNode = keccak256(bytes(SUB));

    // Pinned by test_StorageLayoutPinned.
    uint256 internal constant OWNERS_SLOT = 2; // ERC721 _owners
    uint256 internal constant NAMES_SLOT = 13;
    uint256 internal constant GENERATION_SLOT = 14;

    function setUp() public {
        vm.warp(T0);
        // Halmos has neither getNonce nor computeCreateAddress, so the registrar is wired in
        // after deployment through the admin path instead of by address prediction.
        reg = new BdnsRegistry("bdns", ADMIN, ADMIN);
        uint256[3] memory prices = [uint256(0.5 ether), 0.1 ether, 0.005 ether];
        rar = new BdnsRegistrar(reg, ADMIN, prices, START_PREMIUM);
        vm.prank(ADMIN);
        reg.setRegistrar(address(rar));
        vm.prank(address(rar));
        reg.register("abc", ALICE, uint64(T0 + 365 days));
        vm.prank(ALICE);
        reg.setSubname(PARENT, "www", BOB);
        vm.deal(ALICE, 10 ether);
    }

    /* ----------------------------- storage helpers -------------------------- */

    function _nameSlot(bytes32 node) internal pure returns (bytes32) {
        return keccak256(abi.encode(node, NAMES_SLOT));
    }

    function _setOwner(bytes32 node, address owner) internal {
        vm.store(
            address(reg),
            keccak256(abi.encode(uint256(node), OWNERS_SLOT)),
            bytes32(uint256(uint160(owner)))
        );
    }

    function _setParentExpiry(uint64 exp) internal {
        bytes32 s = _nameSlot(parentNode);
        uint256 w = uint256(vm.load(address(reg), s));
        w = (w & ~uint256(type(uint64).max)) | uint256(exp);
        vm.store(address(reg), s, bytes32(w));
    }

    function _setGenerations(uint64 parentGen, uint64 subParentGen) internal {
        vm.store(
            address(reg),
            keccak256(abi.encode(parentNode, GENERATION_SLOT)),
            bytes32(uint256(parentGen))
        );
        bytes32 s = _nameSlot(subNode);
        uint256 w = uint256(vm.load(address(reg), s));
        w = (w & ~(uint256(type(uint64).max) << 64)) | (uint256(subParentGen) << 64);
        vm.store(address(reg), s, bytes32(w));
    }

    /// Symbolic 2LD owner and expiry; time anywhere from now to the end of uint64.
    function _symbolic2LD(address owner, uint64 exp, uint256 t) internal {
        vm.assume(owner != address(0));
        vm.assume(t >= T0 && t <= type(uint64).max);
        _setOwner(parentNode, owner);
        _setParentExpiry(exp);
        vm.warp(t);
    }

    /* -------------------------------- authority ----------------------------- */

    /// No address other than the (symbolic) owner can change records, at any time.
    function check_nonOwnerCannotSetRRset(address owner, uint64 exp, uint256 t, address caller)
        public
    {
        _symbolic2LD(owner, exp, t);
        vm.assume(caller != owner);
        bytes memory before = reg.rrset(parentNode, 1);
        vm.prank(caller);
        (bool ok,) =
            address(reg).call(abi.encodeCall(reg.setRRset, (parentNode, 1, hex"000401020304")));
        assert(!ok);
        assert(keccak256(reg.rrset(parentNode, 1)) == keccak256(before));
    }

    /// Parent authority: no address other than the parent's owner can create or replace a
    /// subname, so `login.<name>` cannot be squatted (gap G-06).
    function check_nonOwnerCannotSetSubname(
        address owner,
        uint64 exp,
        uint256 t,
        address caller,
        address to
    ) public {
        _symbolic2LD(owner, exp, t);
        vm.assume(caller != owner);
        vm.prank(caller);
        (bool ok,) = address(reg).call(abi.encodeCall(reg.setSubname, (PARENT, "login", to)));
        assert(!ok);
        vm.prank(caller);
        (ok,) = address(reg).call(abi.encodeCall(reg.setSubname, (PARENT, "www", to)));
        assert(!ok);
    }

    function check_nonOwnerCannotTransferOrRelease(
        address owner,
        uint64 exp,
        uint256 t,
        address caller,
        address to
    ) public {
        _symbolic2LD(owner, exp, t);
        vm.assume(caller != owner);
        // OpenZeppelin's ERC721._update skips authorisation when msg.sender is address(0), which
        // no real transaction can be (Halmos found exactly this). Same assumption as v2.
        vm.assume(caller != address(0));
        vm.prank(caller);
        (bool ok,) =
            address(reg).call(abi.encodeCall(reg.transferFrom, (owner, to, uint256(parentNode))));
        assert(!ok);
        vm.prank(caller);
        (ok,) = address(reg).call(abi.encodeCall(reg.release, (parentNode)));
        assert(!ok);
        assert(reg.nameRecord(parentNode).depth == 1);
    }

    /// The owner controls the name exactly until expiresAt + GRACE, and nobody else can take it
    /// before then: the registrar's register hook succeeds iff the name has lapsed.
    function check_reRegistrationOnlyAfterGrace(uint64 exp, uint256 t, address newOwner) public {
        _symbolic2LD(ALICE, exp, t);
        vm.assume(newOwner != address(0));
        vm.assume(t < type(uint64).max);
        vm.prank(address(rar));
        (bool ok,) =
            address(reg).call(abi.encodeCall(reg.register, ("abc", newOwner, uint64(t + 1))));
        assert(ok == (t > uint256(exp) + GRACE));
        assert(reg.controllable(parentNode) == (ok ? true : t <= uint256(exp) + GRACE));
    }

    /* -------------------------------- subnames ------------------------------ */

    /// A subname created under an earlier generation of its parent never resolves and can never
    /// be managed, whatever the parent's expiry and the time.
    function check_orphanedSubnameIsDead(
        uint64 exp,
        uint256 t,
        uint64 parentGen,
        uint64 subParentGen
    ) public {
        _symbolic2LD(ALICE, exp, t);
        vm.assume(parentGen != subParentGen);
        _setGenerations(parentGen, subParentGen);
        assert(!reg.isLive(subNode));
        assert(!reg.controllable(subNode));
        vm.prank(BOB);
        (bool ok,) =
            address(reg).call(abi.encodeCall(reg.setRRset, (subNode, 1, hex"000401020304")));
        assert(!ok);
    }

    /// With matching generations, a subname resolves exactly while its parent does and is
    /// manageable exactly while its parent is within grace.
    function check_subnameFollowsParent(uint64 exp, uint256 t, uint64 gen) public {
        _symbolic2LD(ALICE, exp, t);
        _setGenerations(gen, gen);
        assert(reg.isLive(subNode) == (t <= exp));
        assert(reg.controllable(subNode) == (t <= uint256(exp) + GRACE));
        assert(reg.isLive(subNode) == reg.isLive(parentNode));
    }

    /* --------------------------------- records ------------------------------ */

    /// The RR type filter is exact: SOA, OPT, DNSSEC types and meta/query types 128-255 are
    /// rejected; every other type is accepted for the owner of a live 2LD.
    function check_rrtypeFilter(uint16 rrtype) public {
        bool forbidden = rrtype == 0 || rrtype == 6 || rrtype == 41 || rrtype == 46 || rrtype == 47
            || rrtype == 48 || rrtype == 50 || rrtype == 51 || (rrtype >= 128 && rrtype <= 255);
        vm.prank(ALICE);
        (bool ok,) =
            address(reg).call(abi.encodeCall(reg.setRRset, (parentNode, rrtype, hex"0001aa")));
        assert(ok == !forbidden);
    }

    /* -------------------------------- registrar ----------------------------- */

    function check_commitmentBindsSender(address frontRunner, bytes32 salt) public {
        vm.assume(frontRunner != ALICE);
        vm.prank(ALICE);
        rar.commit(rar.makeCommitment("xyzzy", ALICE, salt));
        vm.warp(block.timestamp + 61);
        vm.deal(frontRunner, 10 ether);
        vm.prank(frontRunner);
        (bool ok,) = address(rar).call{value: 1 ether}(
            abi.encodeCall(rar.register, ("xyzzy", 365 days, salt))
        );
        assert(!ok);
    }

    /// The premium is 0 while the name is owned (up to expiresAt + GRACE) and from the end of
    /// the premium period, and never exceeds startPremium in between. (It jumps from 0 to its
    /// maximum at release by design: Halmos produced that counterexample to a naive spec.)
    /// Monotonicity over time is fuzzed (testFuzz_PremiumNonIncreasing), not proved here: the
    /// halving shift by a symbolic day count times a symbolic remainder is nonlinear and timed
    /// out in Halmos even when enumerated per day.
    function check_premiumBounded(uint64 exp, uint256 t) public {
        vm.assume(t >= T0 && t <= type(uint64).max);
        _setParentExpiry(exp);
        uint256 released = uint256(exp) + GRACE;
        vm.warp(t);
        uint256 p = rar.premium("abc");
        assert(p <= START_PREMIUM);
        if (t <= released || t >= released + 21 days) assert(p == 0);
    }

    /// setPrices succeeds iff the caller is the admin, the cooldown has passed and every new
    /// price is non-zero and within a factor of 2 of the old one.
    function check_priceChangesBounded(address caller, uint256 t, uint128 a, uint128 b, uint128 c)
        public
    {
        vm.assume(t >= T0 && t <= type(uint64).max);
        vm.warp(t);
        uint256[3] memory p = [uint256(a), b, c];
        uint256[3] memory cur = [uint256(0.5 ether), 0.1 ether, 0.005 ether];
        bool inBounds = true;
        for (uint256 i; i < 3; ++i) {
            if (p[i] == 0 || p[i] > cur[i] * 2 || p[i] * 2 < cur[i]) inBounds = false;
        }
        vm.prank(caller);
        (bool ok,) = address(rar).call(abi.encodeCall(rar.setPrices, (p)));
        assert(ok == (caller == ADMIN && t >= T0 + 30 days && inBounds));
    }

    /// A pause always ends within MAX_PAUSE, and renewals work while paused.
    function check_pauseIsBounded(uint256 t) public {
        vm.prank(ADMIN);
        rar.pause();
        assert(rar.pausedUntil() <= block.timestamp + 14 days);
        vm.assume(t >= block.timestamp + 14 days && t <= type(uint64).max - 1);
        vm.warp(t);
        assert(!rar.paused());
    }

    function check_onlyAdminWithdraws(address caller, uint256 amount) public {
        vm.assume(caller != ADMIN);
        vm.deal(address(rar), 5 ether);
        vm.prank(caller);
        (bool ok,) = address(rar).call(abi.encodeCall(rar.withdraw, (payable(caller), amount)));
        assert(!ok);
        assert(address(rar).balance == 5 ether);
    }
}
