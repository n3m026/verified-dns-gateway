// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureDNSRegistry} from "../../src/SecureDNSRegistry.sol";

/// Force-sends ETH past receive() via SELFDESTRUCT.
contract ForceSender {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @notice Multi-actor handler. Drives every state-changing entry point (legitimately and
/// adversarially) and keeps a ghost model of what the registry SHOULD contain. Any call that
/// succeeds although the pre-state did not authorise it sets `violation`.
contract Handler is Test {
    SecureDNSRegistry public immutable reg;
    address public immutable admin;

    uint256 internal constant N_ACTORS = 6;
    uint256 internal constant N_NAMES = 16;
    uint256 internal constant GRACE = 7 days; // SecureDNSRegistry.GRACE_PERIOD

    address[N_ACTORS] public actors;
    uint256[N_ACTORS] internal pks;
    string[N_NAMES] internal names;
    string[3] internal records = ["192.0.2.1", "198.51.100.2", "2001:db8::3"];

    struct Ghost {
        address owner;
        uint64 expiresAt;
        uint256 deposit;
        bytes32 recordHash;
    }

    mapping(bytes32 => Ghost) internal ghost;
    uint256 public ghostForfeited;
    uint256 public ghostForced;
    bool public ghostPaused;

    /// successful registration timestamps per actor (for the sliding-window property)
    mapping(address => uint256[]) internal regTimes;
    /// pending commitment salt per (actor, nameIdx)
    mapping(address => mapping(uint256 => bytes32)) internal pendingSalt;
    uint256 internal saltNonce;

    bytes internal lastSig;
    uint256 internal lastSigName;
    uint256 internal lastSigRecord;
    uint256 internal lastSigLease;
    uint256 internal lastSigDeadline;

    string public violation; // empty == no violation observed
    mapping(string => uint256) public successes;

    constructor(SecureDNSRegistry r, address admin_) {
        reg = r;
        admin = admin_;
        for (uint256 i; i < N_ACTORS; ++i) {
            (actors[i], pks[i]) = makeAddrAndKey(string.concat("actor", vm.toString(i)));
            vm.deal(actors[i], 1_000 ether);
        }
        for (uint256 i; i < N_NAMES; ++i) {
            names[i] = string.concat("n", vm.toString(i), ".dns");
        }
    }

    /* ------------------------------- helpers ------------------------------- */

    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }

    function _flag(string memory why) internal {
        if (bytes(violation).length == 0) violation = why;
    }

    /// Who may act on the name: its owner until expiresAt + GRACE (the name stops resolving at
    /// expiresAt, but only the owner can renew/transfer/release during the grace period).
    function _controller(bytes32 h) internal view returns (address) {
        Ghost storage g = ghost[h];
        return
            (g.owner != address(0) && _now() <= uint256(g.expiresAt) + GRACE) ? g.owner : address(0);
    }

    /// asOwner=true: act as the ghost's current owner (if any) to reach success paths;
    /// otherwise a fuzzed actor, who is usually NOT authorised (adversarial path).
    function _pick(uint256 a, bool asOwner, bytes32 h) internal view returns (uint256) {
        address o = ghost[h].owner;
        if (asOwner && o != address(0)) {
            for (uint256 i; i < N_ACTORS; ++i) {
                if (actors[i] == o) return i;
            }
        }
        return a % N_ACTORS;
    }

    function _ok(string memory op) internal {
        successes[op]++;
    }

    /* ---------------------------- registration ----------------------------- */

    function commit(uint256 a, uint256 n) external {
        address actor = actors[a % N_ACTORS];
        n %= N_NAMES;
        bytes32 salt = keccak256(abi.encode(++saltNonce));
        bytes32 c = reg.makeCommitment(names[n], actor, salt);
        vm.prank(actor);
        try reg.commit(c) {
            if (ghostPaused) _flag("commit succeeded while paused");
            pendingSalt[actor][n] = salt;
            _ok("commit");
        } catch {}
    }

    /// Reveals the actor's pending commitment for name n, or the next name that has one.
    function reveal(uint256 a, uint256 n, uint256 r, uint256 lease) external {
        address actor = actors[a % N_ACTORS];
        for (uint256 k; k < N_NAMES; ++k) {
            uint256 idx = (n + k) % N_NAMES;
            bytes32 salt = pendingSalt[actor][idx];
            if (salt != bytes32(0)) {
                _doRegister(actor, actor, idx, r, lease, salt, false);
                return;
            }
        }
    }

    /// Honest full flow: commit, wait the minimum reveal delay, reveal.
    function registerFlow(uint256 a, uint256 n, uint256 r, uint256 lease) external {
        address actor = actors[a % N_ACTORS];
        n %= N_NAMES;
        bytes32 salt = keccak256(abi.encode(++saltNonce));
        vm.prank(actor);
        try reg.commit(reg.makeCommitment(names[n], actor, salt)) {
            if (ghostPaused) _flag("commit succeeded while paused");
            pendingSalt[actor][n] = salt;
            _ok("commit");
        } catch {
            return;
        }
        vm.warp(_now() + reg.MIN_REVEAL_DELAY());
        _doRegister(actor, actor, n, r, lease, salt, false);
    }

    /// Front-runner replays another actor's pending reveal (same name + salt).
    function frontRunReveal(uint256 attacker, uint256 victim, uint256 n) external {
        address atk = actors[attacker % N_ACTORS];
        address vic = actors[victim % N_ACTORS];
        n %= N_NAMES;
        if (atk == vic) return;
        bytes32 salt = pendingSalt[vic][n];
        if (salt == bytes32(0)) return;
        _doRegister(atk, vic, n, 0, 0, salt, true);
    }

    function _doRegister(
        address sender,
        address committer,
        uint256 n,
        uint256 r,
        uint256 lease,
        bytes32 salt,
        bool mustFail
    ) internal {
        bytes32 h = keccak256(bytes(names[n]));
        lease = _bound(lease, reg.MIN_LEASE(), reg.MAX_LEASE());
        string memory rec = records[r % records.length];
        uint256 dep = reg.registrationDeposit();
        Ghost memory pre = ghost[h];

        vm.prank(sender);
        try reg.register{value: dep}(names[n], rec, lease, salt) {
            if (mustFail) _flag("front-runner registered with another actor's commitment");
            if (ghostPaused) _flag("register succeeded while paused");
            if (_controller(h) != address(0)) {
                _flag("registered over an owned (active/grace) domain");
            }
            if (pre.owner != address(0)) ghostForfeited += pre.deposit; // expired reclaim
            ghost[h] = Ghost(sender, uint64(_now() + lease), dep, keccak256(bytes(rec)));
            regTimes[sender].push(_now());
            delete pendingSalt[committer][n];
            _ok(pre.owner == address(0) ? "register" : "reclaimExpired");
        } catch {}
    }

    /* ---------------------------- owner operations -------------------------- */

    function update(uint256 a, bool asOwner, uint256 n, uint256 r, uint256 lease) external {
        n %= N_NAMES;
        bytes32 h = keccak256(bytes(names[n]));
        address actor = actors[_pick(a, asOwner, h)];
        lease = _bound(lease, reg.MIN_LEASE(), reg.MAX_LEASE());
        string memory rec = records[r % records.length];
        address authorised = _controller(h);

        vm.prank(actor);
        try reg.update(names[n], rec, lease) {
            if (ghostPaused) _flag("update succeeded while paused");
            if (actor != authorised) {
                _flag("non-owner (or owner lapsed past grace) updated a domain");
            }
            ghost[h].expiresAt = uint64(_now() + lease);
            ghost[h].recordHash = keccak256(bytes(rec));
            _ok("update");
        } catch {}
    }

    function transfer(uint256 a, bool asOwner, uint256 n, uint256 to) external {
        address dest = actors[to % N_ACTORS];
        n %= N_NAMES;
        bytes32 h = keccak256(bytes(names[n]));
        address actor = actors[_pick(a, asOwner, h)];
        address authorised = _controller(h);

        vm.prank(actor);
        try reg.transfer(names[n], dest) {
            if (ghostPaused) _flag("transfer succeeded while paused");
            if (actor != authorised) {
                _flag("non-owner (or owner lapsed past grace) transferred a domain");
            }
            ghost[h].owner = dest;
            _ok("transfer");
        } catch {}
    }

    function updateWithSig(
        uint256 s,
        bool asOwner,
        uint256 n,
        uint256 r,
        uint256 lease,
        uint256 relayer
    ) external {
        n %= N_NAMES;
        uint256 si = _pick(s, asOwner, keccak256(bytes(names[n])));
        r %= records.length;
        lease = _bound(lease, reg.MIN_LEASE(), reg.MAX_LEASE());
        uint256 deadline = _now() + 1 hours;
        bytes memory sig = _sign(pks[si], n, r, lease, deadline);
        bytes32 h = keccak256(bytes(names[n]));
        address authorised = _controller(h);

        vm.prank(actors[relayer % N_ACTORS]);
        try reg.updateWithSig(names[n], records[r], lease, deadline, sig) {
            if (ghostPaused) _flag("updateWithSig succeeded while paused");
            if (actors[si] != authorised) _flag("signature from non-owner accepted");
            ghost[h].expiresAt = uint64(_now() + lease);
            ghost[h].recordHash = keccak256(bytes(records[r]));
            (lastSig, lastSigName, lastSigRecord, lastSigLease, lastSigDeadline) =
            (sig, n, r, lease, deadline);
            _ok("updateWithSig");
        } catch {}
    }

    /// Replays the last ACCEPTED signature verbatim. Must never succeed again.
    function replaySig(uint256 relayer) external {
        if (lastSig.length == 0) return;
        vm.prank(actors[relayer % N_ACTORS]);
        try reg.updateWithSig(
            names[lastSigName], records[lastSigRecord], lastSigLease, lastSigDeadline, lastSig
        ) {
            _flag("EIP-712 signature replay accepted");
        } catch {}
    }

    function _sign(uint256 pk, uint256 n, uint256 r, uint256 lease, uint256 deadline)
        internal
        view
        returns (bytes memory)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                reg.UPDATE_TYPEHASH(),
                keccak256(bytes(names[n])),
                keccak256(bytes(records[r])),
                lease,
                reg.nonces(vm.addr(pk)),
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", reg.domainSeparator(), structHash));
        (uint8 v, bytes32 rr, bytes32 ss) = vm.sign(pk, digest);
        return abi.encodePacked(rr, ss, v);
    }

    function release(uint256 a, bool asOwner, uint256 n) external {
        n %= N_NAMES;
        bytes32 h = keccak256(bytes(names[n]));
        address actor = actors[_pick(a, asOwner, h)];
        address authorised = _controller(h);
        uint256 balBefore = actor.balance;

        vm.prank(actor);
        try reg.release(names[n]) {
            if (actor != authorised) {
                _flag("non-owner (or owner lapsed past grace) released a domain");
            }
            if (actor.balance != balBefore + ghost[h].deposit) _flag("refund amount wrong");
            delete ghost[h];
            _ok("release");
        } catch {}
    }

    /* ------------------------------ upkeep/admin ---------------------------- */

    function sweep(uint256 n) external {
        n %= N_NAMES;
        bytes32 h = keccak256(bytes(names[n]));
        string[] memory batch = new string[](1);
        batch[0] = names[n];
        reg.sweepExpired(batch); // permissionless; never expected to revert for batch of 1
        Ghost storage g = ghost[h];
        if (g.owner != address(0) && _now() > uint256(g.expiresAt) + GRACE) {
            ghostForfeited += g.deposit;
            delete ghost[h];
            _ok("sweep");
        }
    }

    /// Short hops keep commit-reveal windows reachable; long hops push leases past expiry.
    function warp(uint256 dt) external {
        vm.warp(_now() + _bound(dt, 1, 2 hours));
    }

    function warpFar(uint256 dt) external {
        vm.warp(_now() + _bound(dt, 1 days, 400 days));
    }

    function togglePause(bool asAdmin, uint256 a) external {
        address caller = asAdmin ? admin : actors[a % N_ACTORS];
        vm.prank(caller);
        if (ghostPaused) {
            try reg.unpause() {
                if (caller != admin) _flag("non-admin unpaused");
                ghostPaused = false;
                _ok("unpause");
            } catch {}
        } else {
            try reg.pause() {
                if (caller != admin) _flag("non-admin paused");
                ghostPaused = true;
                _ok("pause");
            } catch {}
        }
    }

    function setDeposit(uint256 amount) external {
        amount = _bound(amount, 0, 1 ether);
        vm.prank(admin);
        reg.setRegistrationDeposit(amount);
    }

    function withdrawForfeited(uint256 amount, bool asAdmin, uint256 a) external {
        address caller = asAdmin ? admin : actors[a % N_ACTORS];
        amount = _bound(amount, 0, ghostForfeited + 1 ether); // deliberately allows over-asks
        vm.prank(caller);
        try reg.withdrawForfeited(payable(caller), amount) {
            if (caller != admin) _flag("non-admin withdrew");
            if (amount > ghostForfeited) _flag("withdrew more than the forfeited pool");
            ghostForfeited -= amount;
            _ok("withdrawForfeited");
        } catch {}
    }

    function forceETH(uint256 amount) external {
        amount = _bound(amount, 1, 5 ether);
        vm.deal(address(this), amount);
        new ForceSender{value: amount}(payable(address(reg)));
        ghostForced += amount;
        _ok("forceETH");
    }

    /* ------------------------------ views for invariants ---------------------- */

    function nameCount() external pure returns (uint256) {
        return N_NAMES;
    }

    function nameHashAt(uint256 i) external view returns (bytes32) {
        return keccak256(bytes(names[i]));
    }

    function ghostOf(bytes32 h) external view returns (Ghost memory) {
        return ghost[h];
    }

    function actorCount() external pure returns (uint256) {
        return N_ACTORS;
    }

    function regTimesOf(address a) external view returns (uint256[] memory) {
        return regTimes[a];
    }
}
