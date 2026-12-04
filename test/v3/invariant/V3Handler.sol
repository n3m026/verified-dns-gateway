// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {CommonBase} from "forge-std/Base.sol";
import {StdCheats} from "forge-std/StdCheats.sol";
import {StdUtils} from "forge-std/StdUtils.sol";
import {BdnsRegistry} from "../../../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../../../src/v3/BdnsRegistrar.sol";

/// Drives every v3 entry point, honestly and adversarially, against a ghost model of what the
/// registry should contain. Any call whose outcome differs from the model's prediction (an
/// unauthorised success OR an authorised failure) is recorded as a violation.
contract V3Handler is CommonBase, StdCheats, StdUtils {
    BdnsRegistry public reg;
    BdnsRegistrar public rar;
    address public admin;
    address public sink = address(0x5111C);

    uint256 internal constant N_ACTORS = 6;
    uint256 internal constant N_LABELS = 8;
    uint256 internal constant GRACE = 7 days;
    uint256 internal constant MAX_TERM = 5 * 365 days;

    address[N_ACTORS] public actors;
    string[N_LABELS] internal labels =
        ["alpha", "bravo", "charlie", "delta", "echoes", "foxtrot", "golfer", "hotel"];

    struct G2 {
        bool exists;
        address owner;
        uint64 exp;
        uint64 gen;
    }

    struct GS {
        bool exists;
        address owner;
        uint64 parentGen;
        uint64 gen;
    }

    G2[N_LABELS] internal g2;
    GS[N_LABELS] internal gs; // "www.<label>.bdns"
    mapping(bytes32 node => mapping(uint64 gen => bytes32 rdataHash)) internal recHash;
    mapping(address => uint256[]) internal regTimes;

    uint256 public ghostRevenue;
    uint256 public violations;
    uint256 public successes;
    mapping(bytes32 => uint256) public calls;

    constructor(BdnsRegistry r, BdnsRegistrar g, address admin_) {
        reg = r;
        rar = g;
        admin = admin_;
        for (uint256 i; i < N_ACTORS; ++i) {
            actors[i] = makeAddr(string.concat("v3actor", vm.toString(i)));
            vm.deal(actors[i], 1_000_000 ether);
        }
    }

    /* ------------------------------ model helpers --------------------------- */

    function labelOf(uint256 i) public view returns (string memory) {
        return labels[i];
    }

    function nodeOf(uint256 i, bool sub) public view returns (bytes32) {
        return keccak256(
            bytes(
                sub ? string.concat("www.", labels[i], ".bdns") : string.concat(labels[i], ".bdns")
            )
        );
    }

    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }

    function modelAlive(uint256 i, bool sub, uint256 slack) public view returns (bool) {
        G2 memory p = g2[i];
        if (sub) {
            GS memory s = gs[i];
            if (!s.exists || !p.exists || p.gen != s.parentGen) return false;
        } else if (!p.exists) {
            return false;
        }
        return _now() <= uint256(p.exp) + slack;
    }

    function modelOwner(uint256 i, bool sub) public view returns (address) {
        return sub ? gs[i].owner : g2[i].owner;
    }

    function modelGen(uint256 i, bool sub) public view returns (uint64) {
        return sub ? gs[i].gen : g2[i].gen;
    }

    function modelExists(uint256 i, bool sub) public view returns (bool) {
        return sub ? gs[i].exists : g2[i].exists;
    }

    function modelRec(uint256 i, bool sub) public view returns (bytes32) {
        return recHash[nodeOf(i, sub)][modelGen(i, sub)];
    }

    function tokenCount() public view returns (uint256 n) {
        for (uint256 i; i < N_LABELS; ++i) {
            if (g2[i].exists) ++n;
            if (gs[i].exists) ++n;
        }
    }

    function _check(bool expected, bool ok) internal {
        if (ok != expected) ++violations;
        if (ok) ++successes;
    }

    function _pick(uint256 seed, bool asOwner, uint256 i, bool sub)
        internal
        view
        returns (address)
    {
        address o = modelOwner(i, sub);
        return asOwner && o != address(0) ? o : actors[seed % N_ACTORS];
    }

    function _rateOk(address who) internal view returns (bool) {
        uint256[] storage t = regTimes[who];
        if (t.length < 5) return true;
        return _now() >= t[t.length - 5] + 1 hours;
    }

    /* --------------------------------- actions ------------------------------ */

    function buy(uint256 actorSeed, uint256 labelSeed, uint256 durSeed) external {
        calls["buy"]++;
        address actor = actors[actorSeed % N_ACTORS];
        uint256 i = labelSeed % N_LABELS;
        uint256 duration = bound(durSeed, 28 days, 2 * 365 days);
        bytes32 salt = keccak256(abi.encode(actor, i, _now()));
        vm.prank(actor);
        rar.commit(rar.makeCommitment(labels[i], actor, salt));
        vm.warp(_now() + 60);

        bool expected = (!g2[i].exists || _now() > uint256(g2[i].exp) + GRACE) && _rateOk(actor);
        uint256 cost = rar.rentPrice(labels[i], duration) + rar.premium(labels[i]);
        vm.prank(actor);
        try rar.register{value: cost}(labels[i], duration, salt) returns (bytes32) {
            _check(expected, true);
            g2[i] = G2(true, actor, uint64(_now() + duration), g2[i].gen + 1);
            ghostRevenue += cost;
            regTimes[actor].push(_now());
        } catch {
            _check(expected, false);
        }
    }

    function renew(uint256 payerSeed, uint256 labelSeed, uint256 durSeed) external {
        calls["renew"]++;
        address payer = actors[payerSeed % N_ACTORS];
        uint256 i = labelSeed % N_LABELS;
        uint256 duration = bound(durSeed, 1 days, 400 days);
        G2 memory p = g2[i];
        bool expected =
            modelAlive(i, false, GRACE) && uint256(p.exp) + duration <= _now() + MAX_TERM;
        uint256 rent = rar.rentPrice(labels[i], duration);
        vm.prank(payer);
        try rar.renew{value: rent}(labels[i], duration) {
            _check(expected, true);
            g2[i].exp = uint64(uint256(p.exp) + duration);
            ghostRevenue += rent;
        } catch {
            _check(expected, false);
        }
    }

    function setA(uint256 actorSeed, uint256 nameSeed, uint32 ip, bool asOwner) external {
        calls["setA"]++;
        uint256 i = nameSeed % N_LABELS;
        bool sub = (nameSeed / N_LABELS) % 2 == 1;
        address actor = _pick(actorSeed, asOwner, i, sub);
        bool expected = modelAlive(i, sub, GRACE) && actor == modelOwner(i, sub);
        bytes memory rd = abi.encodePacked(uint16(4), ip);
        bytes32 node = nodeOf(i, sub);
        vm.prank(actor);
        try reg.setRRset(node, 1, rd) {
            _check(expected, true);
            recHash[node][modelGen(i, sub)] = keccak256(rd);
        } catch {
            _check(expected, false);
        }
    }

    function setSub(
        uint256 actorSeed,
        uint256 labelSeed,
        uint256 ownerSeed,
        bool asOwner,
        bool remove
    ) external {
        calls["setSub"]++;
        uint256 i = labelSeed % N_LABELS;
        address actor = _pick(actorSeed, asOwner, i, false);
        address newOwner = remove ? address(0) : actors[ownerSeed % N_ACTORS];
        bool expected = modelAlive(i, false, GRACE) && actor == g2[i].owner;
        vm.prank(actor);
        try reg.setSubname(string.concat(labels[i], ".bdns"), "www", newOwner) {
            _check(expected, true);
            if (remove) {
                gs[i].exists = false;
                gs[i].owner = address(0);
            } else {
                gs[i] = GS(true, newOwner, g2[i].gen, gs[i].gen + 1);
            }
        } catch {
            _check(expected, false);
        }
    }

    function transfer(uint256 actorSeed, uint256 nameSeed, uint256 toSeed, bool asOwner) external {
        calls["transfer"]++;
        uint256 i = nameSeed % N_LABELS;
        bool sub = (nameSeed / N_LABELS) % 2 == 1;
        address actor = _pick(actorSeed, asOwner, i, sub);
        address to = actors[toSeed % N_ACTORS];
        bool expected = modelAlive(i, sub, GRACE) && actor == modelOwner(i, sub);
        bytes32 node = nodeOf(i, sub);
        vm.prank(actor);
        try reg.transferFrom(actor, to, uint256(node)) {
            _check(expected, true);
            if (sub) gs[i].owner = to;
            else g2[i].owner = to;
        } catch {
            _check(expected, false);
        }
    }

    function release(uint256 actorSeed, uint256 nameSeed, bool asOwner) external {
        calls["release"]++;
        uint256 i = nameSeed % N_LABELS;
        bool sub = (nameSeed / N_LABELS) % 2 == 1;
        address actor = _pick(actorSeed, asOwner, i, sub);
        bool expected = modelAlive(i, sub, GRACE) && actor == modelOwner(i, sub);
        vm.prank(actor);
        try reg.release(nodeOf(i, sub)) {
            _check(expected, true);
            if (sub) {
                gs[i].exists = false;
                gs[i].owner = address(0);
            } else {
                g2[i].exists = false;
                g2[i].owner = address(0);
            }
        } catch {
            _check(expected, false);
        }
    }

    function withdraw(uint256 callerSeed, uint256 amountSeed, bool asAdmin) external {
        calls["withdraw"]++;
        address caller = asAdmin ? admin : actors[callerSeed % N_ACTORS];
        uint256 bal = address(rar).balance;
        uint256 amount = bound(amountSeed, 0, bal + 1);
        bool expected = caller == admin && amount <= bal;
        vm.prank(caller);
        try rar.withdraw(payable(sink), amount) {
            _check(expected, true);
            ghostRevenue -= amount;
        } catch {
            _check(expected, false);
        }
    }

    function warp(uint256 dt) external {
        calls["warp"]++;
        vm.warp(_now() + bound(dt, 1, 60 days));
    }
}
