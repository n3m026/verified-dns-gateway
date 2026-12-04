// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IERC721Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {BdnsRegistry} from "../../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../../src/v3/BdnsRegistrar.sol";
import {V3Fixture} from "./V3Fixture.sol";

contract BdnsRegistryTest is V3Fixture {
    /* ------------------------------ registration ---------------------------- */

    function test_RegisterMintsTokenAndIsLive() public {
        bytes32 node = _buy(alice, LABEL);
        assertEq(node, _node(NAME));
        assertEq(reg.ownerOf(uint256(node)), alice);
        assertEq(reg.balanceOf(alice), 1);
        assertTrue(reg.isLive(node));
        BdnsRegistry.NameRecord memory n = reg.nameRecord(node);
        assertEq(n.depth, 1);
        assertEq(n.parent, reg.tldNode());
        assertEq(n.expiresAt, _now() + YEAR);
        assertEq(reg.generation(node), 1);
        assertFalse(reg.available(node));
    }

    function test_RegisterEmitsPlaintextName() public {
        _commit(alice, LABEL);
        vm.warp(_now() + 60);
        uint256 cost = rar.rentPrice(LABEL, YEAR);
        vm.expectEmit(address(reg));
        emit BdnsRegistry.NameRegistered(_node(NAME), NAME, alice, uint64(_now() + YEAR), 1);
        vm.prank(alice);
        rar.register{value: cost}(LABEL, YEAR, _salt(alice, LABEL));
    }

    function test_OnlyRegistrarCanRegisterOrRenew() public {
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistry.NotRegistrar.selector);
        reg.register(LABEL, mallory, uint64(_now() + YEAR));
        bytes32 node = _buy(alice, LABEL);
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistry.NotRegistrar.selector);
        reg.renew(node, uint64(_now() + 2 * YEAR));
    }

    function test_RegistrarHookValidatesInputs() public {
        vm.startPrank(address(rar));
        vm.expectRevert(BdnsRegistry.ZeroAddress.selector);
        reg.register(LABEL, address(0), uint64(_now() + 1));
        vm.expectRevert(BdnsRegistry.InvalidExpiry.selector);
        reg.register(LABEL, alice, uint64(_now()));
        bytes32 node = reg.register(LABEL, alice, uint64(_now() + 10));
        vm.expectRevert(BdnsRegistry.InvalidExpiry.selector);
        reg.renew(node, uint64(_now() + 10)); // not later than current expiry
        vm.expectRevert(BdnsRegistry.NotControllable.selector);
        reg.renew(_node("nothing.bdns"), uint64(_now() + 10));
        vm.stopPrank();
    }

    /* ---------------------------- label validation -------------------------- */

    function test_ValidLabels() public {
        string[5] memory ok = ["abc", "a-b", "xn--bcher-kva", "123", "a1b2c3d4e5"];
        vm.startPrank(address(rar));
        for (uint256 i; i < ok.length; ++i) {
            reg.register(ok[i], alice, uint64(_now() + 10));
        }
        // 63 characters is the maximum
        reg.register(
            "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabc",
            alice,
            uint64(_now() + 10)
        );
        vm.stopPrank();
    }

    function test_RevertWhen_InvalidLabels() public {
        string[11] memory bad = [
            "",
            "-ab",
            "ab-",
            "Abc",
            "a.b",
            "ab--c",
            "a_b",
            "ab c",
            unicode"exämple",
            "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcd", // 64
            "xy--abc"
        ];
        vm.startPrank(address(rar));
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(BdnsRegistry.InvalidLabel.selector);
            reg.register(bad[i], alice, uint64(_now() + 10));
        }
        vm.stopPrank();
    }

    function test_RevertWhen_FullNameTooLong() public {
        string memory l63 = "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabc";
        string memory parent = string.concat(l63, ".bdns");
        vm.prank(address(rar));
        reg.register(l63, alice, uint64(_now() + YEAR));
        vm.startPrank(alice);
        reg.setSubname(parent, l63, alice); // 132 bytes
        parent = string.concat(l63, ".", parent);
        reg.setSubname(parent, l63, alice); // 196 bytes
        parent = string.concat(l63, ".", parent);
        vm.expectRevert(BdnsRegistry.InvalidName.selector); // would be 260 > 253
        reg.setSubname(parent, l63, alice);
        vm.stopPrank();
    }

    /* --------------------------------- records ------------------------------ */

    function test_SetRRsetAndRead() public {
        bytes32 node = _buy(alice, LABEL);
        bytes memory two = bytes.concat(_a(192, 0, 2, 10), _a(192, 0, 2, 11));
        vm.expectEmit(address(reg));
        emit BdnsRegistry.RRsetChanged(node, T_A, two);
        _setA(alice, node, two);
        assertEq(reg.rrset(node, T_A), two);
        _setA(alice, node, "");
        assertEq(reg.rrset(node, T_A).length, 0);
    }

    function test_RevertWhen_RRsetFramingInvalid() public {
        bytes32 node = _buy(alice, LABEL);
        bytes[5] memory bad = [
            bytes(hex"00"), // half a length field
            bytes(hex"0004c00002"), // RDATA shorter than its length
            bytes(hex"0000"), // zero-length RDATA
            bytes(hex"0001ff00"), // trailing byte
            new bytes(513) // longer than MAX_RRSET_BYTES
        ];
        vm.startPrank(alice);
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(BdnsRegistry.InvalidRRset.selector);
            reg.setRRset(node, T_TXT, bad[i]);
        }
        vm.stopPrank();
    }

    function test_RRtypeRules() public {
        bytes32 node = _buy(alice, LABEL);
        bytes memory rd = hex"0001aa";
        uint16[10] memory forbidden = [uint16(0), 6, 41, 46, 47, 48, 50, 51, 128, 255];
        vm.startPrank(alice);
        for (uint256 i; i < forbidden.length; ++i) {
            vm.expectRevert(BdnsRegistry.InvalidRRtype.selector);
            reg.setRRset(node, forbidden[i], rd);
        }
        reg.setRRset(node, T_NS, rd); // delegation data is allowed at the 2LD
        reg.setRRset(node, T_DS, rd);
        reg.setRRset(node, 257, rd); // CAA
        bytes32 sub = reg.setSubname(NAME, "www", alice);
        vm.expectRevert(BdnsRegistry.InvalidRRtype.selector);
        reg.setRRset(sub, T_NS, rd); // ...but not below it
        vm.expectRevert(BdnsRegistry.InvalidRRtype.selector);
        reg.setRRset(sub, T_DS, rd);
        vm.stopPrank();
    }

    function test_OnlyOwnerOrOperatorSetsRecords() public {
        bytes32 node = _buy(alice, LABEL);
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.setRRset(node, T_A, _a(1, 2, 3, 4));

        vm.prank(alice);
        reg.setApprovalForAll(bob, true);
        _setA(bob, node, _a(1, 2, 3, 4));

        vm.prank(alice);
        reg.approve(carol, uint256(node));
        _setA(carol, node, _a(5, 6, 7, 8));
        assertEq(reg.rrset(node, T_A), _a(5, 6, 7, 8));
    }

    /* -------------------------------- subnames ------------------------------ */

    function test_ParentCreatesSubnameWithItsOwnOwner() public {
        bytes32 parent = _buy(alice, LABEL);
        vm.prank(alice);
        bytes32 sub = reg.setSubname(NAME, "www", bob);
        assertEq(sub, _node("www.example.bdns"));
        assertEq(reg.ownerOf(uint256(sub)), bob);
        BdnsRegistry.NameRecord memory n = reg.nameRecord(sub);
        assertEq(n.depth, 2);
        assertEq(n.parent, parent);
        assertEq(n.parentGeneration, reg.generation(parent));
        _setA(bob, sub, _a(10, 0, 0, 1));
        assertTrue(reg.isLive(sub));
        assertEq(reg.rrset(sub, T_A), _a(10, 0, 0, 1));
    }

    function test_OnlyParentAuthorityCreatesSubnames() public {
        _buy(alice, LABEL);
        // The v2 weakness (G-06): anyone could register login.example.<tld>. Now only the parent can.
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.setSubname(NAME, "login", mallory);
        // ...and the registrar only sells single labels directly under the TLD
        vm.prank(address(rar));
        vm.expectRevert(BdnsRegistry.InvalidLabel.selector);
        reg.register("login.example", mallory, uint64(_now() + YEAR));
        // a subname owner cannot create siblings
        vm.prank(alice);
        reg.setSubname(NAME, "www", bob);
        vm.prank(bob);
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.setSubname(NAME, "mail", bob);
    }

    function test_ParentCanReplaceAndRemoveSubname() public {
        _buy(alice, LABEL);
        vm.prank(alice);
        bytes32 sub = reg.setSubname(NAME, "www", bob);
        _setA(bob, sub, _a(6, 6, 6, 6));
        // parent authority: replace bob's subname; bob's token and records are gone
        vm.prank(alice);
        reg.setSubname(NAME, "www", carol);
        assertEq(reg.ownerOf(uint256(sub)), carol);
        assertEq(reg.balanceOf(bob), 0);
        assertEq(reg.rrset(sub, T_A).length, 0, "records of the old incarnation must vanish");
        assertEq(reg.generation(sub), 2);
        // remove
        vm.prank(alice);
        reg.setSubname(NAME, "www", address(0));
        assertFalse(reg.isLive(sub));
        vm.expectRevert(
            abi.encodeWithSelector(IERC721Errors.ERC721NonexistentToken.selector, uint256(sub))
        );
        reg.ownerOf(uint256(sub));
    }

    function test_SubnameFollowsParentExpiryAndRenewal() public {
        bytes32 parent = _buy(alice, LABEL);
        vm.prank(alice);
        bytes32 sub = reg.setSubname(NAME, "www", bob);
        uint64 exp = reg.nameRecord(parent).expiresAt;
        vm.warp(uint256(exp) + 1);
        assertFalse(reg.isLive(sub), "sub stops resolving with its parent");
        assertTrue(reg.controllable(sub), "but stays manageable during the parent's grace");
        vm.prank(alice);
        rar.renew{value: rar.rentPrice(LABEL, YEAR)}(LABEL, YEAR);
        assertTrue(reg.isLive(sub), "renewal revives the whole subtree");
    }

    function test_SubnameOrphanedWhenParentLapsesAndIsReRegistered() public {
        bytes32 parent = _buy(alice, LABEL);
        vm.prank(alice);
        bytes32 sub = reg.setSubname(NAME, "www", bob);
        _setA(bob, sub, _a(1, 1, 1, 1));
        vm.warp(uint256(reg.nameRecord(parent).expiresAt) + GRACE + 22 days); // past premium too
        _buy(mallory, LABEL);
        assertFalse(reg.isLive(sub), "old subname must not resolve under the new owner");
        assertFalse(reg.controllable(sub));
        assertEq(reg.rrset(sub, T_A).length, 0);
        vm.prank(bob);
        vm.expectRevert(BdnsRegistry.NotControllable.selector);
        reg.transferFrom(bob, carol, uint256(sub));
        vm.prank(bob);
        vm.expectRevert(BdnsRegistry.NotControllable.selector);
        reg.setRRset(sub, T_A, _a(2, 2, 2, 2));
        // the new parent owner can reuse the label; the stale token is burned
        vm.prank(mallory);
        reg.setSubname(NAME, "www", mallory);
        assertEq(reg.ownerOf(uint256(sub)), mallory);
        assertEq(reg.balanceOf(bob), 0);
    }

    function test_SubnameOrphanedWhenParentReleased() public {
        bytes32 parent = _buy(alice, LABEL);
        vm.startPrank(alice);
        bytes32 sub = reg.setSubname(NAME, "www", bob);
        reg.release(parent);
        vm.stopPrank();
        assertFalse(reg.isLive(sub));
        assertFalse(reg.controllable(sub));
    }

    function test_MaxDepth() public {
        _buy(alice, LABEL);
        vm.startPrank(alice);
        reg.setSubname(NAME, "c", alice); // depth 2
        reg.setSubname("c.example.bdns", "b", alice); // depth 3
        bytes32 d4 = reg.setSubname("b.c.example.bdns", "a", alice); // depth 4
        assertEq(reg.nameRecord(d4).depth, 4);
        vm.expectRevert(BdnsRegistry.TooDeep.selector);
        reg.setSubname("a.b.c.example.bdns", "z", alice);
        vm.stopPrank();
        assertTrue(reg.isLive(d4));
    }

    function test_RevertWhen_SubnameOfTldOrMissingParent() public {
        vm.prank(alice);
        vm.expectRevert(BdnsRegistry.NotControllable.selector);
        reg.setSubname(TLD, "free", alice);
        vm.prank(alice);
        vm.expectRevert(BdnsRegistry.NotControllable.selector);
        reg.setSubname("nothing.bdns", "www", alice);
    }

    /* ------------------------- expiry, grace, release ----------------------- */

    function test_ExpiryAndGraceSemantics() public {
        bytes32 node = _buy(alice, LABEL);
        _setA(alice, node, _a(1, 2, 3, 4));
        uint256 exp = reg.nameRecord(node).expiresAt;
        vm.warp(exp);
        assertTrue(reg.isLive(node), "live through the last second");
        vm.warp(exp + 1);
        assertFalse(reg.isLive(node));
        assertEq(reg.rrset(node, T_A).length, 0, "expired names do not resolve");
        assertEq(reg.ownerOf(uint256(node)), alice, "owner keeps control in grace");
        _setA(alice, node, _a(4, 3, 2, 1));
        vm.prank(alice);
        reg.transferFrom(alice, bob, uint256(node));
        vm.warp(exp + GRACE + 1);
        assertTrue(reg.available(node));
        vm.expectRevert(
            abi.encodeWithSelector(IERC721Errors.ERC721NonexistentToken.selector, uint256(node))
        );
        reg.ownerOf(uint256(node));
        vm.prank(bob);
        vm.expectRevert(BdnsRegistry.NotControllable.selector);
        reg.transferFrom(bob, alice, uint256(node));
    }

    function test_ReclaimBurnsLapsedTokenAndClearsRecords() public {
        bytes32 node = _buy(alice, LABEL);
        _setA(alice, node, _a(1, 2, 3, 4));
        vm.warp(uint256(reg.nameRecord(node).expiresAt) + GRACE + 30 days);
        _commit(mallory, LABEL);
        vm.warp(_now() + rar.MIN_COMMITMENT_AGE());
        vm.expectEmit(address(reg));
        emit BdnsRegistry.NameReclaimed(node, alice);
        _reveal(mallory, LABEL, YEAR);
        assertEq(reg.balanceOf(alice), 0);
        assertEq(reg.ownerOf(uint256(node)), mallory);
        assertEq(reg.generation(node), 2);
        assertEq(reg.rrset(node, T_A).length, 0, "previous owner's records must not leak");
    }

    function test_ReleaseFreesNameImmediatelyWithoutPremium() public {
        bytes32 node = _buy(alice, LABEL);
        _setA(alice, node, _a(1, 2, 3, 4));
        vm.prank(mallory);
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.release(node);
        vm.prank(alice);
        reg.release(node);
        assertTrue(reg.available(node));
        assertEq(rar.premium(LABEL), 0);
        _buy(bob, LABEL);
        assertEq(reg.rrset(node, T_A).length, 0);
    }

    function test_TransferKeepsRecords() public {
        bytes32 node = _buy(alice, LABEL);
        _setA(alice, node, _a(1, 2, 3, 4));
        vm.prank(alice);
        reg.safeTransferFrom(alice, bob, uint256(node));
        assertEq(reg.ownerOf(uint256(node)), bob);
        assertEq(reg.rrset(node, T_A), _a(1, 2, 3, 4));
        vm.prank(alice);
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.setRRset(node, T_A, _a(6, 6, 6, 6));
    }

    /* ------------------------------ EIP-712 relay --------------------------- */

    function test_SetRRsetWithSigRelayAndReplay() public {
        bytes32 node = _buy(alice, LABEL);
        uint256 deadline = _now() + 1 hours;
        bytes memory rd = _a(9, 9, 9, 9);
        bytes memory sig = _signRRset(alicePk, node, T_A, rd, deadline);
        vm.prank(carol); // any relayer
        reg.setRRsetWithSig(node, T_A, rd, deadline, sig);
        assertEq(reg.rrset(node, T_A), rd);
        assertEq(reg.nonces(alice), 1);
        vm.prank(carol);
        vm.expectRevert(BdnsRegistry.InvalidSigner.selector);
        reg.setRRsetWithSig(node, T_A, rd, deadline, sig);
    }

    function test_SetRRsetWithSigRejections() public {
        bytes32 node = _buy(alice, LABEL);
        uint256 deadline = _now() + 1 hours;
        bytes memory rd = _a(9, 9, 9, 9);
        (, uint256 malloryPk) = makeAddrAndKey("mallory-key");
        bytes memory forged = _signRRset(malloryPk, node, T_A, rd, deadline);
        vm.expectRevert(BdnsRegistry.InvalidSigner.selector);
        reg.setRRsetWithSig(node, T_A, rd, deadline, forged);

        bytes memory sig = _signRRset(alicePk, node, T_A, rd, deadline);
        vm.expectRevert(BdnsRegistry.InvalidSigner.selector); // different rdata
        reg.setRRsetWithSig(node, T_A, _a(6, 6, 6, 6), deadline, sig);

        vm.warp(deadline + 1);
        vm.expectRevert(BdnsRegistry.SignatureExpired.selector);
        reg.setRRsetWithSig(node, T_A, rd, deadline, sig);
    }

    function test_SetRRsetWithSigStaleAfterTransfer() public {
        bytes32 node = _buy(alice, LABEL);
        uint256 deadline = _now() + 1 hours;
        bytes memory rd = _a(9, 9, 9, 9);
        bytes memory sig = _signRRset(alicePk, node, T_A, rd, deadline);
        vm.prank(alice);
        reg.transferFrom(alice, bob, uint256(node));
        vm.expectRevert(BdnsRegistry.InvalidSigner.selector);
        reg.setRRsetWithSig(node, T_A, rd, deadline, sig);
    }

    function test_SetRRsetWithSigCrossContractReplayBlocked() public {
        bytes32 node = _buy(alice, LABEL);
        uint256 deadline = _now() + 1 hours;
        bytes memory rd = _a(9, 9, 9, 9);
        bytes memory sig = _signRRset(alicePk, node, T_A, rd, deadline);
        // a second deployment where alice also owns the same name
        (BdnsRegistry reg2, BdnsRegistrar rar2) = _deploy(admin);
        vm.prank(address(rar2));
        reg2.register(LABEL, alice, uint64(_now() + YEAR));
        vm.expectRevert(BdnsRegistry.InvalidSigner.selector);
        reg2.setRRsetWithSig(node, T_A, rd, deadline, sig);
    }

    function test_SetRRsetWithSigCrossChainReplayBlocked() public {
        bytes32 node = _buy(alice, LABEL);
        uint256 deadline = _now() + 1 hours;
        bytes memory rd = _a(9, 9, 9, 9);
        bytes memory sig = _signRRset(alicePk, node, T_A, rd, deadline);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(BdnsRegistry.InvalidSigner.selector);
        reg.setRRsetWithSig(node, T_A, rd, deadline, sig);
    }

    /* ---------------------------------- admin ------------------------------- */

    function test_AdminReplacesRegistrarOnly() public {
        vm.prank(mallory);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, mallory)
        );
        reg.setRegistrar(mallory);
        vm.prank(admin);
        vm.expectRevert(BdnsRegistry.ZeroAddress.selector);
        reg.setRegistrar(address(0));
        vm.prank(admin);
        reg.setRegistrar(bob);
        assertEq(reg.registrar(), bob);
        vm.prank(admin);
        vm.expectRevert(BdnsRegistry.RenounceDisabled.selector);
        reg.renounceOwnership();
    }

    function test_AdminCannotTouchNames() public {
        bytes32 node = _buy(alice, LABEL);
        vm.startPrank(admin);
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.setRRset(node, T_A, _a(6, 6, 6, 6));
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.release(node);
        vm.expectRevert(BdnsRegistry.NotAuthorized.selector);
        reg.setSubname(NAME, "evil", admin);
        vm.stopPrank();
    }

    function test_RegistryRejectsETH() public {
        vm.prank(alice);
        (bool ok,) = address(reg).call{value: 1 ether}("");
        assertFalse(ok);
    }

    function test_NodeHelpers() public view {
        assertEq(reg.nodeOf(NAME), _node(NAME));
        assertEq(reg.nodeForLabel(LABEL), _node(NAME));
        assertTrue(reg.available(_node(NAME)));
    }

    function test_RemovingMissingSubnameIsNoop() public {
        _buy(alice, LABEL);
        vm.prank(alice);
        bytes32 sub = reg.setSubname(NAME, "ghost", address(0));
        assertEq(reg.nameRecord(sub).depth, 0);
        assertEq(reg.generation(sub), 0);
    }

    /* ------------------------------ layout pin ------------------------------ */

    /// The resolver proves these exact slots (resolver/src/bdns_resolver/registry.py).
    function test_StorageLayoutPinned() public {
        bytes32 node = _buy(alice, LABEL);
        vm.prank(alice);
        bytes32 sub = reg.setSubname(NAME, "www", bob);
        bytes memory rd = _a(192, 0, 2, 10);
        _setA(bob, sub, rd);

        uint256 base = uint256(keccak256(abi.encode(sub, uint256(13))));
        uint256 w0 = uint256(vm.load(address(reg), bytes32(base)));
        assertEq(uint64(w0), 0, "expiresAt (subname)");
        assertEq(uint64(w0 >> 64), reg.generation(node), "parentGeneration");
        assertEq(uint8(w0 >> 128), 2, "depth");
        assertEq(vm.load(address(reg), bytes32(base + 1)), node, "parent");

        uint256 base2 = uint256(keccak256(abi.encode(node, uint256(13))));
        assertEq(
            uint64(uint256(vm.load(address(reg), bytes32(base2)))), reg.nameRecord(node).expiresAt
        );

        bytes32 genSlot = keccak256(abi.encode(sub, uint256(14)));
        assertEq(uint256(vm.load(address(reg), genSlot)), 1, "generation mapping at slot 14");

        bytes32 l1 = keccak256(abi.encode(sub, uint256(15)));
        bytes32 l2 = keccak256(abi.encode(uint256(1), l1)); // generation 1
        bytes32 slot = keccak256(abi.encode(uint256(T_A), l2));
        uint256 word = uint256(vm.load(address(reg), slot));
        assertEq(word & 0xff, rd.length * 2, "short bytes: length*2 in the low byte");
        assertEq(bytes6(bytes32(word)), bytes6(rd), "short bytes are left-aligned");
    }
}
