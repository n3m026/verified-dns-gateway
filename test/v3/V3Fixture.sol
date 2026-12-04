// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {BdnsRegistry} from "../../src/v3/BdnsRegistry.sol";
import {BdnsRegistrar} from "../../src/v3/BdnsRegistrar.sol";

abstract contract V3Fixture is Test {
    BdnsRegistry internal reg;
    BdnsRegistrar internal rar;

    address internal admin = makeAddr("admin");
    address internal alice;
    uint256 internal alicePk;
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");
    address internal mallory = makeAddr("mallory");

    string internal constant TLD = "bdns";
    string internal constant LABEL = "example";
    string internal constant NAME = "example.bdns";
    uint256 internal constant YEAR = 365 days;
    uint256 internal constant GRACE = 7 days;
    uint256 internal constant START_PREMIUM = 100 ether;
    uint256 internal constant P3 = 0.5 ether; // per year, 3-char labels
    uint256 internal constant P4 = 0.1 ether;
    uint256 internal constant P5 = 0.005 ether;

    uint16 internal constant T_A = 1;
    uint16 internal constant T_NS = 2;
    uint16 internal constant T_CNAME = 5;
    uint16 internal constant T_TXT = 16;
    uint16 internal constant T_AAAA = 28;
    uint16 internal constant T_DS = 43;

    function setUp() public virtual {
        (alice, alicePk) = makeAddrAndKey("alice");
        vm.warp(1_700_000_000);
        (reg, rar) = _deploy(admin);
        vm.deal(alice, 1_000 ether);
        vm.deal(bob, 1_000 ether);
        vm.deal(carol, 1_000 ether);
        vm.deal(mallory, 1_000 ether);
    }

    /// Deploy registry + registrar; the registry learns the registrar's address up front from
    /// the deployer's next CREATE address (as Deploy scripts do).
    function _deploy(address owner) internal returns (BdnsRegistry r, BdnsRegistrar g) {
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        r = new BdnsRegistry(TLD, owner, predicted);
        g = new BdnsRegistrar(r, owner, [P3, P4, P5], START_PREMIUM);
        assertEq(address(g), predicted, "registrar address prediction");
    }

    function _salt(address who, string memory label) internal pure returns (bytes32) {
        return keccak256(abi.encode("salt", who, label));
    }

    function _node(string memory name) internal pure returns (bytes32) {
        return keccak256(bytes(name));
    }

    function _commit(address who, string memory label) internal {
        bytes32 c = rar.makeCommitment(label, who, _salt(who, label));
        vm.prank(who);
        rar.commit(c);
    }

    function _reveal(address who, string memory label, uint256 duration)
        internal
        returns (bytes32)
    {
        uint256 cost = rar.rentPrice(label, duration) + rar.premium(label);
        vm.prank(who);
        return rar.register{value: cost}(label, duration, _salt(who, label));
    }

    /// commit -> wait MIN_COMMITMENT_AGE -> reveal, paying exactly rent + premium.
    function _buy(address who, string memory label, uint256 duration) internal returns (bytes32) {
        _commit(who, label);
        vm.warp(vm.getBlockTimestamp() + rar.MIN_COMMITMENT_AGE());
        return _reveal(who, label, duration);
    }

    function _buy(address who, string memory label) internal returns (bytes32) {
        return _buy(who, label, YEAR);
    }

    /// One A record (uint16 length + 4 bytes).
    function _a(uint8 a, uint8 b, uint8 c, uint8 d) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(4), a, b, c, d);
    }

    function _setA(address who, bytes32 node, bytes memory rdata) internal {
        vm.prank(who);
        reg.setRRset(node, T_A, rdata);
    }

    function _signRRset(
        uint256 pk,
        bytes32 node,
        uint16 rrtype,
        bytes memory rdata,
        uint256 deadline
    ) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(
            abi.encode(
                reg.SET_RRSET_TYPEHASH(),
                node,
                rrtype,
                keccak256(rdata),
                reg.nonces(vm.addr(pk)),
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", reg.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }
}
