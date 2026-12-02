// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureDNSRegistry} from "../../src/SecureDNSRegistry.sol";

abstract contract RegistryFixture is Test {
    SecureDNSRegistry internal reg;

    address internal admin = makeAddr("admin");
    address internal alice;
    uint256 internal alicePk;
    address internal bob = makeAddr("bob");
    address internal mallory = makeAddr("mallory");
    address internal relayer = makeAddr("relayer");

    uint256 internal constant DEPOSIT = 0.01 ether;
    uint256 internal constant LEASE = 30 days;
    uint256 internal constant GRACE = 7 days; // SecureDNSRegistry.GRACE_PERIOD
    string internal constant NAME = "example.dns";
    string internal constant REC = "192.0.2.10";
    string internal constant EVIL = "198.51.100.66";

    function setUp() public virtual {
        (alice, alicePk) = makeAddrAndKey("alice");
        vm.warp(1_700_000_000);
        reg = new SecureDNSRegistry(admin, DEPOSIT);
        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
        vm.deal(mallory, 100 ether);
    }

    function _salt(address who, string memory name) internal pure returns (bytes32) {
        return keccak256(abi.encode("salt", who, name));
    }

    function _commit(SecureDNSRegistry r, address who, string memory name) internal {
        bytes32 c = r.makeCommitment(name, who, _salt(who, name));
        vm.prank(who);
        r.commit(c);
    }

    function _reveal(SecureDNSRegistry r, address who, string memory name) internal {
        vm.prank(who);
        r.register{value: DEPOSIT}(name, REC, LEASE, _salt(who, name));
    }

    /// Full commit -> wait MIN_REVEAL_DELAY -> reveal flow.
    function _registerOn(SecureDNSRegistry r, address who, string memory name) internal {
        _commit(r, who, name);
        vm.warp(vm.getBlockTimestamp() + r.MIN_REVEAL_DELAY());
        _reveal(r, who, name);
    }

    function _register(address who, string memory name) internal {
        _registerOn(reg, who, name);
    }

    function _h(string memory name) internal pure returns (bytes32) {
        return keccak256(bytes(name));
    }

    function _signUpdate(
        SecureDNSRegistry r,
        uint256 pk,
        string memory name,
        string memory record,
        uint256 lease,
        uint256 deadline
    ) internal view returns (bytes memory) {
        address signer = vm.addr(pk);
        bytes32 structHash = keccak256(
            abi.encode(
                r.UPDATE_TYPEHASH(),
                _h(name),
                keccak256(bytes(record)),
                lease,
                r.nonces(signer),
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", r.domainSeparator(), structHash));
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(rr, s, v);
    }

    function _assertAccounting() internal view {
        assertGe(
            address(reg).balance,
            reg.totalActiveDeposits() + reg.forfeitedWei(),
            "balance must cover active deposits + forfeited pool"
        );
    }
}
