// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Nonces} from "@openzeppelin/contracts/utils/Nonces.sol";

/// @title BdnsRegistry (v3)
/// @notice Core name registry for one TLD. Names are ERC-721 tokens (`tokenId = uint256(node)`),
///         `node = keccak256(bytes(fullName))` for the canonical lowercase name ("www.example.bdns").
///
///         - Second-level names (`label.tld`, depth 1) are created and renewed only by the
///           authorised registrar, which handles commit-reveal, pricing and rate limits.
///         - Subnames (depth 2..MAX_DEPTH) are created, replaced and removed only by whoever
///           controls the parent (parent authority). A subname dies when its parent expires,
///           is released, or is re-registered by someone else (generation check).
///         - DNS data is stored per name as RRsets in DNS wire format, keyed by
///           (node, generation, rrtype), so re-creating a name starts with no records.
///
///         The registry holds no ETH and has no pause: once a name exists, its owner can always
///         manage records, transfer and release it. The admin can only replace the registrar.
contract BdnsRegistry is ERC721, Ownable2Step, EIP712, Nonces {
    /* ------------------------------------------------------------------ */
    /*                              Constants                             */
    /* ------------------------------------------------------------------ */

    /// @notice After expiry a 2LD stops resolving, but its owner keeps control for this long.
    uint256 public constant GRACE_PERIOD = 7 days;
    /// @notice 2LDs have depth 1; the deepest subname has depth 4 (a.b.c.example.tld).
    uint8 public constant MAX_DEPTH = 4;
    uint256 public constant MAX_NAME_LENGTH = 253; // RFC 1035 presentation format
    uint256 public constant MAX_LABEL_LENGTH = 63; // RFC 1035
    /// @notice Largest encoded RRset. Bounds storage, gas and the resolver's proof size
    ///         (header slot + 16 data slots).
    uint256 public constant MAX_RRSET_BYTES = 512;

    bytes32 public constant SET_RRSET_TYPEHASH = keccak256(
        "SetRRset(bytes32 node,uint16 rrtype,bytes32 rdataHash,uint256 nonce,uint256 deadline)"
    );

    /* ------------------------------------------------------------------ */
    /*                               Storage                              */
    /* ------------------------------------------------------------------ */
    // Layout is pinned by test_StorageLayoutPinned (the resolver proves these slots).

    struct NameRecord {
        uint64 expiresAt; // depth 1 only; subnames inherit liveness from their parent
        uint64 parentGeneration; // generation of `parent` when this subname was created
        uint8 depth; // 0 = does not exist
        bytes32 parent; // tldNode for 2LDs
    }

    string public tld;
    address public registrar;
    mapping(bytes32 node => NameRecord) private _names;
    /// @notice Incremented every time a node is (re)created. Never reset, so records and
    ///         subnames of an earlier incarnation can never come back.
    mapping(bytes32 node => uint64) public generation;
    /// @dev node => generation => rrtype => encoded RRset (sequence of uint16 length + RDATA).
    mapping(bytes32 node => mapping(uint64 gen => mapping(uint16 rrtype => bytes))) private _rrsets;

    bytes32 public immutable tldNode;

    /* ------------------------------------------------------------------ */
    /*                           Events & errors                          */
    /* ------------------------------------------------------------------ */

    // Every event that changes what a name resolves to has `node` as its first indexed topic,
    // which the resolver's cache invalidation relies on.
    event NameRegistered(
        bytes32 indexed node,
        string name,
        address indexed owner,
        uint64 expiresAt,
        uint64 generation
    );
    event NameRenewed(bytes32 indexed node, uint64 expiresAt);
    event NameReclaimed(bytes32 indexed node, address indexed previousOwner);
    event SubnameSet(
        bytes32 indexed node, bytes32 indexed parent, string name, address owner, uint64 generation
    );
    event NameRemoved(bytes32 indexed node);
    event RRsetChanged(bytes32 indexed node, uint16 indexed rrtype, bytes rdata);
    event RegistrarChanged(address indexed registrar);

    error InvalidLabel();
    error InvalidName();
    error InvalidExpiry();
    error InvalidRRtype();
    error InvalidRRset();
    error NameUnavailable();
    error NotControllable();
    error NotAuthorized();
    error NotRegistrar();
    error TooDeep();
    error ZeroAddress();
    error SignatureExpired();
    error InvalidSigner();
    error RenounceDisabled();

    /* ------------------------------------------------------------------ */
    /*                             Constructor                            */
    /* ------------------------------------------------------------------ */

    /// @param tld_ the single label this registry manages (e.g. "bdns").
    /// @param admin owner (intended: a TimelockController behind a multisig).
    /// @param registrar_ initial registrar (may be a pre-computed CREATE address).
    constructor(string memory tld_, address admin, address registrar_)
        ERC721("bdns name", "BDNS")
        Ownable(admin)
        EIP712("BdnsRegistry", "3")
    {
        _validateLabel(bytes(tld_));
        if (registrar_ == address(0)) revert ZeroAddress();
        tld = tld_;
        tldNode = keccak256(bytes(tld_));
        registrar = registrar_;
        emit RegistrarChanged(registrar_);
    }

    /* ------------------------------------------------------------------ */
    /*                       Registrar-only (2LD lifecycle)               */
    /* ------------------------------------------------------------------ */

    modifier onlyRegistrar() {
        if (msg.sender != registrar) revert NotRegistrar();
        _;
    }

    /// @notice Create `label.tld` for `owner`. A lapsed (past grace) previous owner loses it.
    function register(string calldata label, address owner, uint64 expiresAt)
        external
        onlyRegistrar
        returns (bytes32 node)
    {
        _validateLabel(bytes(label));
        if (owner == address(0)) revert ZeroAddress();
        // slither-disable-next-line timestamp
        if (expiresAt <= block.timestamp) revert InvalidExpiry();
        string memory name = string.concat(label, ".", tld);
        if (bytes(name).length > MAX_NAME_LENGTH) revert InvalidName();
        node = keccak256(bytes(name));

        if (_names[node].depth != 0) {
            if (_alive(node, GRACE_PERIOD)) revert NameUnavailable();
            address previous = _ownerOf(uint256(node));
            _burn(uint256(node));
            emit NameReclaimed(node, previous);
        }

        uint64 gen = ++generation[node];
        _names[node] =
            NameRecord({expiresAt: expiresAt, parentGeneration: 0, depth: 1, parent: tldNode});
        // forge-lint: disable-next-line(unsafe-oz-erc721-mint) -- no receiver callback, so no reentrancy
        _mint(owner, uint256(node));
        emit NameRegistered(node, name, owner, expiresAt, gen);
    }

    /// @notice Extend a 2LD's expiry (active or in grace).
    function renew(bytes32 node, uint64 newExpiresAt) external onlyRegistrar {
        NameRecord storage n = _names[node];
        // slither-disable-next-line timestamp -- lease check
        if (n.depth != 1 || !_alive(node, GRACE_PERIOD)) revert NotControllable();
        if (newExpiresAt <= n.expiresAt) revert InvalidExpiry();
        n.expiresAt = newExpiresAt;
        emit NameRenewed(node, newExpiresAt);
    }

    /* ------------------------------------------------------------------ */
    /*                     Owner / operator operations                    */
    /* ------------------------------------------------------------------ */

    /// @notice Create, replace (`owner` != 0) or remove (`owner` == 0) `label.parentName`.
    ///         Only the parent's owner or an ERC-721 operator of the parent may do this, and it
    ///         overrides any existing subname of that label (parent authority).
    function setSubname(string calldata parentName, string calldata label, address owner)
        external
        returns (bytes32 node)
    {
        bytes32 parentNode = keccak256(bytes(parentName));
        _requireAuthorized(parentNode);
        uint8 parentDepth = _names[parentNode].depth;
        if (parentDepth >= MAX_DEPTH) revert TooDeep();
        _validateLabel(bytes(label));
        string memory name = string.concat(label, ".", parentName);
        if (bytes(name).length > MAX_NAME_LENGTH) revert InvalidName();
        node = keccak256(bytes(name));

        if (_names[node].depth != 0) {
            _burn(uint256(node));
            delete _names[node];
            emit NameRemoved(node);
        }
        if (owner == address(0)) return node;

        uint64 gen = ++generation[node];
        _names[node] = NameRecord({
            expiresAt: 0,
            parentGeneration: generation[parentNode],
            depth: parentDepth + 1,
            parent: parentNode
        });
        // forge-lint: disable-next-line(unsafe-oz-erc721-mint) -- no receiver callback, so no reentrancy
        _mint(owner, uint256(node));
        emit SubnameSet(node, parentNode, name, owner, gen);
    }

    /// @notice Give up a name (2LD or subname). No refund: rent is not refundable.
    function release(bytes32 node) external {
        _requireAuthorized(node);
        _burn(uint256(node));
        delete _names[node];
        emit NameRemoved(node);
    }

    /// @notice Set (or, with empty `rdata`, delete) the RRset of type `rrtype` at `node`.
    /// @param rdata sequence of records, each a big-endian uint16 RDATA length followed by the
    ///        RDATA in DNS wire format (RFC 1035 section 3.3). The resolver validates RDATA.
    function setRRset(bytes32 node, uint16 rrtype, bytes calldata rdata) external {
        _requireAuthorized(node);
        _setRRset(node, rrtype, rdata);
    }

    /// @notice Relayed `setRRset` authorised by the owner's EIP-712 signature. Replay protection:
    ///         per-owner nonce, deadline, and a domain separator bound to chain and contract.
    function setRRsetWithSig(
        bytes32 node,
        uint16 rrtype,
        bytes calldata rdata,
        uint256 deadline,
        bytes calldata signature
    ) external {
        // slither-disable-next-line timestamp
        if (block.timestamp > deadline) revert SignatureExpired();
        if (!_alive(node, GRACE_PERIOD)) revert NotControllable();
        address owner_ = _ownerOf(uint256(node));
        bytes32 structHash = keccak256(
            abi.encode(SET_RRSET_TYPEHASH, node, rrtype, keccak256(rdata), nonces(owner_), deadline)
        );
        address signer = ECDSA.recover(_hashTypedDataV4(structHash), signature);
        if (signer == address(0) || signer != owner_) revert InvalidSigner();
        _useNonce(owner_);
        _setRRset(node, rrtype, rdata);
    }

    /* ------------------------------------------------------------------ */
    /*                                Admin                               */
    /* ------------------------------------------------------------------ */

    /// @notice Replace the registrar (new pricing / registration rules) without moving names.
    function setRegistrar(address registrar_) external onlyOwner {
        if (registrar_ == address(0)) revert ZeroAddress();
        registrar = registrar_;
        emit RegistrarChanged(registrar_);
    }

    function renounceOwnership() public view override onlyOwner {
        revert RenounceDisabled();
    }

    /* ------------------------------------------------------------------ */
    /*                                Views                               */
    /* ------------------------------------------------------------------ */

    function nodeOf(string calldata name) external pure returns (bytes32) {
        return keccak256(bytes(name));
    }

    function nodeForLabel(string calldata label) external view returns (bytes32) {
        return keccak256(bytes(string.concat(label, ".", tld)));
    }

    function nameRecord(bytes32 node) external view returns (NameRecord memory) {
        return _names[node];
    }

    /// @notice True while the name resolves: it exists, its 2LD ancestor is unexpired and every
    ///         link in the chain belongs to the parent's current generation.
    function isLive(bytes32 node) public view returns (bool) {
        return _alive(node, 0);
    }

    /// @notice True while the owner can manage the name (live, or its 2LD is within grace).
    function controllable(bytes32 node) public view returns (bool) {
        return _alive(node, GRACE_PERIOD);
    }

    /// @notice A 2LD label can be registered: never registered, released, or lapsed past grace.
    function available(bytes32 node) external view returns (bool) {
        // slither-disable-next-line timestamp -- lease check
        return _names[node].depth == 0 || !_alive(node, GRACE_PERIOD);
    }

    /// @notice The RRset of `rrtype` at `node`, or empty if the name is not live.
    function rrset(bytes32 node, uint16 rrtype) external view returns (bytes memory) {
        if (!_alive(node, 0)) return "";
        return _rrsets[node][generation[node]][rrtype];
    }

    /// @notice Owner of a controllable name; reverts for missing, lapsed or orphaned names.
    function ownerOf(uint256 tokenId) public view override returns (address) {
        if (!_alive(bytes32(tokenId), GRACE_PERIOD)) revert ERC721NonexistentToken(tokenId);
        return super.ownerOf(tokenId);
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /* ------------------------------------------------------------------ */
    /*                              Internals                             */
    /* ------------------------------------------------------------------ */

    /// @dev Transfers (not mints or burns) require the name to be controllable, so a lapsed
    ///      2LD or an orphaned subname cannot be sold.
    function _update(address to, uint256 tokenId, address auth)
        internal
        override
        returns (address)
    {
        if (to != address(0) && _ownerOf(tokenId) != address(0)) {
            if (!_alive(bytes32(tokenId), GRACE_PERIOD)) revert NotControllable();
        }
        return super._update(to, tokenId, auth);
    }

    /// @dev Walk up to the 2LD. `slack` = 0 for resolution, GRACE_PERIOD for owner control.
    ///      Depth strictly decreases along the chain, so the loop ends within MAX_DEPTH steps.
    function _alive(bytes32 node, uint256 slack) internal view returns (bool) {
        for (uint256 i; i < MAX_DEPTH; ++i) {
            NameRecord storage n = _names[node];
            uint8 depth = n.depth;
            if (depth == 0) return false;
            // slither-disable-next-line timestamp
            if (depth == 1) return block.timestamp <= uint256(n.expiresAt) + slack;
            bytes32 parent = n.parent;
            if (generation[parent] != n.parentGeneration) return false;
            node = parent;
        }
        return false;
    }

    function _requireAuthorized(bytes32 node) internal view {
        if (!_alive(node, GRACE_PERIOD)) revert NotControllable();
        address owner_ = _ownerOf(uint256(node));
        if (!_isAuthorized(owner_, msg.sender, uint256(node))) revert NotAuthorized();
    }

    function _setRRset(bytes32 node, uint16 rrtype, bytes calldata rdata) internal {
        _validateRRset(_names[node].depth, rrtype, rdata);
        uint64 gen = generation[node];
        if (rdata.length == 0) delete _rrsets[node][gen][rrtype];
        else _rrsets[node][gen][rrtype] = rdata;
        emit RRsetChanged(node, rrtype, rdata);
    }

    /// @dev Types the zone itself synthesises (SOA, DNSSEC) or that are not data (OPT, meta and
    ///      query types 128-255) are rejected. NS and DS are delegation data and only make sense
    ///      at a 2LD (the zone cut). The framing must be exact: no trailing or truncated record.
    function _validateRRset(uint8 depth, uint16 rrtype, bytes calldata rdata) internal pure {
        if (
            rrtype == 0 || rrtype == 6 || rrtype == 41 || rrtype == 46 || rrtype == 47
                || rrtype == 48 || rrtype == 50 || rrtype == 51 || (rrtype >= 128 && rrtype <= 255)
        ) revert InvalidRRtype();
        if ((rrtype == 2 || rrtype == 43) && depth != 1) revert InvalidRRtype();
        uint256 len = rdata.length;
        if (len > MAX_RRSET_BYTES) revert InvalidRRset();
        uint256 i = 0;
        while (i < len) {
            // forge-lint: disable-next-line(require-revert-in-loop) -- fail fast on bad framing
            if (i + 2 > len) revert InvalidRRset();
            uint256 rdlen = (uint256(uint8(rdata[i])) << 8) | uint256(uint8(rdata[i + 1]));
            // forge-lint: disable-next-line(require-revert-in-loop) -- fail fast on bad framing
            if (rdlen == 0) revert InvalidRRset();
            i += 2 + rdlen;
        }
        if (i != len) revert InvalidRRset();
    }

    /// @dev One LDH label: 1-63 of a-z 0-9 '-', no leading/trailing hyphen, and a hyphen pair at
    ///      positions 3-4 only in IDNA A-labels ("xn--", RFC 5891 section 4.2.3.1). Uppercase is
    ///      rejected so each name has exactly one spelling.
    function _validateLabel(bytes memory b) internal pure {
        uint256 len = b.length;
        if (len == 0 || len > MAX_LABEL_LENGTH) revert InvalidLabel();
        if (b[0] == "-" || b[len - 1] == "-") revert InvalidLabel();
        for (uint256 i; i < len; ++i) {
            bytes1 c = b[i];
            bool ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "-";
            // forge-lint: disable-next-line(require-revert-in-loop) -- fail fast on bad input
            if (!ok) revert InvalidLabel();
        }
        if (len >= 4 && b[2] == "-" && b[3] == "-" && !(b[0] == "x" && b[1] == "n")) {
            revert InvalidLabel();
        }
    }
}
