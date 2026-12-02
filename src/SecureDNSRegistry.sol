// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Nonces} from "@openzeppelin/contracts/utils/Nonces.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";

/// @title SecureDNSRegistry
/// @notice On-chain name -> address-record registry with commit-reveal registration,
///         refundable anti-Sybil deposits, a sliding-window rate limit and EIP-712
///         signed (relayed) record updates.
/// @dev Accounting invariant (checked by M3 invariant tests):
///      address(this).balance >= totalActiveDeposits + forfeitedWei
///      (`>=` because ETH can be forced in via selfdestruct / coinbase).
contract SecureDNSRegistry is Ownable2Step, Pausable, ReentrancyGuard, EIP712, Nonces {
    /* ------------------------------------------------------------------ */
    /*                              Constants                             */
    /* ------------------------------------------------------------------ */

    uint256 public constant MIN_REVEAL_DELAY = 60 seconds;
    uint256 public constant MAX_REVEAL_WINDOW = 24 hours;

    uint256 public constant MIN_LEASE = 1 hours;
    uint256 public constant MAX_LEASE = 365 days;
    /// @notice After expiry the name stops resolving, but only its owner can renew, transfer
    ///         or release it for this long; after that anyone may reclaim or sweep it.
    uint256 public constant GRACE_PERIOD = 7 days;

    uint256 public constant RATE_WINDOW = 1 hours;
    uint256 public constant MAX_REGS_PER_WINDOW = 5;

    uint256 public constant MAX_NAME_LENGTH = 253; // RFC 1035 presentation-format limit
    uint256 public constant MAX_RECORD_LENGTH = 64;
    uint256 public constant MAX_SWEEP_BATCH = 50;

    bytes32 public constant UPDATE_TYPEHASH = keccak256(
        "Update(bytes32 nameHash,string record,uint256 leaseSeconds,uint256 nonce,uint256 deadline)"
    );

    /* ------------------------------------------------------------------ */
    /*                               Storage                              */
    /* ------------------------------------------------------------------ */

    struct Domain {
        address owner;
        uint64 expiresAt; // active while block.timestamp <= expiresAt
        uint256 deposit; // refundable to the current owner on release
        string record; // IPv4/IPv6 text; format is validated off-chain by the resolver
    }

    mapping(bytes32 nameHash => Domain) private _domains;
    mapping(bytes32 commitment => uint256 committedAt) public commitments;

    /// @dev Ring buffer of each address's last MAX_REGS_PER_WINDOW registration timestamps.
    mapping(address => uint64[MAX_REGS_PER_WINDOW]) private _regTimes;
    mapping(address => uint256) private _regCursor;

    uint256 public registrationDeposit;
    uint256 public totalActiveDeposits;
    uint256 public forfeitedWei;

    /* ------------------------------------------------------------------ */
    /*                           Events & errors                          */
    /* ------------------------------------------------------------------ */

    event Committed(bytes32 indexed commitment, address indexed by);
    event DomainRegistered(
        bytes32 indexed nameHash,
        string name,
        address indexed owner,
        string record,
        uint64 expiresAt,
        uint256 deposit
    );
    event DomainUpdated(bytes32 indexed nameHash, string record, uint64 expiresAt);
    event DomainTransferred(bytes32 indexed nameHash, address indexed from, address indexed to);
    event DomainReleased(bytes32 indexed nameHash, address indexed owner, uint256 refund);
    event DomainExpired(bytes32 indexed nameHash, address indexed lastOwner, uint256 forfeited);
    event DepositUpdated(uint256 newDeposit);
    event ForfeitedWithdrawn(address indexed to, uint256 amount);

    error InvalidName();
    error InvalidRecord();
    error InvalidLease();
    error WrongDeposit();
    error CommitmentExists();
    error NoCommitment();
    error RevealTooEarly();
    error CommitmentExpired();
    error NameTaken();
    error NotActiveOwner();
    error ZeroAddress();
    error RateLimited();
    error BatchTooLarge();
    error SignatureExpired();
    error InvalidSigner();
    error InsufficientForfeited();
    error TransferFailed();
    error UnsolicitedETH();

    /* ------------------------------------------------------------------ */
    /*                             Constructor                            */
    /* ------------------------------------------------------------------ */

    constructor(address initialOwner, uint256 deposit)
        Ownable(initialOwner)
        EIP712("SecureDNSRegistry", "2")
    {
        registrationDeposit = deposit;
        emit DepositUpdated(deposit);
    }

    /// @dev Plain ETH has no meaning here; only exact registration deposits are accepted.
    receive() external payable {
        revert UnsolicitedETH();
    }

    fallback() external payable {
        revert UnsolicitedETH();
    }

    /* ------------------------------------------------------------------ */
    /*                       Commit-reveal registration                   */
    /* ------------------------------------------------------------------ */

    /// @notice Pure helper so clients compute the exact same commitment as the contract.
    function makeCommitment(string calldata name, address registrant, bytes32 salt)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(keccak256(bytes(name)), registrant, salt));
    }

    /// @notice Step 1: publish a hiding commitment. Reveals nothing about the name.
    function commit(bytes32 commitment) external whenNotPaused {
        uint256 prev = commitments[commitment];
        // Allow re-committing only once the previous identical commitment has gone stale.
        // slither-disable-next-line timestamp
        if (prev != 0 && block.timestamp <= prev + MAX_REVEAL_WINDOW) revert CommitmentExists();
        commitments[commitment] = block.timestamp;
        emit Committed(commitment, msg.sender);
    }

    /// @notice Step 2: reveal and register. The commitment binds msg.sender, so a front-runner
    ///         who copies this calldata recomputes a commitment that does not exist.
    function register(
        string calldata name,
        string calldata record,
        uint256 leaseSeconds,
        bytes32 salt
    ) external payable nonReentrant whenNotPaused {
        _validateName(name);
        _validateRecord(record);
        _validateLease(leaseSeconds);
        if (msg.value != registrationDeposit) revert WrongDeposit();

        bytes32 nameHash = keccak256(bytes(name));
        bytes32 c = keccak256(abi.encode(nameHash, msg.sender, salt));
        uint256 committedAt = commitments[c];
        if (committedAt == 0) revert NoCommitment();
        // slither-disable-next-line timestamp
        if (block.timestamp < committedAt + MIN_REVEAL_DELAY) revert RevealTooEarly();
        // slither-disable-next-line timestamp
        if (block.timestamp > committedAt + MAX_REVEAL_WINDOW) revert CommitmentExpired();
        delete commitments[c];

        Domain storage d = _domains[nameHash];
        if (d.owner != address(0)) {
            if (_isOwned(d)) revert NameTaken(); // active or still in the owner's grace period
            _forfeit(nameHash, d); // lapsed past grace: previous deposit is forfeited
        }

        _consumeRateSlot(msg.sender);

        uint64 expiresAt = SafeCast.toUint64(block.timestamp + leaseSeconds);
        d.owner = msg.sender;
        d.expiresAt = expiresAt;
        d.deposit = msg.value;
        d.record = record;
        totalActiveDeposits += msg.value;

        emit DomainRegistered(nameHash, name, msg.sender, record, expiresAt, msg.value);
    }

    /* ------------------------------------------------------------------ */
    /*                          Owner operations                          */
    /* ------------------------------------------------------------------ */

    function update(string calldata name, string calldata record, uint256 leaseSeconds)
        external
        whenNotPaused
    {
        _update(keccak256(bytes(name)), msg.sender, record, leaseSeconds);
    }

    /// @notice Relayed update authorised by the domain owner's EIP-712 signature.
    /// @dev Replay protection: per-owner nonce + deadline; cross-chain / cross-contract
    ///      replay is prevented by the EIP-712 domain separator (chainId, verifyingContract).
    function updateWithSig(
        string calldata name,
        string calldata record,
        uint256 leaseSeconds,
        uint256 deadline,
        bytes calldata signature
    ) external whenNotPaused {
        // slither-disable-next-line timestamp
        if (block.timestamp > deadline) revert SignatureExpired();
        bytes32 nameHash = keccak256(bytes(name));
        address owner_ = _domains[nameHash].owner;

        bytes32 structHash = keccak256(
            abi.encode(
                UPDATE_TYPEHASH,
                nameHash,
                keccak256(bytes(record)),
                leaseSeconds,
                nonces(owner_),
                deadline
            )
        );
        address signer = ECDSA.recover(_hashTypedDataV4(structHash), signature);
        if (signer == address(0) || signer != owner_) revert InvalidSigner();
        _useNonce(owner_);

        _update(nameHash, signer, record, leaseSeconds);
    }

    /// @notice Transfer a domain (active or in grace). The deposit (and its refund right) moves with it.
    function transfer(string calldata name, address to) external whenNotPaused {
        bytes32 nameHash = keccak256(bytes(name));
        Domain storage d = _domains[nameHash];
        _requireOwner(d, msg.sender);
        if (to == address(0) || to == address(this)) revert ZeroAddress();
        d.owner = to;
        emit DomainTransferred(nameHash, msg.sender, to);
    }

    /// @notice Release a domain (active or in grace) and refund its deposit. Not pausable: exit
    ///         is always open.
    function release(string calldata name) external nonReentrant {
        bytes32 nameHash = keccak256(bytes(name));
        Domain storage d = _domains[nameHash];
        _requireOwner(d, msg.sender);

        // Effects
        uint256 refund = d.deposit;
        totalActiveDeposits -= refund;
        delete _domains[nameHash];
        emit DomainReleased(nameHash, msg.sender, refund);

        // Interaction
        // slither-disable-next-line low-level-calls -- call is the recommended ETH transfer
        (bool ok,) = payable(msg.sender).call{value: refund}("");
        if (!ok) revert TransferFailed();
    }

    /* ------------------------------------------------------------------ */
    /*                         Permissionless upkeep                      */
    /* ------------------------------------------------------------------ */

    /// @notice Move deposits of domains lapsed past the grace period to the forfeited pool and
    ///         free their storage.
    function sweepExpired(string[] calldata names) external {
        if (names.length > MAX_SWEEP_BATCH) revert BatchTooLarge();
        uint256 swept = 0;
        for (uint256 i; i < names.length; ++i) {
            bytes32 nameHash = keccak256(bytes(names[i]));
            Domain storage d = _domains[nameHash];
            // slither-disable-next-line timestamp
            if (d.owner != address(0) && !_isOwned(d)) {
                uint256 dep = d.deposit;
                swept += dep;
                emit DomainExpired(nameHash, d.owner, dep);
                // slither-disable-next-line costly-loop -- freeing the slot is the point of sweeping
                delete _domains[nameHash];
            }
        }
        // Accounting is written once per batch, not once per name (Slither costly-loop).
        if (swept != 0) {
            totalActiveDeposits -= swept;
            forfeitedWei += swept;
        }
    }

    /* ------------------------------------------------------------------ */
    /*                                Admin                               */
    /* ------------------------------------------------------------------ */

    /// @dev Renouncing would strand `forfeitedWei` forever; ownership can only be transferred.
    function renounceOwnership() public view override onlyOwner {
        revert ZeroAddress();
    }

    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }

    /// @notice Applies to future registrations only; existing deposits keep their stored amount.
    function setRegistrationDeposit(uint256 newDeposit) external onlyOwner {
        registrationDeposit = newDeposit;
        emit DepositUpdated(newDeposit);
    }

    /// @notice Withdraw forfeited deposits. Bounded by `forfeitedWei`, so active deposits
    ///         (and any force-sent ETH) are unreachable through this path.
    function withdrawForfeited(address payable to, uint256 amount) external nonReentrant onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        if (amount > forfeitedWei) revert InsufficientForfeited();
        forfeitedWei -= amount;
        emit ForfeitedWithdrawn(to, amount);
        // slither-disable-next-line low-level-calls -- call is the recommended ETH transfer
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /* ------------------------------------------------------------------ */
    /*                                Views                               */
    /* ------------------------------------------------------------------ */

    /// @notice Resolve a name. Returns `active = false` instead of reverting for missing or
    ///         expired names, so resolvers can answer NXDOMAIN without try/catch.
    function resolve(string calldata name)
        external
        view
        returns (bool active, string memory record, uint64 expiresAt)
    {
        Domain storage d = _domains[keccak256(bytes(name))];
        // slither-disable-next-line timestamp
        if (d.owner == address(0) || !_isActive(d)) return (false, "", d.expiresAt);
        return (true, d.record, d.expiresAt);
    }

    function getDomain(bytes32 nameHash) external view returns (Domain memory) {
        return _domains[nameHash];
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /* ------------------------------------------------------------------ */
    /*                              Internals                             */
    /* ------------------------------------------------------------------ */

    function _update(bytes32 nameHash, address caller, string calldata record, uint256 leaseSeconds)
        internal
    {
        _validateRecord(record);
        _validateLease(leaseSeconds);
        Domain storage d = _domains[nameHash];
        _requireOwner(d, caller);
        uint64 expiresAt = SafeCast.toUint64(block.timestamp + leaseSeconds);
        d.record = record;
        d.expiresAt = expiresAt;
        emit DomainUpdated(nameHash, record, expiresAt);
    }

    function _forfeit(bytes32 nameHash, Domain storage d) internal {
        uint256 dep = d.deposit;
        totalActiveDeposits -= dep;
        forfeitedWei += dep;
        emit DomainExpired(nameHash, d.owner, dep);
    }

    function _isActive(Domain storage d) internal view returns (bool) {
        // slither-disable-next-line timestamp
        return block.timestamp <= d.expiresAt;
    }

    /// @dev Owner controls the name until expiresAt + GRACE_PERIOD. uint256 addition of two
    ///      bounded values (uint64 + 7 days) cannot overflow.
    function _isOwned(Domain storage d) internal view returns (bool) {
        // slither-disable-next-line timestamp
        return block.timestamp <= uint256(d.expiresAt) + GRACE_PERIOD;
    }

    function _requireOwner(Domain storage d, address who) internal view {
        // slither-disable-next-line timestamp
        if (d.owner == address(0) || d.owner != who || !_isOwned(d)) revert NotActiveOwner();
    }

    /// @dev Exact sliding window: the slot about to be overwritten holds the oldest of the
    ///      last MAX_REGS_PER_WINDOW registrations; it must be older than RATE_WINDOW.
    function _consumeRateSlot(address who) internal {
        uint256 cursor = _regCursor[who];
        uint64 oldest = _regTimes[who][cursor];
        // slither-disable-next-line timestamp
        if (oldest != 0 && block.timestamp < uint256(oldest) + RATE_WINDOW) revert RateLimited();
        _regTimes[who][cursor] = SafeCast.toUint64(block.timestamp);
        _regCursor[who] = (cursor + 1) % MAX_REGS_PER_WINDOW;
    }

    /// @dev Canonical lowercase LDH names only (a-z, 0-9, '-', '.'), so case/variant spoofing
    ///      ("EXAMPLE.dns" vs "example.dns") is impossible by construction.
    ///      Simplified: no IDNA/punycode handling, 63-byte label limit not enforced.
    function _validateName(string calldata name) internal pure {
        bytes calldata b = bytes(name);
        uint256 len = b.length;
        if (len == 0 || len > MAX_NAME_LENGTH) revert InvalidName();
        if (b[0] == "." || b[len - 1] == "." || b[0] == "-" || b[len - 1] == "-") {
            revert InvalidName();
        }
        for (uint256 i; i < len; ++i) {
            bytes1 c = b[i];
            // Index math is safe: b[0] and b[len-1] are neither '.' nor '-' (checked above).
            bool ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9")
                || (c == "-" && b[i - 1] != "." && b[i + 1] != ".") || (c == "." && b[i - 1] != ".");
            // forge-lint: disable-next-line(require-revert-in-loop) -- fail fast on bad input
            if (!ok) revert InvalidName();
        }
    }

    function _validateRecord(string calldata record) internal pure {
        uint256 len = bytes(record).length;
        if (len == 0 || len > MAX_RECORD_LENGTH) revert InvalidRecord();
    }

    function _validateLease(uint256 leaseSeconds) internal pure {
        if (leaseSeconds < MIN_LEASE || leaseSeconds > MAX_LEASE) revert InvalidLease();
    }
}
