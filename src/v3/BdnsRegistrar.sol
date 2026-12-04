// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {BdnsRegistry} from "./BdnsRegistry.sol";

/// @title BdnsRegistrar (v3)
/// @notice Sells second-level names of one BdnsRegistry.
///
///         - Commit-reveal bound to the registrant (60 s to 24 h), as in ENS's controller.
///         - Annual rent priced by label length; anyone may pay to renew any name.
///         - A lapsed name (past the 7-day grace) carries a premium that halves every day and
///           reaches zero after 21 days, so it is not simply won by the fastest bot.
///         - At most 5 registrations per address per rolling hour.
///         - Bounded admin: prices move at most 2x per 30 days; a pause lasts at most 14 days and
///           cannot be renewed back-to-back; renewals are never paused.
///
///         Every wei the contract holds is earned revenue: overpayments are refunded in the same
///         transaction and nothing is refundable later, so `withdraw` cannot touch user funds.
contract BdnsRegistrar is Ownable2Step, ReentrancyGuard {
    /* ------------------------------------------------------------------ */
    /*                              Constants                             */
    /* ------------------------------------------------------------------ */

    uint256 public constant MIN_COMMITMENT_AGE = 60 seconds;
    uint256 public constant MAX_COMMITMENT_AGE = 24 hours;
    uint256 public constant MIN_DURATION = 28 days;
    /// @notice No name may be paid up for more than this far into the future.
    uint256 public constant MAX_TERM = 5 * 365 days;
    uint256 public constant MIN_LABEL_LENGTH = 3;

    uint256 public constant RATE_WINDOW = 1 hours;
    uint256 public constant MAX_REGS_PER_WINDOW = 5;

    uint256 public constant PREMIUM_PERIOD = 21 days;
    uint256 public constant PRICE_COOLDOWN = 30 days;
    uint256 public constant MAX_PRICE_FACTOR = 2;
    uint256 public constant MAX_PAUSE = 14 days;
    uint256 public constant PAUSE_COOLDOWN = 7 days;

    /* ------------------------------------------------------------------ */
    /*                               Storage                              */
    /* ------------------------------------------------------------------ */

    BdnsRegistry public immutable registry;
    /// @notice Premium at the moment a name leaves its grace period.
    uint256 public immutable startPremium;

    /// @notice Rent per 365 days, in wei, for labels of 3, 4 and 5+ characters.
    uint256[3] public pricePerYear;
    uint256 public lastPriceChange;
    uint64 public pausedUntil;
    uint64 public nextPauseAllowedAt;

    mapping(bytes32 commitment => uint256 committedAt) public commitments;
    mapping(address => uint64[MAX_REGS_PER_WINDOW]) private _regTimes;
    mapping(address => uint256) private _regCursor;

    /* ------------------------------------------------------------------ */
    /*                           Events & errors                          */
    /* ------------------------------------------------------------------ */

    event Committed(bytes32 indexed commitment, address indexed by);
    event NamePurchased(
        bytes32 indexed node, string label, address indexed owner, uint256 rent, uint256 premium
    );
    event NameRenewalPaid(
        bytes32 indexed node, address indexed payer, uint256 rent, uint64 expiresAt
    );
    event PricesChanged(uint256[3] pricePerYear);
    event RegistrarPaused(uint64 until);
    event RegistrarUnpaused();
    event Withdrawn(address indexed to, uint256 amount);

    error CommitmentExists();
    error NoCommitment();
    error RevealTooEarly();
    error CommitmentExpired();
    error LabelTooShort();
    error InvalidDuration();
    error InsufficientPayment();
    error RateLimited();
    error IsPaused();
    error PauseCooldown();
    error PriceCooldown();
    error PriceOutOfBounds();
    error ZeroAddress();
    error TransferFailed();
    error UnsolicitedETH();
    error RenounceDisabled();

    /* ------------------------------------------------------------------ */
    /*                             Constructor                            */
    /* ------------------------------------------------------------------ */

    constructor(
        BdnsRegistry registry_,
        address admin,
        uint256[3] memory prices,
        uint256 startPremium_
    ) Ownable(admin) {
        for (uint256 i; i < 3; ++i) {
            // forge-lint: disable-next-line(require-revert-in-loop) -- 3 iterations
            if (prices[i] == 0) revert PriceOutOfBounds();
        }
        registry = registry_;
        startPremium = startPremium_;
        pricePerYear = prices;
        // slither-disable-next-line timestamp
        lastPriceChange = block.timestamp;
        emit PricesChanged(prices);
    }

    receive() external payable {
        revert UnsolicitedETH();
    }

    fallback() external payable {
        revert UnsolicitedETH();
    }

    /* ------------------------------------------------------------------ */
    /*                       Commit-reveal registration                   */
    /* ------------------------------------------------------------------ */

    function makeCommitment(string calldata label, address registrant, bytes32 salt)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(keccak256(bytes(label)), registrant, salt));
    }

    function commit(bytes32 commitment) external {
        _requireNotPaused();
        uint256 prev = commitments[commitment];
        // slither-disable-next-line timestamp
        if (prev != 0 && block.timestamp <= prev + MAX_COMMITMENT_AGE) revert CommitmentExists();
        commitments[commitment] = block.timestamp;
        emit Committed(commitment, msg.sender);
    }

    /// @notice Reveal and buy `label.tld` for `duration` seconds. Pays rent plus any premium;
    ///         the excess of `msg.value` is refunded.
    function register(string calldata label, uint256 duration, bytes32 salt)
        external
        payable
        nonReentrant
        returns (bytes32 node)
    {
        _requireNotPaused();
        if (duration < MIN_DURATION || duration > MAX_TERM) revert InvalidDuration();

        bytes32 c = makeCommitment(label, msg.sender, salt);
        uint256 committedAt = commitments[c];
        if (committedAt == 0) revert NoCommitment();
        // slither-disable-next-line timestamp
        if (block.timestamp < committedAt + MIN_COMMITMENT_AGE) revert RevealTooEarly();
        // slither-disable-next-line timestamp
        if (block.timestamp > committedAt + MAX_COMMITMENT_AGE) revert CommitmentExpired();
        delete commitments[c];

        uint256 rent = rentPrice(label, duration);
        uint256 prem = premium(label);
        uint256 cost = rent + prem;
        if (msg.value < cost) revert InsufficientPayment();
        _consumeRateSlot(msg.sender);

        // The registry validates the label and rejects names that are still owned.
        node = registry.register(label, msg.sender, SafeCast.toUint64(block.timestamp + duration));
        // forge-lint: disable-next-line(reentrancy-events) -- `registry` is immutable and trusted
        emit NamePurchased(node, label, msg.sender, rent, prem);
        _refund(msg.value - cost);
    }

    /// @notice Extend `label.tld` by `duration`. Anyone may pay; works while paused and during
    ///         the grace period.
    function renew(string calldata label, uint256 duration) external payable nonReentrant {
        if (duration == 0) revert InvalidDuration();
        bytes32 node = registry.nodeForLabel(label);
        uint256 newExpiry = uint256(registry.nameRecord(node).expiresAt) + duration;
        // slither-disable-next-line timestamp
        if (newExpiry > block.timestamp + MAX_TERM) revert InvalidDuration();
        uint256 rent = rentPrice(label, duration);
        if (msg.value < rent) revert InsufficientPayment();

        uint64 expiresAt = SafeCast.toUint64(newExpiry);
        registry.renew(node, expiresAt); // reverts unless the 2LD is active or in grace
        // forge-lint: disable-next-line(reentrancy-events) -- `registry` is immutable and trusted
        emit NameRenewalPaid(node, msg.sender, rent, expiresAt);
        _refund(msg.value - rent);
    }

    /* ------------------------------------------------------------------ */
    /*                                Pricing                             */
    /* ------------------------------------------------------------------ */

    /// @notice Rent for `duration` seconds, pro rata of the yearly price for the label's length.
    function rentPrice(string calldata label, uint256 duration) public view returns (uint256) {
        uint256 len = bytes(label).length;
        if (len < MIN_LABEL_LENGTH) revert LabelTooShort();
        uint256 tier = len == 3 ? 0 : len == 4 ? 1 : 2;
        return pricePerYear[tier] * duration / 365 days;
    }

    /// @notice Temporary premium of a lapsed name: `startPremium` halving every day (linear
    ///         within a day), shifted down so it reaches exactly 0 at PREMIUM_PERIOD.
    function premium(string calldata label) public view returns (uint256) {
        BdnsRegistry.NameRecord memory n = registry.nameRecord(registry.nodeForLabel(label));
        if (n.depth != 1) return 0;
        uint256 releasedAt = uint256(n.expiresAt) + registry.GRACE_PERIOD();
        // slither-disable-next-line timestamp
        if (block.timestamp <= releasedAt) return 0; // still owned; register() will revert anyway
        uint256 elapsed = block.timestamp - releasedAt;
        // slither-disable-next-line timestamp
        if (elapsed >= PREMIUM_PERIOD) return 0;
        uint256 day = elapsed / 1 days;
        uint256 v0 = startPremium >> day;
        uint256 v1 = startPremium >> (day + 1);
        // slither-disable-next-line weak-prng -- `%` interpolates within a day; not randomness
        uint256 v = v0 - (v0 - v1) * (elapsed % 1 days) / 1 days;
        uint256 floor = startPremium >> (PREMIUM_PERIOD / 1 days);
        return v > floor ? v - floor : 0;
    }

    /* ------------------------------------------------------------------ */
    /*                                Admin                               */
    /* ------------------------------------------------------------------ */

    /// @notice Each price may move by at most MAX_PRICE_FACTOR either way, once per cooldown.
    function setPrices(uint256[3] calldata prices) external onlyOwner {
        // slither-disable-next-line timestamp
        if (block.timestamp < lastPriceChange + PRICE_COOLDOWN) revert PriceCooldown();
        for (uint256 i; i < 3; ++i) {
            uint256 cur = pricePerYear[i];
            uint256 p = prices[i];
            bool bad = p == 0 || p > cur * MAX_PRICE_FACTOR || p * MAX_PRICE_FACTOR < cur;
            // forge-lint: disable-next-line(require-revert-in-loop) -- 3 iterations
            if (bad) revert PriceOutOfBounds();
        }
        pricePerYear = prices;
        lastPriceChange = block.timestamp;
        emit PricesChanged(prices);
    }

    /// @notice Stop new commitments and registrations for at most MAX_PAUSE. Renewals, records,
    ///         transfers and releases are unaffected.
    function pause() external onlyOwner {
        // slither-disable-next-line timestamp
        if (block.timestamp < nextPauseAllowedAt) revert PauseCooldown();
        uint64 until = SafeCast.toUint64(block.timestamp + MAX_PAUSE);
        pausedUntil = until;
        nextPauseAllowedAt = SafeCast.toUint64(uint256(until) + PAUSE_COOLDOWN);
        emit RegistrarPaused(until);
    }

    function unpause() external onlyOwner {
        pausedUntil = SafeCast.toUint64(block.timestamp);
        nextPauseAllowedAt = SafeCast.toUint64(block.timestamp + PAUSE_COOLDOWN);
        emit RegistrarUnpaused();
    }

    function paused() public view returns (bool) {
        // slither-disable-next-line timestamp
        return block.timestamp < pausedUntil;
    }

    function withdraw(address payable to, uint256 amount) external nonReentrant onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        emit Withdrawn(to, amount);
        // slither-disable-next-line low-level-calls,arbitrary-send-eth -- owner-only, bounded by balance
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    function renounceOwnership() public view override onlyOwner {
        revert RenounceDisabled();
    }

    /* ------------------------------------------------------------------ */
    /*                              Internals                             */
    /* ------------------------------------------------------------------ */

    function _requireNotPaused() internal view {
        if (paused()) revert IsPaused();
    }

    function _refund(uint256 amount) internal {
        // slither-disable-next-line incorrect-equality,timestamp -- plain early return
        if (amount == 0) return;
        // slither-disable-next-line low-level-calls -- refund of the caller's own overpayment
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @dev Exact sliding window over the caller's last MAX_REGS_PER_WINDOW registrations.
    function _consumeRateSlot(address who) internal {
        uint256 cursor = _regCursor[who];
        uint64 oldest = _regTimes[who][cursor];
        // slither-disable-next-line timestamp
        if (oldest != 0 && block.timestamp < uint256(oldest) + RATE_WINDOW) revert RateLimited();
        _regTimes[who][cursor] = SafeCast.toUint64(block.timestamp);
        _regCursor[who] = (cursor + 1) % MAX_REGS_PER_WINDOW;
    }
}
