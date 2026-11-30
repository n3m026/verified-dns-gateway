// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// @title SecureDNSRegistry - Decentralized DNS with security controls
/// @notice v1.0 logic ported unchanged from Truffle; hardening tracked in M2 (see README).
contract SecureDNSRegistry {
    /* ============ Minimal Ownable & Pausable ============ */
    address public owner;
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not contract owner");
        _;
    }

    bool public paused;
    event Paused(address indexed by);
    event Unpaused(address indexed by);

    modifier whenNotPaused() {
        require(!paused, "Paused");
        _;
    }

    modifier whenPaused() {
        require(paused, "Not paused");
        _;
    }

    function pause() external onlyOwner { paused = true; emit Paused(msg.sender); }
    function unpause() external onlyOwner { paused = false; emit Unpaused(msg.sender); }

    /* ============ Domain Storage ============ */
    struct Domain {
        address owner;
        string ip;          // can be IPv4/IPv6/IPFS hash/etc.
        uint256 createdAt;  // block.timestamp when registered
        uint256 lastUpdated;
        uint256 expiresAt;  // absolute timestamp
        uint256 depositWei; // anti-sybil deposit held by contract
    }

    mapping(string => Domain) private domains; // domain => Domain
    uint256 public registrationDepositWei = 0.01 ether; // default deposit (configurable)

    /* ============ Security Controls ============ */

    // Gas price guard
    uint256 public maxGasPriceWei = 20 gwei;
    modifier withinGasLimit() {
        require(tx.gasprice <= maxGasPriceWei, "Gas price too high");
        _;
    }

    // Rate limiting per address (sliding window: 1 hour)
    struct Rate {
        uint256 windowStart; // epoch aligned to hour
        uint256 count;       // registrations in the window
    }
    mapping(address => Rate) public registrationRates;
    uint256 public maxRegsPerHour = 10;

    // Whitelist (optional permissioned mode)
    bool public whitelistEnabled = false;
    mapping(address => bool) public whitelist;

    /* ============ Bloom-like BitSet for existence check ============ */
    // Lightweight 4096-bit bitset (128 * 32 = 4096 bits)
    uint256 private constant BITSET_WORDS = 128;
    uint256[BITSET_WORDS] private domainBitset;

    /* ============ Events ============ */
    event DomainRegistered(string indexed domain, address indexed owner, string ip, uint256 ttl, uint256 depositWei);
    event DomainUpdated(string indexed domain, string ip, uint256 newExpiry);
    event DomainTransferred(string indexed domain, address indexed from, address indexed to);
    event DomainReleased(string indexed domain, address indexed by, uint256 refundWei);
    event DomainExpired(string indexed domain, address indexed lastOwner, uint256 when);
    event SuspiciousActivity(string message, address indexed actor, uint256 when);
    event GasGuardUpdated(uint256 maxGasPriceWei);
    event RateLimitUpdated(uint256 maxRegsPerHour);
    event DepositUpdated(uint256 newDepositWei);
    event WhitelistToggled(bool enabled);
    event WhitelistUpdated(address indexed user, bool allowed);

    /* ============ Constructor ============ */
    constructor() {
        owner = msg.sender;
        paused = false;
    }

    /* ============ Admin setters ============ */
    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Zero addr");
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    function setMaxGasPriceWei(uint256 newMax) external onlyOwner {
        require(newMax > 0, "Invalid");
        maxGasPriceWei = newMax;
        emit GasGuardUpdated(newMax);
    }

    function setMaxRegsPerHour(uint256 newMax) external onlyOwner {
        require(newMax > 0, "Invalid");
        maxRegsPerHour = newMax;
        emit RateLimitUpdated(newMax);
    }

    function setRegistrationDepositWei(uint256 newDeposit) external onlyOwner {
        registrationDepositWei = newDeposit;
        emit DepositUpdated(newDeposit);
    }

    function toggleWhitelist(bool enabled) external onlyOwner {
        whitelistEnabled = enabled;
        emit WhitelistToggled(enabled);
    }

    function setWhitelist(address user, bool allowed) external onlyOwner {
        whitelist[user] = allowed;
        emit WhitelistUpdated(user, allowed);
    }

    /* ============ Internal utils ============ */

    function _normalize(string memory s) internal pure returns (string memory) {
        // For demo: only trim-like behaviour by ignoring empty; true lowercasing on-chain is expensive.
        // Expect frontend to do .trim().toLowerCase(). Here we just ensure non-empty.
        require(bytes(s).length > 0, "Empty domain");
        return s;
    }

    function _domainExists(string memory d) internal view returns (bool) {
        return domains[d].owner != address(0);
    }

    function _hourBucket(uint256 ts) internal pure returns (uint256) {
        return ts - (ts % 3600);
    }

    function _rateCheck(address who) internal {
        Rate storage r = registrationRates[who];
        uint256 nowBucket = _hourBucket(block.timestamp);
        if (r.windowStart != nowBucket) {
            r.windowStart = nowBucket;
            r.count = 0;
        }
        require(r.count < maxRegsPerHour, "Rate limit exceeded");
        r.count += 1;
    }

    // Simple 2-hash bloom-like bitset setters/checkers
    function _bitIndex(bytes32 h) internal pure returns (uint256) {
        // 0..4095
        return uint256(h) % (BITSET_WORDS * 32 * 8);
    }
    function _setBit(uint256 idx) internal {
        uint256 word = idx / 256;
        uint256 pos  = idx % 256;
        domainBitset[word] |= (uint256(1) << pos);
    }
    function _getBit(uint256 idx) internal view returns (bool) {
        uint256 word = idx / 256;
        uint256 pos  = idx % 256;
        return (domainBitset[word] & (uint256(1) << pos)) != 0;
    }
    function _touchBloom(string memory domain) internal {
        bytes32 h1 = keccak256(abi.encodePacked(domain));
        bytes32 h2 = keccak256(abi.encodePacked(domain, uint256(1337)));
        _setBit(_bitIndex(h1));
        _setBit(_bitIndex(h2));
    }
    function checkDomainExistsBloom(string calldata domain) external view returns (bool likelyExists) {
        bytes32 h1 = keccak256(abi.encodePacked(domain));
        bytes32 h2 = keccak256(abi.encodePacked(domain, uint256(1337)));
        return _getBit(_bitIndex(h1)) && _getBit(_bitIndex(h2));
    }

    /* ============ Modifiers ============ */
    modifier onlyDomainOwner(string memory d) {
        require(domains[d].owner == msg.sender, "Not domain owner");
        _;
    }

    modifier registrationGuards() {
        require(!paused, "Paused");
        require(tx.gasprice <= maxGasPriceWei, "Gas price too high");
        if (whitelistEnabled) {
            require(whitelist[msg.sender], "Not whitelisted");
        }
        _;
    }

    /* ============ Core Functions ============ */

    /// @notice Register a new domain with IP and TTL (seconds). Requires deposit (anti-sybil).
    function registerDomain(
        string calldata domain,
        string calldata ip,
        uint256 ttlSeconds
    ) external payable whenNotPaused registrationGuards withinGasLimit {
        string memory d = _normalize(domain);
        require(!_domainExists(d), "Domain already registered");
        require(ttlSeconds > 0, "TTL must be > 0");
        require(bytes(ip).length > 0, "Empty IP");
        _rateCheck(msg.sender);

        // deposit
        require(msg.value >= registrationDepositWei, "Insufficient deposit");
        uint256 expiry = block.timestamp + ttlSeconds;

        domains[d] = Domain({
            owner: msg.sender,
            ip: ip,
            createdAt: block.timestamp,
            lastUpdated: block.timestamp,
            expiresAt: expiry,
            depositWei: msg.value
        });

        _touchBloom(d);

        emit DomainRegistered(d, msg.sender, ip, ttlSeconds, msg.value);
    }

    /// @notice Update IP or extend TTL (absolute expiry resets to now + ttl)
    function updateDomain(
        string calldata domain,
        string calldata newIp,
        uint256 newTtlSeconds
    ) external whenNotPaused registrationGuards withinGasLimit onlyDomainOwner(domain) {
        require(bytes(newIp).length > 0, "Empty IP");
        require(newTtlSeconds > 0, "TTL must be > 0");

        Domain storage dm = domains[domain];
        dm.ip = newIp;
        dm.expiresAt = block.timestamp + newTtlSeconds;
        dm.lastUpdated = block.timestamp;

        emit DomainUpdated(domain, newIp, dm.expiresAt);
    }

    /// @notice Transfer domain ownership to `to`
    function transferDomain(string calldata domain, address to)
        external
        whenNotPaused
        onlyDomainOwner(domain)
    {
        require(to != address(0), "Zero addr");
        domains[domain].owner = to;
        domains[domain].lastUpdated = block.timestamp;
        emit DomainTransferred(domain, msg.sender, to);
    }

    /// @notice Release domain (delete record) and refund deposit to current owner.
    function releaseDomain(string calldata domain) external onlyDomainOwner(domain) {
        uint256 refund = domains[domain].depositWei;
        address payable to = payable(msg.sender);
        delete domains[domain];
        // refund after deletion to prevent reentrancy on read
        (bool ok, ) = to.call{value: refund}("");
        require(ok, "Refund failed");
        emit DomainReleased(domain, msg.sender, refund);
    }

    /// @notice View resolve; reverts if not registered or expired
    function resolveDomain(string calldata domain) external view returns (string memory ip) {
        Domain storage dm = domains[domain];
        require(dm.owner != address(0), "Domain not registered");
        require(block.timestamp <= dm.expiresAt, "Domain expired");
        return dm.ip;
    }

    /// @notice Get full domain info (even if expired; use carefully)
    function getDomainInfo(string calldata domain)
        external
        view
        returns (
            address _owner,
            string memory _ip,
            uint256 _createdAt,
            uint256 _lastUpdated,
            uint256 _expiresAt,
            uint256 _depositWei
        )
    {
        Domain storage dm = domains[domain];
        return (dm.owner, dm.ip, dm.createdAt, dm.lastUpdated, dm.expiresAt, dm.depositWei);
    }

    /// @notice Expiry sweeper: anyone can call to clean expired domains (gas-compensated by saving storage).
    /// @dev Provide a small batch of domains to check; emits DomainExpired for each.
    function sweepExpired(string[] calldata batch) external {
        for (uint256 i = 0; i < batch.length; i++) {
            string calldata d = batch[i];
            Domain storage dm = domains[d];
            if (dm.owner != address(0) && block.timestamp > dm.expiresAt) {
                address last = dm.owner;
                uint256 dep = dm.depositWei;
                // No refund on expiry (anti-sybil penalty). Change policy if you want refunds:
                // payable(last).call{value: dep}(""); (optional)
                delete domains[d];
                emit DomainExpired(d, last, block.timestamp);
            }
        }
    }

    /// @notice Log suspicious activity (for off-chain dashboards to subscribe)
    function logSuspicious(address actor, string calldata message) external {
        emit SuspiciousActivity(message, actor, block.timestamp);
    }

    /* ============ Fallback ============ */
    receive() external payable {}
    fallback() external payable {}
}
