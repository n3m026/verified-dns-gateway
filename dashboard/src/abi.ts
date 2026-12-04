import { parseAbi } from "viem";

/**
 * Subsets of the v3 BdnsRegistry and BdnsRegistrar ABIs used by the dashboard. `abi.test.ts`
 * checks every item against the compiled forge artifacts so these cannot silently drift.
 */
export const registryAbi = parseAbi([
  // views
  "function owner() view returns (address)",
  "function registrar() view returns (address)",
  "function tld() view returns (string)",
  "function GRACE_PERIOD() view returns (uint256)",
  "struct NameRecord { uint64 expiresAt; uint64 parentGeneration; uint8 depth; bytes32 parent; }",
  "function nameRecord(bytes32 node) view returns (NameRecord)",
  "function generation(bytes32 node) view returns (uint64)",
  "function isLive(bytes32 node) view returns (bool)",
  "function controllable(bytes32 node) view returns (bool)",
  "function available(bytes32 node) view returns (bool)",
  "function ownerOf(uint256 tokenId) view returns (address)",
  "function rrset(bytes32 node, uint16 rrtype) view returns (bytes)",
  // writes (only ever signed by the user's own wallet)
  "function setRRset(bytes32 node, uint16 rrtype, bytes rdata)",
  "function setSubname(string parentName, string label, address owner) returns (bytes32 node)",
  "function release(bytes32 node)",
  "function safeTransferFrom(address from, address to, uint256 tokenId)",
  // events
  "event NameRegistered(bytes32 indexed node, string name, address indexed owner, uint64 expiresAt, uint64 generation)",
  "event NameRenewed(bytes32 indexed node, uint64 expiresAt)",
  "event NameReclaimed(bytes32 indexed node, address indexed previousOwner)",
  "event SubnameSet(bytes32 indexed node, bytes32 indexed parent, string name, address owner, uint64 generation)",
  "event NameRemoved(bytes32 indexed node)",
  "event RRsetChanged(bytes32 indexed node, uint16 indexed rrtype, bytes rdata)",
  "event RegistrarChanged(address indexed registrar)",
  "event Transfer(address indexed from, address indexed to, uint256 indexed tokenId)",
  "event OwnershipTransferred(address indexed previousOwner, address indexed newOwner)",
  // custom errors, so reverts decode to names like NotAuthorized
  "error InvalidLabel()",
  "error InvalidName()",
  "error InvalidRRtype()",
  "error InvalidRRset()",
  "error NameUnavailable()",
  "error NotControllable()",
  "error NotAuthorized()",
  "error TooDeep()",
  "error ZeroAddress()",
]);

export const registrarAbi = parseAbi([
  "function owner() view returns (address)",
  "function pricePerYear(uint256) view returns (uint256)", // public array getter: unnamed index
  "function startPremium() view returns (uint256)",
  "function paused() view returns (bool)",
  "function pausedUntil() view returns (uint64)",
  "function MIN_COMMITMENT_AGE() view returns (uint256)",
  "function MAX_COMMITMENT_AGE() view returns (uint256)",
  "function rentPrice(string label, uint256 duration) view returns (uint256)",
  "function premium(string label) view returns (uint256)",
  "function makeCommitment(string label, address registrant, bytes32 salt) pure returns (bytes32)",
  "function commitments(bytes32 commitment) view returns (uint256 committedAt)",
  "function commit(bytes32 commitment)",
  "function register(string label, uint256 duration, bytes32 salt) payable returns (bytes32 node)",
  "function renew(string label, uint256 duration) payable",
  "event Committed(bytes32 indexed commitment, address indexed by)",
  "event NamePurchased(bytes32 indexed node, string label, address indexed owner, uint256 rent, uint256 premium)",
  "event NameRenewalPaid(bytes32 indexed node, address indexed payer, uint256 rent, uint64 expiresAt)",
  "event PricesChanged(uint256[3] pricePerYear)",
  "event RegistrarPaused(uint64 until)",
  "event RegistrarUnpaused()",
  "event Withdrawn(address indexed to, uint256 amount)",
  "error CommitmentExists()",
  "error NoCommitment()",
  "error RevealTooEarly()",
  "error CommitmentExpired()",
  "error LabelTooShort()",
  "error InvalidDuration()",
  "error InsufficientPayment()",
  "error RateLimited()",
  "error IsPaused()",
]);
