import { parseAbi } from "viem";

/**
 * Subset of SecureDNSRegistry's ABI used by the dashboard. `abi.test.ts` checks every item
 * against the compiled forge artifact so this cannot silently drift from the contract.
 */
export const registryAbi = parseAbi([
  // views
  "function totalActiveDeposits() view returns (uint256)",
  "function forfeitedWei() view returns (uint256)",
  "function registrationDeposit() view returns (uint256)",
  "function paused() view returns (bool)",
  "function owner() view returns (address)",
  "function MIN_REVEAL_DELAY() view returns (uint256)",
  "function MAX_REVEAL_WINDOW() view returns (uint256)",
  "function resolve(string name) view returns (bool active, string record, uint64 expiresAt)",
  "struct Domain { address owner; uint64 expiresAt; uint256 deposit; string record; }",
  "function getDomain(bytes32 nameHash) view returns (Domain)",
  "function makeCommitment(string name, address registrant, bytes32 salt) pure returns (bytes32)",
  "function commitments(bytes32 commitment) view returns (uint256 committedAt)",
  // writes (only ever signed by the user's own wallet)
  "function commit(bytes32 commitment)",
  "function register(string name, string record, uint256 leaseSeconds, bytes32 salt) payable",
  "function update(string name, string record, uint256 leaseSeconds)",
  "function release(string name)",
  // events
  "event Committed(bytes32 indexed commitment, address indexed by)",
  "event DomainRegistered(bytes32 indexed nameHash, string name, address indexed owner, string record, uint64 expiresAt, uint256 deposit)",
  "event DomainUpdated(bytes32 indexed nameHash, string record, uint64 expiresAt)",
  "event DomainTransferred(bytes32 indexed nameHash, address indexed from, address indexed to)",
  "event DomainReleased(bytes32 indexed nameHash, address indexed owner, uint256 refund)",
  "event DomainExpired(bytes32 indexed nameHash, address indexed lastOwner, uint256 forfeited)",
  "event DepositUpdated(uint256 newDeposit)",
  "event ForfeitedWithdrawn(address indexed to, uint256 amount)",
  "event Paused(address account)",
  "event Unpaused(address account)",
  "event OwnershipTransferred(address indexed previousOwner, address indexed newOwner)",
  // custom errors, so reverts decode to names like RevealTooEarly
  "error InvalidName()",
  "error InvalidRecord()",
  "error InvalidLease()",
  "error WrongDeposit()",
  "error CommitmentExists()",
  "error NoCommitment()",
  "error RevealTooEarly()",
  "error CommitmentExpired()",
  "error NameTaken()",
  "error NotActiveOwner()",
  "error RateLimited()",
  "error TransferFailed()",
]);
