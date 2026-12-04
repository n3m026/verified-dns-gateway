# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's "Report a vulnerability"
(Security → Advisories) on this repository. Do not open a public issue or pull request for a
vulnerability, and do not test against deployments you do not own.

Include: affected component and version (commit), impact, and a reproduction (a forge test or
a pytest is ideal). We aim to acknowledge within 3 working days and to agree a disclosure date
with you; the default embargo is 90 days or until a fix is deployed, whichever is sooner.

## Scope

| In scope | Examples |
|---|---|
| `src/v3/BdnsRegistry.sol`, `src/v3/BdnsRegistrar.sol` | taking or freezing someone else's name, bypassing parent authority, records leaking across generations, draining or locking ETH, bypassing the admin bounds |
| `resolver/` | serving an answer that does not match verified chain state, defeating the header quorum or code-hash pin, amplification, crashing the resolver with crafted packets |
| `dashboard/` | XSS from on-chain data, tricking a user into signing something other than what the UI shows |
| `script/DeployV3.s.sol`, `docker/` | a deployment that leaves a single key in control, secrets in images |

| Out of scope | Why |
|---|---|
| `src/SecureDNSRegistry.sol` (v2) | Kept as a frozen reference; not deployed |
| The local compose stack's public Anvil keys | Documented, local-only by design |
| Header trust when running with a single RPC and no light client | Documented limitation (G-01); use `--quorum` or a light client |
| Volumetric DDoS against infrastructure | Operational, not a code defect |

## Status of assurance

The code has been **self-reviewed** with automated tooling (see `SECURITY_AUDIT.md`): unit,
exploit, fuzz and stateful-invariant tests, Halmos symbolic checks, Slither, and mutation
testing. It has **not** had a third-party audit. Treat any public deployment accordingly.

A bug bounty will be published with the first public deployment; until then, valid reports
are credited in the changelog with the reporter's consent.
