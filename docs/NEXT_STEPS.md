# Next steps

## Where the project stands

| Standard | What it measures | Standing |
|---|---|---|
| **TRL (Technology Readiness Level, 1 to 9)**, used by NASA, the EU and German research funding | How close a technology is to real use | **TRL 4**: validated in a lab. A public testnet pilot would be TRL 5 to 6; a production service is TRL 8 to 9 |
| **Release stages**: alpha, beta, release candidate, general availability | Release readiness | **Pre-alpha**: never released or run publicly |
| **Smart-contract practice**: independent audit, bug bounty, timelock and multisig | Contract safety (accepted practice, not a formal standard) | Self-review only; timelock exists in code; no audit, bounty or real multisig |
| **SLSA levels, OpenSSF Scorecard** | Supply-chain security | Partial: pinned and scanned dependencies; images unsigned, no SBOM |
| **RFC compliance** | DNS protocol correctness | Implements the relevant RFCs; no third-party interoperability testing |

The project's own five-step ladder (L1 to L5) is not an industry standard. On it, the project is
at L2. If one label is needed, use **TRL 4**.

## As a master's thesis in Germany

Rules differ by university: check your Prüfungsordnung and ask your supervisor.

| Criterion | Standing |
|---|---|
| Implementation | Well above what a typical thesis delivers |
| Research question | Clear and defensible |
| Literature review | A verified starting list now exists (`LITERATURE_REVIEW.md`); the reading and the related-work chapter are still to do |
| Evaluation | Rigorous tests, but all measurements are local |
| Own scientific contribution | Unclear: novelty is not established, and the most original idea is not built |
| Independent work | **The main risk.** Most code and text here was produced with an AI assistant |

## Roadmap (assuming a six-month thesis)

| When | Step | Why |
|---|---|---|
| Week 1 | Commit to a branch and push; run CI and `docker compose`; fix what breaks | The work exists only on one laptop and has never run in CI or Docker |
| Week 1 to 2 | Meet your supervisor: topic, scope, AI policy, registration | Decides whether and how this can be your thesis |
| Week 1 to 3 | Read the two contracts and the resolver's `registry.py` and `proof.py` until you can explain every line | You must defend it |
| Week 2 to 5 | Literature: read the sources in `LITERATURE_REVIEW.md`, run the searches in its section 8, build a comparison table | Establishes or refutes novelty |
| Week 3 to 6 | Deploy to a public testnet with a multisig; run the resolver publicly against three independent providers and a light client | TRL 4 to TRL 5 or 6 |
| Week 6 to 9 | Measure on the real network: latency, proof size, freshness, provider disagreement. Run SuMo for an unbiased mutation score. Test the proof verifier against other clients' vectors | Replaces local numbers and self-chosen evidence |
| Week 8 to 14 | Build your own contribution (for example, proofs delivered to the client so the resolver need not be trusted) | The thesis needs a scientific core that is yours |
| Week 14 to 20 | Write | |
| Week 20 to 24 | Revise; prepare the Kolloquium | |
| After the thesis | Audit, mainnet, operations | Only if a product is the goal |

## Questions to take to your supervisor

1. Is this topic acceptable, and in which research area does the chair place it (networks,
   security, distributed systems)?
2. What is the university's and the chair's policy on AI assistance for code and for text? How
   must it be declared in the Eidesstattliche Erklärung?
3. Given that a large implementation already exists, what must the thesis itself contribute
   to count as my own scientific work?
4. Is a public testnet evaluation sufficient, or is a comparison with an existing system (ENS
   with a light client, Handshake) expected?
5. Which contribution is preferred: a measurement study, a new mechanism (client-verifiable
   answers), or a formal model of one property?
6. How many sources and what kind of related-work comparison are expected?
7. What are the formal requirements: length, language, registration date, Kolloquium?

## Open technical items

| Item | Type |
|---|---|
| Tool-generated mutation run (SuMo) | Evidence |
| Third-party proof test vectors (geth, reth, Ethereum tests) | Evidence |
| Independent DNSSEC validation (Unbound, `delv`) | Evidence |
| Real-network benchmarks (experiment E2 and the rest) | Evidence |
| Price oracle or stable pricing for rent | Design |
| Proof-checked dashboard reads | Code |
| Defence against distributed floods of made-up names | Research |
| DNS over QUIC, signed images, SBOM | Code |
