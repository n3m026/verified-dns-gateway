# Literature review: starting point

> **How this was made, and its limits.** Every source below was confirmed to exist by web
> search on 2026-12-03 (title, authors, venue, year). The summaries come from abstracts and
> indexed excerpts, **not from reading the full papers**. Before citing anything in a thesis,
> read the paper and check the numbers against it. Where a detail could not be confirmed, it is
> marked. This is a map for your own reading, not a finished related-work chapter.

---

## 1. What the literature says, in short

1. **Decentralized naming systems have been measured, and the results are sobering.** Namecoin
   was almost entirely squatted. ENS has squatting, typosquatting, drop-catching and a
   record-persistence hijack. Handshake has similar problems. The recurring conclusion is that
   mechanism design (pricing, expiry, recovery) matters as much as the cryptography.
2. **The "last mile" trust problem is recognised, but mostly outside DNS.** Wallets and dapps
   trust RPC providers. Light clients are the studied answer, and Ethereum's own light-client
   design (sync committees) has published security critiques.
3. **DNS security research is mature and directly applicable.** DNSSEC deployment and
   validation rates, zone enumeration, cache poisoning, amplification and encrypted DNS all
   have measurement studies whose methods you can reuse.
4. **A gap this project sits in.** In this search I found no paper that verifies blockchain
   storage proofs inside a standard DNS resolver on every query. That is **not** proof of
   novelty: the search was about 30 queries, not a systematic review. Section 8 lists the
   searches still needed.

---

## 2. Decentralized naming: measurement and design

| Source | What it reports (from abstracts) | Why it matters here |
|---|---|---|
| H. Kalodner, M. Carlsten, P. Ellenbogen, J. Bonneau, A. Narayanan. *An Empirical Study of Namecoin and Lessons for Decentralized Namespace Design.* WEIS 2015. | Of 196,023 registered Namecoin names, only 28 were non-trivial. Argues a namespace needs sound game-theoretic and mechanism design, not just secure technology. | The foundational argument for rent, premiums and anti-squatting design (gaps G-09, G-10). Your pricing chapter should start here. |
| M. Ali, J. Nelson, R. Shea, M. J. Freedman. *Blockstack: A Global Naming and Storage System Secured by Blockchains.* USENIX ATC 2016, pp. 181–194. | Experience running a naming system on Namecoin and migrating it to Bitcoin; a production PKI for 55,000 users. | An architecture that separates the name layer from the chain; compare with the registry/registrar split. |
| P. Xia, H. Wang, et al. (incl. G. Tyson). *Challenges in Decentralized Name Management: The Case of ENS.* ACM IMC 2022, pp. 65–82. DOI 10.1145/3517745.3561469. Earlier preprint: *Ethereum Name Service: the Good, the Bad, and the Ugly*, arXiv:2104.05185. | First large-scale ENS measurement. Finds traditional naming problems plus new ones; a *record persistence attack* left 22,716 `.eth` names (about 3.7%) open to hijacking. | **The closest prior work to your generation mechanism.** Record persistence is the problem that keying records to a per-name generation is meant to prevent. Read this first. |
| C. Patsakis, F. Casino, N. Lykousas, V. Katos. *Unravelling Ariadne's Thread: Exploring the Threats of Decentralised DNS.* IEEE Access 8, 2020, pp. 118559–118571. DOI 10.1109/ACCESS.2020.3004727. | Threat landscape of blockchain DNS, validated on Namecoin and Emercoin data; finds extortion attempts and possible phishing; proposes countermeasures. | A ready-made threat taxonomy to position your threat model against. |
| K. Isobe, J.-P. Eisenbarth, D. Kondo, T. Cholez, H. Tode. *A Deeper Grasp of Handshake: A Thorough Analysis of Blockchain-based DNS Records.* IEEE BRAINS 2024. | Analysis of Handshake chain data, focused on squatting and security; concludes Handshake should not replace DNS without security measures for ordinary users. | Handshake's `hnsd` is the closest architectural analogue to this resolver; this is the measurement side of that system. |
| *Investigations of Top-Level Domain Name Collisions in Blockchain Naming Services.* ACM Web Conference (WWW) 2024. DOI 10.1145/3589334.3645459. **Authors not confirmed in this search.** | Analysed 11.6 million Handshake and 11,889 Decentraweb TLDs; found 6,973 name collisions. | Direct evidence for the `.bdns` collision risk (gap G-22) and the `.alt` recommendation. |
| M. Muzammil, Z. Wu, L. Harisha, B. Kondracki, N. Nikiforakis. *Typosquatting 3.0: Characterizing Squatting in Blockchain Naming Systems.* eCrime 2024, arXiv:2411.00352. | 4.9 million names across ENS, Unstoppable Domains and ADA Handles; squatting targets up to 37% of popular names; wallets offer no real defence. | Shows rent alone does not stop squatting; relevant to question 14 (when does rent stop deterring?). |
| M. Balasubramanian, N. Nikiforakis. *Panning for gold.eth: Understanding and Analyzing ENS Domain Dropcatching.* ACM IMC 2024. | Studies expired ENS names being re-registered and the money lost when funds are sent to former owners. | Direct evidence for the grace period, the premium and the generation reset on re-registration. |
| Y. Kocaogullar, E. Osterweil, L. Zhang. *Towards a Decentralized Internet Namespace.* DIN '24 workshop at ACM CoNEXT 2024. DOI 10.1145/3694809.3700746. **Author list from a secondary citation; confirm on the ACM page.** | Compares DNS and ENS on how decentralized namespace control really is. | A critical framing: "decentralized" needs defining. Useful for your motivation section. |

**Take-away for the thesis.** Your contract design choices (rent, premium, grace, generations,
parent authority) each answer a problem that one of these papers measured. Cite the
measurement, then state your design response. Do not claim the problems are solved: the
typosquatting and drop-catching papers show that pricing reduces them and does not remove them.

---

## 3. Surveys of blockchain-based DNS

| Source | Notes |
|---|---|
| G. Giamouridis, B. Kang, L. Aniello. *Blockchain-based DNS: Current Solutions and Challenges to Adoption.* 6th Distributed Ledger Technologies Workshop (DLT), Turin, 2024 (CEUR-WS Vol. 3791). | The most recent survey found. Start here for a list of systems to compare against. |
| W. Al-Mashhadi, S. Manickam. *A brief review of blockchain-based DNS systems.* International Journal of Internet Technology and Secured Transactions, 10(4), 2020. | Short review; useful for older proposals. |
| *Improving PKI, BGP, and DNS Using Blockchain: A Systematic Review.* arXiv:2001.00747. **Authors not confirmed.** | Covers Namecoin and DecDNS; flags interoperability with legacy DNS as an open issue, which is exactly this project's subject. |
| *Blockchain and the Future of the Internet: A Comprehensive Review.* arXiv:1904.00733. **Authors not confirmed.** | Broad; has a section on decentralized naming. |

**Use these to find the systems you must compare with.** A systematic related-work table
(system, where records live, how clients resolve, what the client must trust) is expected in a
master's thesis. These surveys give you the rows.

---

## 4. Trust in RPC providers and light clients

| Source | What it reports | Why it matters here |
|---|---|---|
| K. Li, J. Chen, X. Liu, Y. Tang, X. Wang, X. Luo. *As Strong As Its Weakest Link: How to Break Blockchain DApps at RPC Service.* NDSS 2021. | A denial-of-service attack (DoERS) on Ethereum RPC services; all nine services tested were vulnerable. | Peer-reviewed evidence that RPC services are a weak link. Supports your motivation, though it is about availability, not forged answers. |
| P. Chatzigiannis, F. Baldimtsi, K. Chalkias. *SoK: Blockchain Light Clients.* Financial Cryptography 2022 (ePrint 2021/1657). | Systematises light-client designs and the trade-off between verifying history and trusting servers. | The framework for describing your trust models (trusted RPC, quorum, light client). |
| B. Bünz, L. Kiffer, L. Luu, M. Zamani. *FlyClient: Super-Light Clients for Cryptocurrencies.* IEEE S&P 2020, pp. 928–946. | A light client with sync proofs under 500 KB for Ethereum (proof-of-work era). | Background on efficient header verification; the proof-of-work counterpart to sync committees. |
| *Unconditionally Safe Light Client.* arXiv:2405.01459 (2024). **Authors not confirmed.** | Observes that a dishonest supermajority of the sync committee could mislead light clients without penalty; studies cost-versus-latency trade-offs. | **Important caveat for the "use a light client" answer to gap G-01.** Helios relies on sync committees. |
| *Practical Light Clients for Committee-Based Blockchains.* arXiv:2410.03347 (2024). **Authors not confirmed.** | A light-client protocol for committee-based chains under a majority-honesty assumption. | Alternative design to compare with. |
| EIP-1186, *RPC-Method to get Merkle Proofs – eth_getProof* (specification). | Defines the proof format this resolver verifies; written so clients can verify data from an untrusted source given a trusted block hash. | The primary source for your verification method. |
| Helios (a16z), software documentation. | A light client that turns an untrusted RPC into a verified local one; needs upstream `eth_getProof` support. | The tool the deployment plan relies on. Not a paper; cite as software. |

**Two things to check before relying on the light-client story:**

- The search surfaced non-peer-reviewed critiques of the sync-committee design (for example a
  post titled "Altair has no Light Client") and a **draft** proposal, EIP-8390, that would remove
  the sync committee. The search result dated it August 2026 and "draft"; **verify its current
  status**. If it advances, the Helios path changes.
- An ethresear.ch post argues wallets still trust RPC providers completely even when they
  simulate locally, and proposes Merkle proofs plus multi-node agreement, which is the same
  idea as this project's quorum. It is a forum post, not a paper, but it shows the idea is
  current. Search for a peer-reviewed version.

---

## 5. DNS security and operations

| Source | What it reports | Why it matters here |
|---|---|---|
| T. Chung, R. van Rijswijk-Deij, B. Chandrasekaran, D. Choffnes, D. Levin, B. Maggs, A. Mislove, C. Wilson. *A Longitudinal, End-to-End View of the DNSSEC Ecosystem.* USENIX Security 2017, pp. 1307–1322 (Distinguished Paper). | DNSSEC is poorly deployed and often not validated: about 31% of signed domains lack records needed for validation, and many resolvers request DNSSEC data without checking it. | Tempers the value of adding DNSSEC: signing only helps clients that validate. Check the exact figures in the paper; two sources quoted different numbers. |
| S. Goldberg, M. Naor, D. Papadopoulos, L. Reyzin, S. Vasant, A. Ziv. *NSEC5: Provably Preventing DNSSEC Zone Enumeration.* NDSS 2015. | Proves that preventing both tampering and zone enumeration requires online public-key operations at the nameserver. | The theory behind online signing and compact denial, which this resolver uses. |
| K. Man, Z. Qian, Z. Wang, X. Zheng, Y. Huang, H. Duan. *DNS Cache Poisoning Attack Reloaded: Revolutions with Side Channels.* ACM CCS 2020, pp. 1337–1350. | SAD DNS: a side channel makes cache poisoning practical again against major resolvers. | Motivates authenticated DNS; cited mitigations include DNSSEC and DNS cookies, both implemented here. |
| C. Rossow. *Amplification Hell: Revisiting Network Protocols for DDoS Abuse.* NDSS 2014. | Amplification vectors in 14 UDP protocols; analysis of real attacks. | The standard reference for the amplification defences (rate limiting, no large replies to unverified sources). |
| G. C. M. Moura, J. Heidemann, M. Müller, R. de O. Schmidt, M. Davids. *When the Dike Breaks: Dissecting DNS Defenses During DDoS.* ACM IMC 2018. DOI 10.1145/3278532.3278534. | Caching and retries keep about half of clients served during a full outage; retries multiply load on authoritative servers up to eight times. | Supports serve-stale and explains the load risk of retries during an RPC outage. A model for your own experiments. |
| C. Lu, B. Liu, Z. Li, S. Hao, H. Duan, et al. *An End-to-End, Large-Scale Measurement of DNS-over-Encryption: How Far Have We Come?* ACM IMC 2019. DOI 10.1145/3355369.3355580. | Measures DoT and DoH deployment, reachability and overhead. | Method and baseline numbers for evaluating your encrypted transports. |
| R. Burton. *Characterizing Certain DNS DDoS Attacks.* arXiv:1905.09958 (2019). | Describes random-subdomain ("water torture") floods against authoritative servers. | The attack behind gap G-19 and benchmark E4. An industry report on arXiv, not peer-reviewed. |

Protocol specifications to cite as primary sources: RFC 1034/1035 (DNS), RFC 7766 (TCP),
RFC 7858 (DoT), RFC 8484 (DoH), RFC 8767 (serve-stale), RFC 9824 (compact denial of existence),
RFC 7873 and RFC 9018 (cookies), RFC 8467 (padding), RFC 9476 (`.alt`).

---

## 6. Front-running and mechanism design

| Source | Why it matters here |
|---|---|
| P. Daian et al. *Flash Boys 2.0: Frontrunning in Decentralized Exchanges, Miner Extractable Value, and Consensus Instability.* IEEE S&P 2020, pp. 910–927. | The standard reference for front-running on Ethereum; justifies commit-reveal. Confirm the page range against the proceedings. |
| S. Eskandari, S. Moosavi, J. Clark. *SoK: Transparent Dishonesty: Front-running Attacks on Blockchain.* WTSC 2019 (workshop at Financial Cryptography), arXiv:1902.05164. | A taxonomy of front-running, including name registration, and of defences such as commit-reveal. |
| E. A. Posner, E. G. Weyl. *Property Is Only Another Name for Monopoly.* Journal of Legal Analysis 9(1), 2017, pp. 51–123. DOI 10.1093/jla/lax001. | The source of the Harberger-tax idea, an alternative to fixed rent for discouraging squatting. Published critiques exist (for example Rallo 2019); cite both sides. |

---

## 7. Smart-contract assurance

| Source | Why it matters here |
|---|---|
| P. Tolmach, Y. Li, S.-W. Lin, Y. Liu, Z. Li. *A Survey of Smart Contract Formal Specification and Verification.* ACM Computing Surveys 54(7), 2021. DOI 10.1145/3464421. | Places symbolic execution (Halmos), model checking and theorem proving in context; use it to describe honestly what your checks do and do not prove. |
| J. Feist, G. Grieco, A. Groce. *Slither: A Static Analysis Framework for Smart Contracts.* WETSEB 2019 (arXiv:1908.09878). | The citation for the static analyser in your pipeline. Its evaluation is by the tool's authors. |
| G. Grieco, W. Song, A. Cygan, J. Feist, A. Groce. *Echidna: Effective, Usable, and Fast Fuzzing for Smart Contracts.* ISSTA 2020, pp. 557–560. DOI 10.1145/3395363.3404366. | Reference for property-based and stateful fuzzing of contracts (your invariant tests use Foundry, the same technique). |
| M. Barboni, A. Morichetta, A. Polini. *SuMo: A Mutation Testing Strategy for Solidity Smart Contracts.* AST workshop at ICSE 2021 (arXiv:2105.03626). | **A tool you should run.** It generates mutants automatically and supports Forge. It answers reviewer question 2 (kill rate on a non-hand-picked set). |

---

## 8. What is still missing (searches to run yourself)

The novelty claim needs these before you can write it:

1. **Prior art on verified resolution.** Search Google Scholar, IEEE Xplore, ACM DL and IACR
   ePrint for: `"eth_getProof" resolver`, `"storage proof" DNS`, `"light client" "name
   resolution"`, `"trustless" ENS gateway`, `verifiable DNS blockchain resolver`,
   `"proof-carrying" DNS`. Also search patents; the earlier searches surfaced several on
   "resolving blockchain domains".
2. **Handshake `hnsd`.** Find any paper or technical report describing its SPV resolution and
   Urkel tree proofs. It is the closest existing system.
3. **ENS primary documentation.** Read and cite: EIP-137, EIP-3668 (CCIP-Read), ENSIP-10,
   ENSIP-17 (gasless DNSSEC), the Universal Resolver documentation, and how off-chain gateways
   that verify L2 state work. The ENS documentation states gateway responses are checked by
   signature and names trustless L2 gateways; this changes the comparison in your favour less
   than the current report implies.
4. **RPC provider centralisation and misbehaviour.** Look for measurement studies of Infura or
   Alchemy concentration and of incorrect RPC responses (a 2026 arXiv paper on RPC bugs in
   clients appeared in the results but was not examined).
5. **DNS-to-blockchain bridges in the other direction.** DNSSEC oracles and DANE-style
   proposals, to contrast "DNS proves to the chain" with "the chain proves to DNS".
6. **Economics of naming.** ENS pricing analyses, auction design for expired names, and any
   formal treatment of squatting incentives, to answer the question of when rent stops
   deterring it.
7. **German and European context.** Check whether DENIC, RIPE or ICANN's SSAC have published
   positions on alternative namespaces (SSAC has; find the current advisory on name collisions).

---

## 9. Suggested reading order

1. Xia et al. 2022 (ENS measurement), then Kalodner et al. 2015 (Namecoin). These define the
   problem.
2. Chatzigiannis et al. 2022 (light clients), then the two 2024 arXiv light-client papers.
   These define the trust models.
3. Chung et al. 2017 (DNSSEC) and Moura et al. 2018 (DNS under DDoS). These give you
   evaluation methods.
4. Giamouridis et al. 2024 (survey), to build the comparison table.
5. The rest as each chapter needs them.

---

## Sources

Decentralized naming:
- [Kalodner et al., WEIS 2015 (PDF)](https://www.cs.princeton.edu/~arvindn/publications/namespaces.pdf)
- [Ali et al., USENIX ATC 2016 (PDF)](https://www.cs.princeton.edu/~mfreed/docs/blockstack-atc16.pdf)
- [Xia et al., IMC 2022 (PDF)](https://tysong.github.io/files/IMC22.pdf) and [arXiv:2104.05185](https://arxiv.org/abs/2104.05185)
- [Patsakis et al., IEEE Access 2020 (arXiv:1912.03552)](https://arxiv.org/abs/1912.03552)
- [Isobe et al., BRAINS 2024](https://orbilu.uni.lu/handle/10993/62212)
- [TLD name collisions, WWW 2024](https://doi.org/10.1145/3589334.3645459)
- [Typosquatting 3.0, arXiv:2411.00352](https://arxiv.org/html/2411.00352v1)
- [ENS dropcatching, IMC 2024](https://par.nsf.gov//servlets/purl/10611816)
- [Towards a Decentralized Internet Namespace, DIN 2024](https://unpaywall.org/10.1145%2F3694809.3700746)

Surveys:
- [Giamouridis et al., DLT 2024](https://ceur-ws.org/Vol-3791/paper16.pdf)
- [Al-Mashhadi and Manickam, 2020](https://www.inderscience.com/filter.php?aid=108134)
- [Systematic review of PKI, BGP and DNS on blockchain, arXiv:2001.00747](https://arxiv.org/pdf/2001.00747)
- [Blockchain and the Future of the Internet, arXiv:1904.00733](https://arxiv.org/pdf/1904.00733)

RPC trust and light clients:
- [Li et al., NDSS 2021](https://www.ndss-symposium.org/ndss-paper/as-strong-as-its-weakest-link-how-to-break-blockchain-dapps-at-rpc-service/)
- [SoK: Blockchain Light Clients, ePrint 2021/1657](https://eprint.iacr.org/2021/1657)
- [FlyClient, ePrint 2019/226](https://eprint.iacr.org/2019/226)
- [Unconditionally Safe Light Client, arXiv:2405.01459](https://arxiv.org/pdf/2405.01459)
- [Practical Light Clients for Committee-Based Blockchains, arXiv:2410.03347](https://arxiv.org/pdf/2410.03347)
- [EIP-1186](https://eips.ethereum.org/EIPS/eip-1186)
- [Helios](https://www.github.com/a16z/helios)
- [Altair sync protocol specification](https://ethereum.github.io/consensus-specs/specs/altair/light-client/sync-protocol)
- [Trust-minimized transaction simulation using state proofs (forum post)](https://ethresear.ch/t/trust-minimized-transaction-simulation-using-state-proofs/23857)

DNS security:
- [Chung et al., USENIX Security 2017](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/chung)
- [NSEC5, NDSS 2015](https://www.ndss-symposium.org/ndss2015/nsec5-provably-preventing-dnssec-zone-enumeration)
- [SAD DNS, CCS 2020](https://par.nsf.gov/servlets/purl/10216686)
- [Amplification Hell, NDSS 2014](https://www.ndss-symposium.org/wp-content/uploads/2017/09/01_5.pdf)
- [When the Dike Breaks, IMC 2018](https://ant.isi.edu/bib/Moura18b.html)
- [DNS-over-Encryption, IMC 2019 (PDF)](https://liubaojun.github.io/files/paper/IMC-2019.pdf)
- [Characterizing Certain DNS DDoS Attacks, arXiv:1905.09958](https://arxiv.org/pdf/1905.09958)

Front-running and mechanism design:
- [Flash Boys 2.0, arXiv:1904.05234](https://arxiv.org/abs/1904.05234v1)
- [SoK: Transparent Dishonesty, arXiv:1902.05164](https://arxiv.org/abs/1902.05164v2)
- [Posner and Weyl 2017 (draft PDF)](https://www.law.nyu.edu/sites/default/files/upload_documents/Property%20Monopoly.pdf)

Smart-contract assurance:
- [Tolmach et al., ACM CSUR 2021 (arXiv:2008.02712)](https://arxiv.org/abs/2008.02712)
- [Slither, arXiv:1908.09878](https://arxiv.org/abs/1908.09878v1)
- [Echidna, ISSTA 2020](https://conf.researchr.org/details/issta-2020/issta-2020-tool-demonstration/5/Echidna-Effective-Usable-and-Fast-Fuzzing-for-Smart-Contracts)
- [SuMo, arXiv:2105.03626](https://arxiv.org/abs/2105.03626)

ENS documentation:
- [CCIP Read](https://docs.ens.domains/resolvers/ccip-read)
- [ENSIP-17, gasless DNSSEC](https://docs.ens.domains/ensip/17)
- [Universal Resolver](https://docs.ens.domains/resolvers/universal)
