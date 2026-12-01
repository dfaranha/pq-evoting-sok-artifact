# Literature review

The data of the paper's systematic literature review (its Methodology
section).

- `included-first-round.ris`: the 59 records of the first round that passed
  title and abstract screening, exported from Rayyan (RIS). They contain 8
  further versions of papers already in the list and correspond to 51 distinct
  papers, which were then assessed on their full text.

## Searches

`A × B` means every query that combines a term from `A` with a term from `B`.
Counts include duplicates across queries and sources.

**First round, May–July 2026 (523 records).**

| Source | Search terms | Records |
|---|---|---|
| IACR ePrint (titles, abstracts) | post-quantum electronic voting; post-quantum e-voting; quantum-safe voting; lattice-based electronic voting; lattice-based e-voting; lattice voting; NTRU voting; RLWE voting; LWE voting; verifiable mix-net lattice voting; lattice-based mix-net | 143 |
| DBLP (titles) | the same queries | 56 |
| E-Vote-ID | manual screening of editions 1–10 | 146 |
| ResearchRabbit, backward | references of EVOLVE (CCS 2017), the CCS 2023 mix-net and the CiC 2024 NTRU mix-net, selected by title | 55 |
| ResearchRabbit, forward | works citing the same papers, selected by title | 80 |
| ResearchRabbit, similar | ResearchRabbit's similar papers, selected by title | 43 |

**Update round, 18 November 2026 (460 records).**

| Source | Search terms | Records |
|---|---|---|
| IACR ePrint (titles, abstracts) | {voting, election, ballot, tally, referendum} × {lattice, LWE, RLWE, MLWE, NTRU, post-quantum, quantum-safe, quantum-secure, quantum-resistant, code-based, LPN, isogeny, multivariate, hash-based}; {shuffle, mix-net, mixnet, "verifiable decryption", "distributed decryption", "threshold decryption", "return codes"} × {lattice, LWE, NTRU, post-quantum} (98 queries) | 166 |
| DBLP (titles, prefix match) | {post-quantum, quantum-safe, quantum-secure, quantum-resistant, quantum-resilient, lattice, LWE, RLWE, MLWE, NTRU, LPN, code-based, hash-based, isogeny, multivariate} × {vot, election, ballot, tally, referendum}; {lattice, LWE, RLWE, MLWE, NTRU, post-quantum, quantum-safe, quantum-secure, quantum-resistant} × {shuffle, mix-net, mixnet, mix net, verifiable decryption, distributed decryption, threshold decryption, return codes, tallying} (156 queries) | 137 |
| OpenAlex | forward snowballing: all works citing the 11 central papers listed in the paper's search table | 157 |
