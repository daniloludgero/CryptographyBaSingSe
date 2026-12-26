<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/derivados/cabecalho-readme-noite-640x320.png">
    <img src="assets/derivados/cabecalho-readme-dia-640x320.png" width="640" height="320" alt="Pixel-art illustration of a stone city wall with a horseshoe-arch gate, towers with blue flags, a building with 32 lit and unlit windows and dunes at sunset. Title: BaSingSe, RSD-S v5.2.">
  </picture>
</p>

# BaSingSe

**A cryptanalysis lab for RSD-S v5.3, an experimental symmetric primitive. A wall proves itself when exposed to fire.**

[![CI](https://github.com/daniloludgero/CryptographyBaSingSe/actions/workflows/ci.yml/badge.svg)](https://github.com/daniloludgero/CryptographyBaSingSe/actions/workflows/ci.yml)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE)
![Version 0.7.0](https://img.shields.io/badge/version-0.7.0-informational)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

> **Research prototype. Do not use in production.** RSD-S has had no independent audit, has no FIPS validation and has no security proof. The source code is available for study and research, but this is **not an open-source license**: commercial use requires a license from the author ([`COMMERCIAL.md`](COMMERCIAL.md)).

[Português](README.md)

## Status of guarantees

| Guarantee | Status |
|---|---|
| Independent audit | **None** |
| FIPS validation | **No** |
| Formal security proof | **Conditional draft**, written for v5.1 and not yet updated to v5.3 ([`REDUCAO_QROM_RASCUNHO_V5_1.md`](especificacao/REDUCAO_QROM_RASCUNHO_V5_1.md)). It does not certify post-quantum security |
| Internal offensive review (red team) | 9 findings. The 2 **High** and 3 **Medium** findings were fixed in v5.2, and the same v5.1 exploit fails against the new code ([proof](docs/evidencia/CORRECOES_V5_2.md), Portuguese). Of the 4 **Low** findings, 1 was fixed in v5.3 (round-constant and MDS symmetry, [proof](docs/evidencia/CORRECOES_V5_3.md), Portuguese); of the other 3, 1 dissipates after round 1, 1 is a documented property of the isolated function and **1 remains open** (L1D cache footprint and partial clearing of AVX2 registers) |
| Peer review | **Pending** |

Details, and what each line does **not** guarantee: [`docs/evidencia/GARANTIAS_E_LIMITES.md`](docs/evidencia/GARANTIAS_E_LIMITES.md) (Portuguese).

## What it is

RSD-S mixes a 512-bit state (32 words of 16 bits in GF(2^16)) over 8 rounds. Each round applies an inversion S-box with an affine layer, a 32×32 Cauchy MDS matrix and a round key derived with HMAC-SHA256. The repository contains the Python and C99 (AVX2) reference implementations, the frozen test vectors, SAT/SMT models and the cryptanalysis reports, including those that show where the construction fails at few rounds.

```text
(x, y) ──split──▶ 32 words ──⊕ rk0──▶ [ S-box ⊕ rc  →  MDS 32×32  →  ⊕ rk_r ] × 8
                                                              │
   two streams A and B (Anti-DFA), compared at the end ◀──────┘
                                                              ▼
                              SHA-256 (32 B)  or  SHAKE256 (64 B)  ──▶  output
```

Full specification (Portuguese): [`especificacao/ESPECIFICACAO_V5_3.md`](especificacao/ESPECIFICACAO_V5_3.md).

## Quick start (60 seconds)

```bash
git clone https://github.com/daniloludgero/CryptographyBaSingSe.git
cd CryptographyBaSingSe
pip install -r requirements.txt
python3 ferramentas/rsd_cli.py kat53
```

The last command checks the 6 frozen v5.3 vectors. For the full deterministic suite:

```bash
python3 -m unittest discover -s testes -p "test_*.py"
```

`testes/test_vetores_v53.py` also compiles the C99 core and checks bit-for-bit parity with Python, so it needs `gcc`.

## What v5.3 fixed

v5.3 closes finding `RT-F1-03`, of Low severity, open since v5.1. The finding recorded two symmetries: the round constant was the same in all 32 words, and the 32 rows of the MDS matrix had the same sum. The analysis of the matrix went further than the record: `(1, …, 1)` was an eigenvector, the matrix had a single eigenvalue and `M³² = 0xb54c·I`, and one word permutation (swapping the two halves of the state) commuted with the matrix. Because of that, the constant's contribution was equivalent to adding a **uniform** value to the round key, which did not break the symmetry. The fix is **a single one**: scaling the MDS rows.

| Property | On v5.2 | On v5.3 |
|---|---|---|
| Distinct MDS row sums | 1 of 32 | 32 of 32 |
| Smallest scalar power `Mᵏ` | `k = 32` | none up to `k = 256` |
| Constant's contribution equals a uniform round-key offset | 216 of 216 | 0 of 216 |
| MDS property and branch number 33 | yes | yes |
| Word permutations that commute with the MDS | 1 (swapping the two halves) | none |
| Cost, same machine, 8 rounds | 21.77 µs | 21.79 µs (+0.1%) |

```bash
python3 ferramentas/verificacao_correcoes_v53/reproduzir.py
```

This fix was **not** a response to a break: none of the findings reduced the stated margin, and the weak-key classes it removes have probability 2⁻²⁵⁶ or less with the real key schedule (HMAC). It is **structural hardening**, with no demonstrated security gain. The remediation prescribed in the finding, a per-word constant, was implemented, measured and **withdrawn**: any constant can be absorbed into the round key, so it removes nothing an attack uses, and it cost +1.4% latency. The twelve attack families in the paired table ([`ATAQUES_PAREADOS_V52_V53.md`](docs/evidencia/ATAQUES_PAREADOS_V52_V53.md)) give 5 for v5.3, 7 ties and none for v5.2: v5.3 is never worse, and the strongest attack in the table, which recovers 512 subkey bits at 3 rounds, works the same against both. Differential-linear, integral/Square and avalanche were measured on both versions with the same tool, and the 3-round attack still recovers all 512 bits. **The outputs changed**, so the v5.2 vectors do not reproduce with this code. Details, proof and limits: [`docs/evidencia/CORRECOES_V5_3.md`](docs/evidencia/CORRECOES_V5_3.md) (Portuguese).

## What v5.2 fixed

The v5.1 offensive review found 5 High and Medium severity flaws. All were fixed. The proof below runs **the same exploit** written against v5.1 on both codebases:

| Finding | Severity | On v5.1 | On v5.2 |
|---|---|---|---|
| RT-F2-01: fault-injection protection (Anti-DFA) | **High** | A fault in rounds 1 to 7 went undetected | Detected in all 8 rounds, in C99 and Python |
| RT-F2-02: concurrent MDS table initialization | **High** | Data race with 16 threads (ThreadSanitizer) | No race |
| RT-F1-01: subkey exposed the round key | Medium | Half of the subkey rebuilt without the master key | Blocked |
| RT-F2-03: API returned the secret state | Medium | `s_priv_state` in the public return | Only with an explicit debug option |
| RT-F2-04: timing leak in the *folding* | Medium | Welch t = 13.2 | t = 0.12 |

```bash
python3 ferramentas/verificacao_correcoes_v52/reproduzir.py
```

The 4 Low severity findings were **not** fixed in v5.2; 1 of them was fixed in v5.3 (above), and 1 (leftover data in AVX2 registers) remains open. Details, costs and limits: [`docs/evidencia/CORRECOES_V5_2.md`](docs/evidencia/CORRECOES_V5_2.md) (Portuguese).

## Laboratory in the browser

Flip a bit, fire the mirror beam, inject a fault into the two sentinels and check every vector, **with nothing to install**. The laboratory runs RSD-S v5.3 in your browser, in Portuguese and English, in Explore and Verify modes. The values are computed, and the engine code is checked bit for bit against Python and the C core.

**<https://daniloludgero.github.io/CryptographyBaSingSe/en/lab/>** (available once the owner enables GitHub Pages). How it works and what it does not cover: [`site/README.md`](site/README.md) (Portuguese).

## Verified results and what they do **not** show

| Result | What it does **not** show |
|---|---|
| **v5.3 vectors**: 6 vectors and 120 random inputs with C99 × Python parity (126 of 126) in three builds, and 24 of 24 injected faults detected ([`testes/vetores_v53.json`](testes/vetores_v53.json)) | That the construction is secure. It shows two implementations agree with each other |
| **Wide-trail**: at least 66 active S-boxes over 4 rounds and 132 over 8; single-characteristic differential bound 2^-1848 | It does not sum trails and is not a security proof |
| **Constant time** (v5.3): TVLA with 100,000 samples per group; max \|t\| 1.81 over 18 runs (3.50 with trimming, against 1.89 for the random-vs-random control); threshold 4.5; `-O3 -mavx2` | Absence of leakage on another CPU or compiler. The measurement VM is noisy, which limits sensitivity |
| **Speed** (v5.3): 11.4 µs per call of the 8-round AVX2 core (≈ 5.35 MiB/s, ≈ 410 cycles per byte); v5.3 costs +0.1% over v5.2 on the same machine, within the variation. The S-box now computes its squarings as F₂-linear nibble-table maps, worth 1.91× **with no change to any output**. On v5.2, Anti-DFA cost 1.95× | Holds for one 2.30 GHz Xeon VM, not the one used for v5.2. It is the SPN core, without HMAC or the final hash. The Python reference takes ≈ 55 ms |
| **NIST SP 800-22** (run on v5.2; the tested stage did not change in v5.3): 10 of 10 core and 12 of 12 extended tests on 1,024,000 bits of the 64-byte serialization | The data are synthetic uniform vectors passed through the folding function, not the end-to-end engine. Statistical sanity, not security |

Method, environment, limits and the reproduction command: [`docs/evidencia/MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md) (Portuguese). Raw data in [`resultados/v5_3/`](resultados/v5_3/).

## Reduced-round versions already broken

RSD-S does not hide where it fails. With few rounds, structural attacks work: with the pre-SHA output observable, a Square/Integral attack recovers 512 bits of the equivalent 3-round subkey with 131,072 chosen plaintexts in about 6 seconds (reproduced on v5.3: [`ataque_square_3r.py`](ferramentas/medicao_v53/ataque_square_3r.py)). With 4 rounds the integral property disappears, and the public API hides the pre-SHA state. The official version uses 8 rounds. See [`docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md`](docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md) and the [public challenge](docs/DESAFIO.md).

## Comparison with AES

A harness of 5 automated attacks ran on AES-128, AES-256 and RSD-S v5.3 with the same tools. The maximum number of rounds at which the attack works:

| Attack in the harness | AES-128 (10R) | AES-256 (14R) | RSD-S v5.3 (8R) |
|---|---:|---:|---:|
| Integral / Square | 3R | 3R | 2R |
| Differential and truncated | 2R | 2R | 1R |
| Linear / Walsh (generic masks, same N) | 1R | 1R | 0R |

**Read with care.** This reach measures what the harness detects, not security. AES has over 25 years of public cryptanalysis, known attacks stronger than the harness and hardware acceleration. RSD-S has 8 rounds and no external review. With masks that cancel the MDS, the linear test detects 1R, but that measures a single S-box, holds for any SPN and gives the same z in v5.2 and v5.3. Method and source: [`docs/evidencia/MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md) (Portuguese).

## Security

Implementation or supply-chain vulnerabilities: private report, per [`SECURITY.md`](SECURITY.md). Findings against the construction itself are welcome as public issues: see the [challenge](docs/DESAFIO.md).

## License and commercial use

The source code uses the [PolyForm Noncommercial 1.0.0](LICENSE) license.

- **No need to ask:** study, research, personal use and use by educational, research and public-interest institutions, under the license terms.
- **Needs a license from the author:** any commercial use, integration into a product or service, offering it as a hosted service. No one may commercialize this work without the written authorization of Danilo Ludgero. See [`COMMERCIAL.md`](COMMERCIAL.md).
- Earlier versions (v0.4.0 to v0.5.2) were released under the MIT license. That grant remains valid for those who obtained them ([`NOTICE`](NOTICE)).

## Contributing and citing

Contributions go through a contributor license agreement ([`CLA.md`](CLA.md)); see [`CONTRIBUTING.md`](CONTRIBUTING.md). To cite, use [`CITATION.cff`](CITATION.cff) (GitHub offers a "Cite this repository" button).

## History

The primitive started as a linear transformation (v0) and went through diagnostic versions up to v4. Then came v5.0, v5.1, v5.2 and v5.3, each fixing flaws found by the project's own attacks. The full story, mistakes included, is in [`docs/historia/RELATORIO_FINAL.md`](docs/historia/RELATORIO_FINAL.md) (Portuguese).

---

Author and rights holder: **Danilo Ludgero**. © 2026. See [`NOTICE`](NOTICE).
