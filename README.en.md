<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/derivados/cabecalho-readme-noite-640x320.png">
    <img src="assets/derivados/cabecalho-readme-dia-640x320.png" width="640" height="320" alt="Pixel-art illustration of a stone city wall with a horseshoe-arch gate, towers with blue flags, a building with 32 lit and unlit windows and dunes at sunset. Title: BaSingSe, RSD-S v5.3.">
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

## Evaluate in one minute

| | |
|---|---|
| Construction | Keyed substitution-permutation network, 512-bit state, **8 rounds**, `GF(2^16)` |
| MDS branch number | **33** — verified by enumeration, not assumed |
| Active S-boxes | **66** at 4 rounds, **132** at 8 — verified by dynamic programming |
| Best known attack | equivalent-subkey recovery at **3 of 8** rounds, 512 bits in about 6 s |
| Degree distinguisher, secret key | **4 of 8** rounds, with `2⁵¹¹` data |
| Zero-sum partition, known key | **8 of 8** rounds — by that metric, zero margin ([why it is not a break](VERIFICATION_SHEET.md#8-the-margin-stated-without-softening)) |
| Key recovery at 8 rounds | none found; none looked for by third parties |
| Central hypothesis | `SPN₈` is a qPRP — **claimed, unproven** |
| Core performance | **11.4 µs**, about **410** cycles per byte (Xeon 2.30 GHz, VM, gcc 13.3.0, `-O3 -mavx2`) |
| Frozen vectors | [`testes/vetores_v53.json`](testes/vetores_v53.json), `SHA-256` `c9a34ec9a2557c35…` |
| Test suite | **199 tests, 203 subtests**, all passing |
| Independent audit | **none** |

**[Full verification sheet →](VERIFICATION_SHEET.md)** — every number above with its provenance, one of three: *verified* by exhaustive enumeration, *measured* under the stated conditions, or *claimed* without proof. Plus the exact commands to redo all of it.

### Check it without reading anything

```bash
sha256sum testes/vetores_v53.json
```

```bash
python3 ferramentas/rsd_cli.py kat53
```

```bash
python3 -m pytest testes/ -q
```

What each guarantee does **not** cover: [`docs/evidencia/GARANTIAS_E_LIMITES.md`](docs/evidencia/GARANTIAS_E_LIMITES.md) (Portuguese).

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

## Record of earlier versions

v5.3 is the current version, and the only one this README and the site describe. The versions that came before, the findings they carried and the paired measurements that compared one against the other live in [`docs/arquivo/`](docs/arquivo/), marked as **a record, not current documentation**.

The record is deliberate, not an oversight: part of what v5.3 proves is relative — "no attack family came out worse than in the previous version" is a claim about the previous version, and without it nobody can check it. Reference repositories do the same: ML-KEM keeps its round 1, 2 and 3 specifications; the Rijndael design rationale is published in full.

The full story, mistakes included, is in [`docs/historia/RELATORIO_FINAL.md`](docs/arquivo/historia/RELATORIO_FINAL.md) (Portuguese).

## Laboratory in the browser

Flip a bit, fire the mirror beam, inject a fault into the two sentinels and check every vector, **with nothing to install**. The laboratory runs RSD-S v5.3 in your browser, in Portuguese and English, in Explore and Verify modes. The values are computed, and the engine code is checked bit for bit against Python and the C core.

**<https://daniloludgero.github.io/CryptographyBaSingSe/en/lab/>** (available once the owner enables GitHub Pages). How it works and what it does not cover: [`site/README.md`](site/README.md) (Portuguese).

## Verified results and what they do **not** show

| Result | What it does **not** show |
|---|---|
| **v5.3 vectors**: 6 vectors and 120 random inputs with C99 × Python parity (126 of 126) in three builds, and 24 of 24 injected faults detected ([`testes/vetores_v53.json`](testes/vetores_v53.json)) | That the construction is secure. It shows two implementations agree with each other |
| **Wide-trail**: at least 66 active S-boxes over 4 rounds and 132 over 8; single-characteristic differential bound 2^-1848 | It does not sum trails and is not a security proof |
| **Constant time** (v5.3): TVLA with 100,000 samples per group; max \|t\| 1.81 over 18 runs (3.50 with trimming, against 1.89 for the random-vs-random control); threshold 4.5; `-O3 -mavx2` | Absence of leakage on another CPU or compiler. The measurement VM is noisy, which limits sensitivity |
| **Speed**: 11.4 µs per call of the 8-round AVX2 core (≈ 5.35 MiB/s, ≈ 410 cycles per byte). The S-box computes its squarings as F₂-linear nibble-table maps, worth 1.91× **with no change to any output** | Holds for one 2.30 GHz Xeon VM. It is the SPN core, without HMAC or the final hash. The Python reference takes ≈ 55 ms |
| **NIST SP 800-22**: 10 of 10 core and 12 of 12 extended tests on 1,024,000 bits of the 64-byte serialization. **Run on an earlier version**; the folding function under test has not changed since, but the battery was not re-run | The data are synthetic uniform vectors passed through the folding function, not the end-to-end engine. Statistical sanity, not security |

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

**Read with care.** This reach measures what the harness detects, not security. AES has over 25 years of public cryptanalysis, known attacks stronger than the harness and hardware acceleration. RSD-S has 8 rounds and no external review. With masks that cancel the MDS, the linear test detects 1R, but that measures a single S-box and holds for any SPN. Method and source: [`docs/evidencia/MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md) (Portuguese).

## Security

Implementation or supply-chain vulnerabilities: private report, per [`SECURITY.md`](SECURITY.md). Findings against the construction itself are welcome as public issues: see the [challenge](docs/DESAFIO.md).

## License and commercial use

The source code uses the [PolyForm Noncommercial 1.0.0](LICENSE) license.

- **No need to ask:** study, research, personal use and use by educational, research and public-interest institutions, under the license terms.
- **Needs a license from the author:** any commercial use, integration into a product or service, offering it as a hosted service. No one may commercialize this work without the written authorization of Danilo Ludgero. See [`COMMERCIAL.md`](COMMERCIAL.md).
- Earlier versions (v0.4.0 to v0.5.2) were released under the MIT license. That grant remains valid for those who obtained them ([`NOTICE`](NOTICE)).

## Contributing and citing

Contributions go through a contributor license agreement ([`CLA.md`](CLA.md)); see [`CONTRIBUTING.md`](CONTRIBUTING.md). To cite, use [`CITATION.cff`](CITATION.cff) (GitHub offers a "Cite this repository" button).

---

Author and rights holder: **Danilo Ludgero**. © 2026. See [`NOTICE`](NOTICE).
