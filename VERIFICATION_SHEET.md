# Verification sheet — RSD-S v5.3

This page is for whoever is going to evaluate the primitive. It carries the
parameters, every claim with its provenance, the frozen vectors, and the exact
commands to redo all of it. Portuguese original:
[`FOLHA_DE_VERIFICACAO.md`](FOLHA_DE_VERIFICACAO.md). Where the two disagree, the
Portuguese is canonical; most of the linked evidence is in Portuguese.

Three words appear next to each claim, and only these three:

| Word | What it means |
| :--- | :--- |
| **Verified** | Checked by exhaustive enumeration or closed form. Does not rest on sampling. |
| **Measured** | A result of running something, under the stated conditions. Another machine or another seed gives another number. |
| **Claimed** | A hypothesis. There is no proof, and the construction's security depends on it. |

Nothing on this sheet is an independent audit, a FIPS validation, or peer
review. None of the three exists. The primitive is a research prototype.

---

## 1. Parameters

| Parameter | Value |
| :--- | :--- |
| Construction | Keyed substitution-permutation network |
| State | 512 bits — 32 words of 16 bits, big-endian |
| Field | `GF(2^16) ≅ F₂[z]/(P(z))`, `P` given by `0x1100B` |
| Rounds | **8** |
| Master key | 256 bits |
| Input | `(x, y) ∈ Fₚ × Fₚ`, `p = 2²⁵⁵ − 19`, so about `2⁵¹⁰` of entropy |
| Output | 256 bits (`SHA-256`) or 512 bits (`SHAKE256`) |
| S-box | `S(u) = A₁₆(u⁻¹) ⊕ 0x63A9` — inversion in `GF(2^16)` followed by an affine map |
| Linear layer | Cauchy `32×32`, `M[i][j] = αⁱ · (32 ⊕ i ⊕ p(j))⁻¹`, with `α = 2` and `p(j) = (5j+1) mod 32` |
| Round constant | `rc_r`, the same across all 32 words |
| Key schedule | Chained `HMAC-SHA256`: 17 calls per session under the master key, plus 2 per round key in the expansion |
| Fault countermeasure | Two streams A/B across all rounds, compared at the end; output masked to zero if they differ |

Full specification (Portuguese): [`especificacao/ESPECIFICACAO_V5_3.md`](especificacao/ESPECIFICACAO_V5_3.md).

---

## 2. Structural properties

| Property | Value | Provenance | How it was obtained |
| :--- | ---: | :--- | :--- |
| MDS branch number | **33** | **Verified** | All 1088 Cauchy conditions checked one by one, from which every minor of any order is non-zero by closed form; and by brute force all 1024 order-1 minors, all **246,016** order-2 minors, and the order-32 determinant. None zero. |
| S-box differential uniformity | 4 | **Measured** | DDT computed in full for **160 sampled input differences** — all 65,536 outputs of each. It came out 4 in all 160, without exception. **Not exhaustive** over the 65,535 possible differences. |
| S-box algebraic degree | 15 | **Verified** | Möbius transform over all 16 coordinates. |
| S-box maximum linear correlation | `2⁻⁷` | **Measured** | Largest \|Walsh\| = 512 = `2⁹`, nonlinearity 32,512 — the three values expected for inversion in `GF(2^16)`. Fast transform for 48 output masks, covering **all** 65,536 input masks in each case. |
| S-box maximum differential probability | `2⁻¹⁴` | **Measured** | Same 160-difference sampling as above. |
| S-box fixed points | 0 | **Verified** | Enumeration of all `2¹⁶` values. |
| S-box `δᵢ`, `i = 1..15` | 15 | **Verified** | Exhaustive over the **65,535** non-empty subsets of the 16 coordinates, on the S-box and on its inverse. Hence `γ = 15` exactly, already attained at `i = 1`. |
| Active S-boxes, 4 rounds | 66 | **Verified** | Dynamic programming over the weight pattern. |
| Active S-boxes, 8 rounds | 132 | **Verified** | Same. Pattern `1, 32, 1, 32, …`. |
| Word permutations commuting with the MDS | 0 | **Verified** | Exact search over the candidate permutations. |

---

## 3. Trail bounds

| Bound | Value | Provenance | Caveat |
| :--- | ---: | :--- | :--- |
| Differential, single characteristic, 8 rounds | `2⁻¹⁸⁴⁸` | **Verified** | This is the bound on **one** characteristic. It **does not sum trails** and is not a proof of differential security. |
| Linear, single characteristic, 8 rounds | `2⁻⁹²⁴` | **Verified** | Same caveat. |

---

## 4. Attack reach

The number that matters in an evaluation: how many rounds each attack still sees
something through, against the 8 the primitive has.

| Attack | Reach | Provenance | Note |
| :--- | ---: | :--- | :--- |
| Equivalent-subkey recovery, structural | **3 of 8** | **Measured** | 512 bits in about 6 s. Extending to 4 rounds costs `2⁵¹²`, because `M⁻¹` has no zero entry and undoing one word requires the whole subkey. |
| Higher-order zero sum, cubes from `d = 16` to `d = 32` | **2 of 8** | **Measured** | The reach does not change with dimension, including at `d = 32` with two whole words active (`4,294,967,296` states). The analogue of the AES full column, which buys a round there and buys none here. |
| Degree-bound distinguisher, **secret key** | **4 of 8** | **Verified** | Follows from the measured `γ = 15`. Needs `2⁵¹¹` data. |
| Zero-sum partition, **known key** | **8 of 8** | **Verified** | Two sets of `2⁵¹¹` states, split 4 + 4. **Does not cover 9.** See section 8. |
| Boomerang, yoyo, impossible differential, meet-in-the-middle, rotational-XOR, subfield invariance | nothing beyond the above | **Measured** | Thirty-three families in total. Coverage (Portuguese): [`docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md`](docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md). |

**No key-recovery attack on the full 8 rounds has been found.** None has been
looked for by anyone outside the project either, which is the part that is missing.

---

## 5. Implementation

| Item | Value | Provenance |
| :--- | :--- | :--- |
| Implementations | C99 (AVX2 and scalar), reference Python, JavaScript | — |
| Parity across the three | bit for bit, on the frozen vectors and from 1 to 8 rounds | **Measured** |
| Core latency, 8 rounds | **11.4 µs** | **Measured** — Intel Xeon 2.30 GHz, virtual machine, gcc 13.3.0, `-O3 -mavx2`, 21 repetitions × 8 passes, median of medians |
| Cycles per byte | about **410** | **Measured**, same conditions |
| Throughput | 5.35 MiB/s | **Measured**, same conditions |
| S-box share of the core | 66 % before the implementation optimization; the S-box became 1.91× faster without changing any output | **Measured**, by ablation |
| MDS share of the core | **49.2 %** after that optimization | **Measured**, by ablation |
| Timing leakage, TVLA | max \|t\| = 1.81 over 18 runs; 3.50 trimmed; control 1.89; threshold 4.5 | **Measured** |
| Vector registers on return | cleared (`vzeroall`) | **Measured** — inline-assembly probe: 0 of 256 bytes holding state material |

**What the latency does not include:** round-key derivation (about 11 µs of
`HMAC`), the final compression, and the dual-key module. It is not cipher
throughput — RSD-S is not a cipher. On another CPU the number changes.

---

## 6. Frozen vectors and reproduction

| Item | Value |
| :--- | :--- |
| File | [`testes/vetores_v53.json`](testes/vetores_v53.json) |
| `SHA-256` | `c9a34ec9a2557c353efc6ef6dd8435f203f48aac6c6d5b1bffcf6fabcecd5151` |
| Test suite | **199 tests and 203 subtests**, all passing |

Check the vector hash:

```bash
sha256sum testes/vetores_v53.json
```

Run the whole suite (about 11 minutes):

```bash
python3 -m pytest testes/ -q
```

Check the vectors against the C99 core alone:

```bash
python3 ferramentas/rsd_cli.py kat53
```

Redo the branch number by brute force:

```bash
python3 ferramentas/verificacao_correcoes_v53/mds_exaustivo.py
```

Redo the degree bound's `γ`, exhaustively (about 1 s):

```bash
gcc -O2 -o /tmp/delta ferramentas/verificacao_correcoes_v53/delta_sbox.c && /tmp/delta
```

Redo the degree ladder and the distinguisher reach:

```bash
python3 ferramentas/verificacao_correcoes_v53/escada_de_graus.py
```

---

## 7. Hypotheses — what is **not** proven

The construction's security rests on these, and none of them has a proof:

| Hypothesis | Provenance | Note |
| :--- | :--- | :--- |
| `SPN₈` is a quantum pseudorandom permutation (qPRP), with uniform independent round keys | **Claimed** | This is the central hypothesis. There is no unconditional proof against structural attacks on 8 rounds. |
| `HMAC-SHA256` is a quantum pseudorandom function | **Claimed** | Standard hypothesis in the literature. |
| `SHA-256` and `SHAKE256` behave as independent quantum random oracles | **Claimed** | QROM idealization. Separated by disjoint domain prefixes. |
| No hidden subgroup or periodicity in `SPN₈` or `B_{K_j}` | **Claimed** | No impossibility proof against Simon- or Kuperberg-type algorithms. |
| The round keys are computationally independent | **Claimed**, partly measured | Information-theoretic independence is **excluded by construction**: the `2²⁵⁶` reachable tuples are a `2⁻⁴³⁵²` fraction of the possible ones. Measured with 20,000 seeds: maximum single-bit bias 3.96σ (p = 0.29); **10,614,528** bit pairs with maximum deviation 5.49σ against 5.69σ expected by chance (p = 0.35). No detectable structure — which is not a proof that there is none. |

The QROM reduction is **conditional** and rests on these hypotheses (Portuguese):
[`especificacao/REDUCAO_QROM_RASCUNHO_V5_3.md`](especificacao/REDUCAO_QROM_RASCUNHO_V5_3.md).
It has not been externally reviewed.

---

## 8. The margin, stated without softening

There is a **known-key** zero-sum partition covering **exactly the 8 rounds** —
two sets of `2⁵¹¹` states, split 4 backward and 4 forward. It does not cover 9.
It follows from the Boura–Canteaut–De Cannière degree bound with `γ = 15`
measured exhaustively.

**By that metric the margin is zero.** The reach is 8 and the primitive has 8
rounds.

It is not a break, for four independent reasons:

1. **It is known-key.** Whoever builds the partition needs the key. The model
   exists to evaluate the permutation as an object, not to recover a secret. In
   the secret-key model the same bound gives a distinguisher only up to **4**
   rounds.
2. **It needs `2⁵¹¹` data.** It is a mathematical property, not an executable
   procedure.
3. **It reaches only the SPN core.** The real output passes through `SHA-256` or
   `SHAKE256` afterwards, and the partition does not survive the final
   compression.
4. **Keccak-f and AES have the same thing.** Known-key zero sums covering all
   rounds have been known for Keccak-f since 2009. Every iterated permutation of
   bounded degree has this property at some number of rounds. The useful question
   is never "does it exist?", it is "at how many?".

It is here because the answer to the useful question came out at exactly 8, and a
reviewer computes that in an afternoon. If they find it on their own and it is
not written down, their question stops being a technical one.

Full derivation (Portuguese): [`docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md`](docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md).

---

## 9. Generic quantum bounds

| Target | 256-bit output | 512-bit output | Basis |
| :--- | :--- | :--- | :--- |
| 256-bit key search | `Ω(2¹²⁸)` | `Ω(2¹²⁸)` | BBHT (1998) |
| Output preimage | `Ω(2¹²⁸)` | `Ω(2²⁵⁶)` | Grover over a QRO |
| Output collision | `O(2⁸⁵·³)` | `O(2¹⁷⁰·⁷)` | Brassard–Høyer–Tapp |
| Internal-state collision | `O(2¹⁷⁰·⁷)` | `O(2¹⁷⁰·⁷)` | A `2⁵¹²` state space |

These bounds hold for **any** function of those widths. They say nothing about
this construction in particular.

---

## 10. What does not exist

- **Independent audit:** none.
- **FIPS validation or certification:** none.
- **Peer review:** pending.
- **Formal proof:** only the conditional draft, resting on the hypotheses in
  section 7.
- **Full-8-round key-recovery attacks evaluated by third parties:** none.
- **Side channels on another microarchitecture:** not measured. The TVLA holds
  for one compiler and one CPU, on a noisy virtual machine, with limited
  sensitivity.

The primitive does **not** rest on factoring or on discrete logarithms, and that
does **not** imply security against quantum computers.

---

## To attack this

Everything needed is in the repository: the specification, three implementations,
the frozen vectors, the tool behind every measurement on this sheet, and the
commands to redo them. If a result here does not reproduce, that by itself is a
finding.

To report a security problem, open an issue. The project makes **no promise of a
response or disclosure timeline**. Licence and commercial use:
[`COMMERCIAL.md`](COMMERCIAL.md).

A wall proves itself when exposed to fire.
