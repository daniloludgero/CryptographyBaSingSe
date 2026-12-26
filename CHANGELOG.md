# Registro de mudanças

Todas as mudanças relevantes do **BaSingSe (RSD-S)** ficam neste arquivo. O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e as versões seguem o [Versionamento Semântico](https://semver.org/lang/pt-BR/).

---

## [0.7.0] - 2026-12-26

> **Mudança que quebra compatibilidade.** As saídas da RSD-S mudaram. Os vetores da v5.2 **não** reproduzem com este código: os vetores congelados agora são [`testes/vetores_v53.json`](testes/vetores_v53.json), e `testes/vetores_v52.json` fica como registro histórico. O subcomando `kat52` da CLI passou a chamar-se `kat53`.

### Corrigido
- **`RT-F1-03` (severidade Baixa), aberto desde a v5.1, fechado.** A revisão ofensiva já registrava que `round_constant_v5` aplicava o mesmo valor nas 32 palavras e que as 32 linhas de `M_CAUCHY_32` tinham a mesma soma (`0x1731`), com a remediação prescrita de "variar `rc(r)` por índice de palavra". Esta versão corrige a camada linear. A remediação prescrita para a constante foi implementada e medida, e **retirada** (abaixo):
  - **V53-M1 — escala de linhas da MDS.** $(M_{v5.3})_{i,j} = \alpha^i \cdot (i \oplus (32 + p(j)))^{-1}$, com $\alpha = 2$. Na v5.2, por as somas de linha serem iguais, $(1,\dots,1)$ era autovetor, o polinômio característico era $x^{32} + \text{0xb54c} = (x + \text{0x1731})^{32}$ com 2 de 33 coeficientes não nulos, havia um único autovalor com autoespaço de dimensão 1, $M + \lambda I$ era nilpotente de índice 32 e a involução escalar reaparecia em $M^{32} = \text{0xb54c} \cdot I$. A permutação de colunas da v5.1 **não podia** corrigir isso, porque permutar colunas não altera soma de linha; ela apenas empurrou a potência escalar de $k = 2$ para $k = 32$.
  - **V53-M2 — constante de rodada dependente da palavra (avaliada e retirada).** $rc_{r,i} = \alpha^i \cdot rc_r \oplus i$, a remediação prescrita no achado. Foi implementada nas três implementações e medida: em qualquer SPN desta forma a contribuição da constante pode ser somada à subchave, então ela **não remove nada que um ataque use** (a auto-similaridade e os subespaços invariantes continuam, com a classe de chaves fracas deslocada), e custava +1,4 % de latência contra +0,2 % da V53-M1 sozinha. Na v5.2 o deslocamento equivalente da subchave era **uniforme** (216 de 216 constantes de rodada); com a V53-M1 nunca é (0 de 216), mesmo com a constante igual nas 32 palavras. A constante continua sendo a mesma nas 32 palavras.
  - **Simetria de permutação de palavras (achado novo).** A matriz da v5.2 comutava com a troca das duas metades do estado, `σ(i) = i ⊕ 16`. Com subchaves independentes, a cifra de 8 rodadas era auto-similar e um subespaço de 256 bits era invariante (40 de 40 casos). Com a agenda real por HMAC, a chance de cair nessa classe é 2⁻²³⁰⁴. Na v5.3 nenhuma permutação de palavras comuta com a matriz. O relatório R3 da v5.1, que dava esses atalhos por eliminados, só havia testado com as subchaves reais.
- **Valores fixos no código que tinham virado falsos.** `testes/test_r3_metric3_mds_algebra.py` declarava `M_v5_1_first_scalar_power_k = 32`, `characteristic_polynomial_v5_1 = "x^32 + 0xb54c"` e derivava a ordem multiplicativa da fórmula $32 \cdot \text{ordem}(c_{32})$, que só vale quando $M^{32}$ é escalar. Os três passaram a ser **medidos**.
- **Auxiliares de teste presos à rodada antiga.** O teste 03 do Lote B obtinha a inversa da MDS pelo atalho $M_{base}^2 = \text{0x5e26} \cdot I$ — isto é, dependia da própria degeneração corrigida — e agora inverte por eliminação, conferindo contra a identidade. A suíte ofensiva (`test_r5_m4`) e o roteiro do ataque Square tinham a constante escalar embutida na inversa exata, no ponto de encontro do MitM e na subchave de referência.
- **Afirmações erradas da documentação anterior, corrigidas** (revisão de 2026-12-26): a constante da v5.2 não era "inerte" (qualquer constante é absorvível pela subchave); a V53-M2 não era necessária; a linha linear "estrutural" mede uma única S-box; o relatório R3 da v5.1 exagerava ao dizer que os atalhos de reflexão estavam eliminados; o relatório M2 da v4 trazia valores de TVLA que não batem com o arquivo bruto; a garantia sobre o NIST não dizia que a entrada era sintética. Os relatórios históricos da v4 receberam uma nota de leitura crítica no topo, com o texto original mantido.

### Alterado
- **S-box do núcleo AVX2: 1,91× mais rápida, com as mesmas saídas.** A cadeia de Itoh-Tsujii troca multiplicações gerais por elevações ao quadrado, mas a implementação calculava cada quadrado como uma multiplicação completa, desperdiçando a vantagem da cadeia. Como `x → x^(2^k)` é F₂-linear em característica 2, os 15 quadrados viraram 7 mapas lineares (`x²`, `x⁸`, `x¹²⁸`) em tabelas de nibble lidas por `vpshufb` — embaralhamento de registrador, sem acesso a memória indexado por valor secreto. De 21,79 µs para 11,42 µs em 8 rodadas (783 → 410 ciclos por byte). É otimização de implementação, **não** versão nova: conferida contra a referência escalar nos 65 536 valores da S-box e nas 512 saídas do núcleo de 1 a 8 rodadas. O caminho escalar não mudou.
- Núcleo C99 (`implementacao/c_core/rsd_s_v5_ct.c`), referência Python (`implementacao/rsd_s_v5_hardened.py`) e motor do site (`site/src/js/engine/rsd.js`) portados para a v5.3, com paridade bit a bit conferida nas três compilações.
- `especificacao/ESPECIFICACAO_V5_2.md` passou a `ESPECIFICACAO_V5_3.md` (seções 1, 2.3, 2.4 e 2.5 reescritas) e `ferramentas/medicao_v52/` passou a `ferramentas/medicao_v53/`. As medições da v5.3 estão no novo [`MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md); `MEDICOES_V5_2.md` fica como registro da v5.2.
- Livro de cercos do site: `RT-F1-03` passa a **corrigido**, e a missão que o recalcula ao vivo mostra 32 somas de linha distintas e 32 valores distintos do deslocamento que a constante causa na subchave, em vez de 1 e 1.

### Adicionado
- [`docs/evidencia/CORRECOES_V5_3.md`](docs/evidencia/CORRECOES_V5_3.md) e `ferramentas/verificacao_correcoes_v53/reproduzir.py`, que reconstrói a matriz da v5.2 a partir das fórmulas publicadas e roda o mesmo teste contra as duas versões.
- `ferramentas/verificacao_correcoes_v53/bateria_qualidade.py`: diferencial-linear, integral/Square e avalanche, na v5.3 ou na v5.2 do ramo `main` (`--versao`), com o motor de medição conferido bit a bit contra a referência de cada versão antes de medir.
- `ferramentas/verificacao_correcoes_v53/auditoria_afirmacoes.py`: recalcula do zero cada afirmação estrutural da documentação, para as duas versões.
- [`docs/evidencia/MDS_E_WIDE_TRAIL_VERIFICADO.md`](docs/evidencia/MDS_E_WIDE_TRAIL_VERIFICADO.md) e `ferramentas/verificacao_correcoes_v53/mds_exaustivo.py`: o número de ramificação 33, de que pende todo o limite de wide-trail, deixou de ser constante suposta no código e passou a ser **verificado**. A matriz foi identificada entrada por entrada nas duas versões (`M[i][j] = (32 ⊕ i ⊕ p(j))⁻¹` na v5.2 e `αⁱ · (32 ⊕ i ⊕ p(j))⁻¹` na v5.3, com `p(j) = (5j+1) mod 32`), as 1088 condições de Cauchy foram conferidas uma a uma, e daí todo menor de qualquer ordem é não nulo por fórmula fechada. Conferência por força bruta: todos os 1024 menores de ordem 1, todos os **246.016** de ordem 2 e o determinante de ordem 32, nenhum nulo. Registra também que a permutação de colunas já estava na v5.2 — a V53-M1 acrescenta só a escala de linhas.
- [`docs/evidencia/BATERIA_AMPLA_V52_V53.md`](docs/evidencia/BATERIA_AMPLA_V52_V53.md) e `ferramentas/verificacao_correcoes_v53/ataques_amplos.py`: segunda bateria, com doze famílias novas e nenhuma repetida — propriedades exatas da S-box (DDT, espectro de Walsh, grau algébrico), bumerangue/yoyo com a cifra invertida, soma zero de ordem superior até cubos de dimensão 17 em Python e 32 no núcleo C99, avalanche estrito de 512×512, rotacional-XOR nas 8 rodadas, pontos fixos e a agenda de chaves. Placar: **12 empates, nenhuma família a favor de qualquer das duas versões** — que é o resultado desejável, porque mostra que a V53-M1 não cobra preço fora da simetria que ela corrige. Verificado, não suposto: a S-box e a agenda de chaves são idênticas nas duas versões, e só a matriz muda.
- `ferramentas/verificacao_correcoes_v53/cubo_dimensao_alta.{c,sh}`: enumerador de cubos no núcleo C99, para levar a soma zero de ordem superior acima da dimensão que o Python alcança. Percurso por código de Gray, todas as contagens de rodadas acumuladas numa passagem e o percurso partido entre linhas de execução: 655 mil estados por segundo. Conferido contra o Python em `d = 16` e `d = 17` antes de ser usado. Resultado: **o alcance fica em 2 rodadas de `d = 16` a `d = 32`**, incluindo `d = 32` com duas palavras inteiras ativas (4 294 967 296 estados) — o análogo exato da coluna cheia do AES, que lá compra uma rodada e aqui não compra nenhuma, porque a MDS já age sobre o estado inteiro. Dados em `resultados/v5_3/cubo_dimensao_alta.json`.
- [`docs/evidencia/ATAQUES_PAREADOS_V52_V53.md`](docs/evidencia/ATAQUES_PAREADOS_V52_V53.md) e `ferramentas/verificacao_correcoes_v53/ataques_pareados.py`: doze famílias de ataque rodadas contra as duas versões com as mesmas chaves, os mesmos pares e os mesmos Λ-conjuntos. Placar: 5 famílias a favor da v5.3, 7 empates, nenhuma a favor da v5.2. O ataque mais forte da tabela (Square de 3 rodadas, 512 bits em 6 s) funciona igual nas duas.
- `ferramentas/verificacao_correcoes_v53/simetrias_e_chaves_fracas.py`: busca exata de permutações de palavras que comutam com a MDS, auto-similaridade e classes de chaves fracas nas duas versões.
- `ferramentas/medicao_v53/custo_pareado.sh`: custo da v5.3 contra a v5.2 na mesma máquina, com a v5.2 lida do ramo `main`.
- `ferramentas/gerar_vetores_v53.py`, que gera os vetores congelados conferindo cada um contra o núcleo C99.
- Famílias de criptoanálise que não constavam das campanhas anteriores entraram em [`COBERTURA_DE_CRIPTOANALISE.md`](docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md): subespaço invariante, estrutura algébrica da MDS, simetria de permutação de palavras, simetria da constante de rodada, diferencial-linear, invariância de subcorpos e rotacional, e a correlação do *cast* GF(2^16) → ℤ₆₅₅₃₇.

### Segurança
- **O que estas correções não são.** Nenhum dos achados quebrava a cifra, e nenhum deles reduzia a margem declarada. É **endurecimento estrutural**, sem ganho de segurança demonstrado: remove propriedades de probabilidade 1 no modelo de subchaves independentes, que a agenda real por HMAC torna inalcançáveis (probabilidade 2⁻²⁵⁶ ou menor), e estrutura que um ataque futuro poderia usar como ponto de partida. O custo medido é +0,1 % de latência. As famílias de qualidade foram medidas nas duas versões pela mesma ferramenta e com as mesmas sementes ([`MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md), §3.7).
- **Correlação do *cast* GF(2^16) → ℤ₆₅₅₃₇, medida e declarada.** Entre máscara de bits em F₂ e caractere aditivo módulo 65537, o máximo exato é 0,636629 ≈ 2/π e o mínimo 0,104508 = 2^-3,26: nunca pequena. Não há homomorfismo não trivial de (F₂¹⁶, ⊕) em (ℤ₆₅₅₃₇, +), nem de GF(2¹⁶)* em ℤ₆₅₅₃₇* ou em (ℤ₆₅₅₃₇, +); de (F₂¹⁶, ⊕) em (ℤ₆₅₅₃₇*, ×) há, sim: x ↦ (−1)^{a·x}. Não há prova de segurança da composição.
- **Modo cru do módulo de dupla chave.** `linear_bandlimited_raw` devolve `B·s mod q` sem ruído; como `B` é pública e invertível, o estado pré-SHA **inteiro** é recuperado por `B⁻¹` (5 de 5 casos). É a linha de base de ablação declarada no código, não um modo de uso. O que protege o modo endurecido é `e_priv`, e não o *cast*.

---

## [0.6.0] - 2026-11-22

> **Mudança de licença.** A partir desta versão o projeto usa a [PolyForm Noncommercial 1.0.0](LICENSE) e licença comercial concedida pelo autor ([`COMMERCIAL.md`](COMMERCIAL.md)). As versões v0.4.0 a v0.5.2 continuam disponíveis para quem as obteve sob a licença MIT com que foram publicadas.

### Adicionado
- Repositório comercial do BaSingSe, com a RSD-S v5.2 como foco: `README.md` e `README.en.md`, [`COMMERCIAL.md`](COMMERCIAL.md), [`CLA.md`](CLA.md), [`NOTICE`](NOTICE), política de segurança com formulário, política de marca e identidade visual em [`assets/`](assets/).
- Subcomando `kat52` em `ferramentas/rsd_cli.py`, que confere os vetores congelados da v5.2.
- `ferramentas/verificar_higiene.py` e `testes/test_higiene.py`: detecção de segredos e arquivos sensíveis, executada na CI e no portão de release.
- Documentos de evidência em [`docs/evidencia/`](docs/evidencia/): objetivo e modelo de ameaça, garantias e limites, cobertura de criptoanálise e [desafio público](docs/DESAFIO.md).

- **Medições da v5.2** em [`docs/evidencia/MEDICOES_V5_2.md`](docs/evidencia/MEDICOES_V5_2.md): latência do núcleo C99, custo do Anti-DFA, TVLA com controle, paridade C99 × Python, ataque Square de 3 rodadas reproduzido e comparativo com o AES. Dados brutos em [`resultados/v5_2/`](resultados/v5_2/) e ferramenta reproduzível em `ferramentas/medicao_v52/` (hoje [`ferramentas/medicao_v53/`](ferramentas/medicao_v53/)).
- `testes/test_matriz_b.py`: confere `det(B) mod 65537 = 31974`.
- **Site e laboratório** em [`site/`](site/README.md), publicados no GitHub Pages (português e inglês): motor da RSD-S v5.2 em JavaScript conferido bit a bit contra o Python e o núcleo C; modos Explorar e Verificar; missões do Feixe de espelhos e das Duas sentinelas; pergaminhos de referência com os 6 vetores; Livro de cercos com verificações ao vivo; versão sem JavaScript. 51 testes (paridade, glifos, feixe e E2E com rede zero e acessibilidade automática).
- **Prova das correções da v5.2** em [`docs/evidencia/CORRECOES_V5_2.md`](docs/evidencia/CORRECOES_V5_2.md): o mesmo exploit da v5.1 é executado contra o código v5.1 e contra o v5.2 (`ferramentas/verificacao_correcoes_v52/reproduzir.py`). Os 2 achados Altos e os 3 Médios ficam bloqueados; os 4 Baixos continuam como estavam.

### Corrigido
- **Desempenho:** o README citava 16,26 µs por chamada (v5.1, outra CPU). Na v5.2 o núcleo leva **29,6 µs**, porque o Anti-DFA agora cobre todas as rodadas (custo de 1,95×).
- **Comparativo linear com o AES:** o relatório R5 comparava a RSD-S com N = 524 288 contra o AES com N = 16 384. Com máscaras genéricas e o mesmo N, a RSD-S é detectada em 0R e o AES em 1R; com máscaras que cancelam a MDS, a RSD-S é detectada em 1R, mas essa linha mede uma única S-box e dá o mesmo z na v5.2 e na v5.3.
- **Tempo constante:** o \|t\| de 0,32 era da v5.1; na v5.2 o máximo foi 2,30 em 36 execuções (controle 2,18).
- **Quebra de 3 rodadas:** reproduzida na v5.2 em cerca de 10 s (o relatório da v5.1 dizia 296 s).
- `testes/test_r5_m4_red_team_offensive.py`, teste 05: a afirmação "falha em R-1 passa despercebida" passava na v5.2 e contradizia a correção do RT-F2-01. O teste agora injeta a falha **dentro** da execução em cada rodada (detectada) e trata a corrupção **entre duas chamadas** como o limite declarado que é.
- Comentários do cabeçalho de `rsd_s_v5_ct.c` (versão, 6 multiplicações, Anti-DFA em `R1..R`). O código de máquina gerado não mudou.

### Alterado
- `ESPECIFICACAO_V5_AAA.md` passou a `ESPECIFICACAO_V5_2.md` (hoje [`ESPECIFICACAO_V5_3.md`](especificacao/ESPECIFICACAO_V5_3.md)), com correções: 6 multiplicações (e não 5) na inversão de Itoh–Tsujii; descrição do Anti-DFA por dois fluxos A/B em `R1..R`; *folding* por SHAKE-256; definição completa da permutação e da saída; limite de reprodutibilidade do `float64` na matriz `B`; seção quântica sem alegação de prontidão.
- O rascunho QROM passou a [`REDUCAO_QROM_RASCUNHO_V5_1.md`](especificacao/REDUCAO_QROM_RASCUNHO_V5_1.md), com aviso das divergências em relação à v5.2 e correção do mínimo de S-boxes ativas em 4 rodadas (66, e não 132).
- CI e release com ações fixadas por SHA de commit.
- Relatórios históricos de resultados receberam nota de versão e tiveram caminhos locais e referências internas removidos, sem alterar nenhum número.

### Removido
- Laboratório web, páginas e material de estratégia interna da árvore pública.
- Fórmulas CNF acima de 1 MB da árvore: passam a ser *assets* de release, com soma SHA-256 ([`ferramentas/LEIAME_CNF.md`](ferramentas/LEIAME_CNF.md)).

---

## Histórico anterior (versões publicadas sob licença MIT)

> Os links e nomes de arquivo nas entradas abaixo refletem o repositório na época e podem apontar para arquivos que não existem mais.

## [0.5.2] - 2026-11-22

> **Experimental Research Status (`especificacao/RESTRICOES_DE_PROJETO.md`):** `RSD-S v5.2` is an experimental symmetric diffusion/PRF research prototype. While it does not rely on integer factorization or discrete logarithms (the problems attacked by Shor's algorithm), this release makes **no claim** of post-quantum certification, beating Shor, or production readiness without independent external peer review and a formally verified QROM proof.

### Security
- **RT-F2-01 (High — End-to-End Anti-DFA Redundancy R1..R):** Extended dual-execution fault-detection redundancy across all rounds `1..rounds` in both `implementacao/c_core/rsd_s_v5_ct.c` and `implementacao/rsd_s_v5_hardened.py`, blocking fault injection in intermediate rounds (including `R-1`) and zeroing output on divergence.
- **RT-F2-02 (High — Thread-Safe MDS Table Initialization):** Hardened `init_cauchy_mds()` in `implementacao/c_core/rsd_s_v5_ct.c` with atomic acquire/release synchronization (`__atomic_load_n` / `__atomic_compare_exchange_n`), eliminating data races under ThreadSanitizer.
- **RT-F1-01 (Medium — Full PRF Key-Word Expansion):** Updated `expand_key_words_v5()` in `implementacao/rsd_s_v5_hardened.py` to derive all expansion blocks (`block_idx = 0, 1, ...`) via domain-separated `HMAC-SHA256(key_bytes, b"EXP|" + block_idx.to_bytes(4, "big"))` with `n_words >= 1` validation, eliminating literal exposure of `keys[r]` in `rk[r][0..15]` while maintaining bit-exact Python ↔ C99 parity. *(Note: intentionally changes `v5` digest outputs relative to `v0.5.1`; `v4` KATs remain untouched.)*
- **RT-F2-03 (Medium — Public API Secret State Isolation):** Removed `"s_priv_state"` from the default dictionary returned by `BandlimitedDualKeyEngine.refactor_public_output()` in `implementacao/bandlimited_dual_key.py`; internal/audit callers must opt in explicitly via the keyword-only flag `include_private_debug=True`.
- **RT-F2-04 (Medium — Branchless Z_65537 Boundary Folding):** Replaced the data-dependent branch in `_unpadded_z65537_to_bytes64()` (`implementacao/bandlimited_dual_key.py`) with a vectorized branchless NumPy implementation using a single `SHAKE-256(DOMAIN_DUALKEY || "FOLD16|V5.2|" || n_sess_8B || s_priv_bytes)` stream and arithmetic masking, plus explicit `Z_65537` range validation (`ValueError` on `< 0`, `>= 65537`, or non-1D inputs), reducing randomized Welch timing leakage to noise (`|t| < 4.5`) while preserving `TVD = 0`.

### Added
- **Deterministic v5.2 Regression Suites:** Added `testes/test_v52_high_fixes.py` (RT-F2-01, RT-F2-02) and `testes/test_v52_medium_fixes.py` (RT-F1-01, RT-F2-03, RT-F2-04; stdlib `unittest` + `numpy` only) and wired both into `.github/workflows/ci.yml` and `.github/workflows/release.yml`.

### Changed
- Updated `pyproject.toml` package version to `0.5.2`, `especificacao/ESPECIFICACAO_V5_AAA.md` key-expansion description, and red-team/benchmark test suites to reflect the `v0.5.2` mitigations.

---

## [0.5.1] - 2026-11-22

### Added
- **RSD-S v5.1 Hardened Core (`implementacao/rsd_s_v5_hardened.py`, `implementacao/c_core/rsd_s_v5_ct.c`):** 8-round SPN over $\mathbb{F}_{2^{16}}$ with Itoh-Tsujii inversion + affine S-box `A_16`, asymmetric Cauchy MDS column permutation `p(j) = (5j + 1) mod 32` breaking the $M^2 = cI$ involution invariant while preserving branch number $\mathcal{B} = 33$, and AVX2 constant-time C99 vectorization (`CAUCHY_BIT_BASIS`).
- **Bandlimited Dual-Key SIV Layer (`implementacao/bandlimited_dual_key.py`):** Synthetic-IV (SIV) noise derivation binding `e_priv` to `(s, n_sess, S_priv)` to block nonce-reuse $\Delta S_{\text{priv}}$ recovery, plus compact 64-byte unpadded serialization over $\mathbb{Z}_{65537}^{32}$.
- **Cryptanalysis & Audit Campaigns (R3/R4/R5):** Added per-metric surgical audit suites, QROM reduction draft (`especificacao/QROM_REDUCTION_DRAFT_V51.md`), and offensive red-team test suite (`testes/test_r5_m4_red_team_offensive.py`).

---

## [0.4.1] - 2026-10-18

### Added
- **Interactive Cryptanalysis Web Laboratory (`docs/index.html`)**: Browser-based interactive workbench for exploring $\mathbb{F}_{2^{16}}$ inversion (`0x1100B`), $32 \times 32$ Cauchy MDS diffusion, `v1` (128-bit truncation bug) vs `v4` (256-bit full $\mathbb{F}_p$ coverage) bit-flip behavior, Known-Answer Test (KAT) vector verification, and Wide-Trail / SAT / SMT bounds.
- **Developer Quickstart CLI (`ferramentas/rsd_cli.py`)**: Zero-friction command-line interface supporting `kat`, `demo`, `bounds`, and `hash` subcommands with machine-readable `--json` output in under 10 seconds.
- **Python Packaging (`pyproject.toml`, `requirements.txt`)**: Standardized package metadata for `basingse-rsd-s`.
- **GitHub Engineering & CI/CD Automation (`.github/`)**: Multi-Python (`3.10–3.12`) and multi-NumPy (`1.26.x`, `2.x`) CI quality gates, tag-triggered release automation, GitHub Pages deployment, structured YAML issue forms (including Cryptanalysis Finding reports), PR template, and Dependabot configuration.
- **OSS Governance & Commercial Strategy**: Added `LICENSE` (MIT), `TRADEMARK_POLICY.md`, `CITATION.cff`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `docs/strategy/OSS_COMMERCIAL_STRATEGY.md`, and `docs/growth/GITHUB_LAUNCH_PLAYBOOK.md`.

### Fixed
- **NumPy 1.26 / 2.x Cross-Version Compatibility**: Cast Python scalar `int` operands to `np.uint64` during in-place XOR (`^=`) operations on `dtype=np.uint64` arrays in `implementacao/analise_duas_rodadas.py` and `implementacao/busca_branch_bound.py`, resolving `TypeError` on NumPy 1.26 while preserving bit-identical behavior and KAT outputs on NumPy 2.x.

---

## [0.4.0] - 2026-08-09

### Added
- **RSD-S v4 Official Specification & Implementation (`implementacao/rsd_s_v4_final.py`)**:
  - Full 256-bit input fragmentation (16 slices of 16 bits per scalar $x, y \in \mathbb{F}_p$, $p = 2^{255}-19$) into a 32-word (512-bit) internal state, eliminating the silent 127-bit truncation of `v1–v3`.
  - Expanded $32 \times 32$ Cauchy MDS matrix over $\mathbb{F}_{2^{16}}$ with verified branch number 33 (`implementacao/mds_real.py`).
  - Bijective 16-bit inversion S-box over $\mathbb{F}_{2^{16}} / (x^{16} + x^{12} + x^3 + x + 1)$ (`0x1100B`) with proven differential uniformity 4 ($2^{-14}$ max differential probability) and max Walsh magnitude 512 ($2^{-7}$ max linear correlation).
  - Strict input contract validation (`validate_inputs`) rejecting out-of-range field elements, non-32-byte keys, and invalid session nonces.
- **Formal SAT/SMT & Differential Trail Analysis Suite**:
  - Algebraic and Z3 SMT proof of exact S-box DDT uniformity (`ferramentas/prova_ddt_smt.py`).
  - Boolean MDS bit-matrix verification (`implementacao/mds_bitmatrix.py`) and greedy common-subexpression XOR circuit synthesis reducing 130,848 XOR gates to 45,050 gates (`-65.57%`, `implementacao/mds_xor_synthesis.py`).
  - Exact DIMACS CNF encodings for $\mathbb{F}_{2^{16}}$ inversion (`implementacao/gf16_inverse_cnf.py`), first round (`implementacao/rsd_round_cnf.py`), and compact differential queries (`implementacao/rsd_differential_cnf.py`).
  - Multi-round concrete witness propagation (`implementacao/analise_duas_rodadas.py`), branch-and-bound search (`implementacao/busca_branch_bound.py`, best discovered 4-round characteristic weight $2^{-1439}$), and diversified background search (`implementacao/busca_diversificada.py`).
  - Conservative Wide-Trail dynamic programming bounds (`implementacao/analise_wide_trail.py`) establishing $\ge 66, 99, 132, 165$ active S-boxes for $4, 6, 8, 10$ rounds.
  - Known-Answer Test vectors (`testes/vetores_v4.json`) and 29 deterministic unit tests (`testes/test_rsd_s_v4.py`).
  - Historical implementations (`v1`, `v2`, `v3`) and empirical reports in `RELATORIO_FINAL.md` and `resultados/`.
