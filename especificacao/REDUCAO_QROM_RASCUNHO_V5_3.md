# Rascunho Formal de Redução QROM — RSD-S v5.3 e Dupla-Chave SIV

> [!CAUTION]
> **Aviso de status e escopo.** Este é um **rascunho de redução condicional** no Modelo de Oráculo
> Aleatório Quântico (QROM), escrito para **revisão criptográfica externa independente**. Ele
> **não** certifica segurança pós-quântica, **não** prova que a construção "supera Shor" e **não**
> atesta prontidão para produção. Toda conclusão depende das hipóteses não provadas da seção 6.
> Nenhuma revisão externa foi feita até aqui.

Substitui [`REDUCAO_QROM_RASCUNHO_V5_1.md`](../docs/arquivo/REDUCAO_QROM_RASCUNHO_V5_1.md), que fica como registro
histórico da linha v5.1. As seções 3 (modelos de ameaça) e 3.2 (limites genéricos quânticos) não
dependem da versão e foram transportadas sem mudança de conteúdo. O que mudou de fato está marcado
com **[v5.3]** e resumido aqui:

| Ponto | Na v5.1 | **Na v5.3** |
| :--- | :--- | :--- |
| Expansão de subchave | `rk_r = K_r ‖ HMAC(K_r, "EXP\|"‖1)` — os 256 bits iniciais eram `K_r` literal | HMAC em **todos** os blocos (`block_idx = 0, 1`); nenhum material de chave literal |
| Consequência na prova | `rk_r` não era uniforme, e a expansão tinha de ser **absorvida** na hipótese de `SPN₈` | `rk_r` é uniforme sob PRF, e a expansão ganha **jogo híbrido próprio** (`G₂`) |
| Camada linear | Cauchy com colunas permutadas | Cauchy com colunas permutadas **e linhas escaladas** por `αⁱ` (V53-M1) |
| Número de ramificação | 33, **suposto** | 33, **verificado** ([`MDS_E_WIDE_TRAIL_VERIFICADO.md`](../docs/evidencia/MDS_E_WIDE_TRAIL_VERIFICADO.md)) |
| S-boxes ativas | texto dizia 132 em 4 rodadas | **66 em 4 rodadas; 132 em 8** |
| Anti-DFA | rodada final duplicada | dois fluxos A/B por `R1..R`, comparados ao final |
| *Folding* 64 B | `SHA-256` por coordenada, rótulo `FOLD16\|` | **um** fluxo `SHAKE256`, rótulo `FOLD16\|V5.2\|`, seleção por máscara sem desvio |

---

## 1. Conformidade com `RESTRICOES_DE_PROJETO.md`

1. **Sem base nos problemas que Shor ataca.** A `RSD-S v5.3` e o módulo `Dupla-Chave SIV` são
   primitivas simétricas de difusão/compressão chaveada e projeção modular. Não se baseiam em
   fatoração, logaritmo discreto ou periodicidade geométrica circular, logo Shor não se aplica
   diretamente. Como `RESTRICOES_DE_PROJETO.md` alerta, **ausência de representação circular não
   é prova de ausência de subgrupo oculto ou periodicidade interna**.
2. **Entropia de entrada ≈ 510 bits.** As entradas `(x, y)` vivem em `𝔽ₚ × 𝔽ₚ` com
   `p = 2²⁵⁵ − 19`, logo `|𝒟| = p² ≈ 2⁵¹⁰`, abaixo dos `2⁵¹²` do estado. O bit 15 da palavra 15 de
   cada coordenada é sempre 0.
3. **A primitiva é determinística.** Nenhuma função determinística satisfaz IND-CPA se usada
   diretamente para cifrar mensagens repetidas sem *nonce* único. O SIV protege contra vazamento
   diferencial sob reuso acidental de `n_sess` entre entradas **distintas**; não transforma a
   primitiva em cifra IND-CPA para entradas repetidas.

---

## 2. Notação, domínios e arquitetura

### 2.1 Espaços

- Chave mestra: `𝒦 = {0,1}²⁵⁶`.
- Sessões: `𝒩 = {0, …, 2⁶⁴−1}`, codificadas em 8 bytes *big-endian*.
- Entradas: `𝒟 = 𝔽ₚ × 𝔽ₚ`, `p = 2²⁵⁵ − 19`.
- Estado interno: `𝒮 = (𝔽₂¹⁶)³² ≅ {0,1}⁵¹²`, 32 palavras de 16 bits *big-endian*, com
  `𝔽₂¹⁶ ≅ 𝔽₂[z]/(P(z))`, `P` dado por `GF16_POLY = 0x1100B`.
- Saídas: `𝒴₂₅₆ = {0,1}²⁵⁶` e `𝒴₅₁₂ = {0,1}⁵¹²`.
- Dupla-Chave: `ℤ_q³²` com o primo de Fermat `q = 65537 = 2¹⁶ + 1`; saída compacta de 64 bytes.

### 2.2 Escalonamento de chaves **[v5.3]**

A etiqueta de domínio é
`DOM_V5(R, n_sess) = "RSD-S-V5.1|CORE|" ‖ uint8(R) ‖ uint64_be(n_sess)` (25 B = 200 bits).

> **Nota factual.** O prefixo literal continua a ser a cadeia de bytes `"RSD-S-V5.1|CORE|"`, que
> **não** foi incrementada na v5.2 nem na v5.3. É um rótulo de separação de domínio, não uma
> declaração de versão; mudá-lo quebraria todos os vetores congelados sem ganho de segurança. Um
> revisor não deve ler "V5.1" ali como o algoritmo em uso.

**Chaves encadeadas e constantes**, com `s ∈ 𝒦` e `R = 8`:

$$K_0 = \mathrm{HMAC}(s, \mathrm{DOM} \,\|\, \texttt{0x00}), \qquad
K_r = \mathrm{HMAC}(s, K_{r-1} \,\|\, \mathrm{DOM} \,\|\, \mathrm{uint8}(r)),\; r = 1..R$$

$$rc_r = \mathrm{uint16\_be}\big(\mathrm{HMAC}(s, \mathrm{DOM} \,\|\, \texttt{"RC"} \,\|\, \mathrm{uint8}(r))[0{:}2]\big)$$

São **17 chamadas a `HMAC-SHA256(s, ·)` por sessão**: 9 para `K₀..K₈` e 8 para `rc₁..rc₈`. Os três
domínios (`‖0x00`, `‖uint8(r)`, `‖"RC"‖uint8(r)`) são disjuntos.

**Expansão [v5.3] — a mudança que importa para a prova:**

$$rk_r = \mathrm{HMAC}(K_r, \texttt{"EXP|"} \,\|\, \mathrm{uint32\_be}(0)) \;\|\; \mathrm{HMAC}(K_r, \texttt{"EXP|"} \,\|\, \mathrm{uint32\_be}(1)) \in \{0,1\}^{512}$$

Na v5.1 o primeiro bloco era `K_r` literal, e por isso `rk_r` **não era uniforme** em `{0,1}⁵¹²`;
a prova era obrigada a absorver a expansão dentro da hipótese sobre `SPN₈`. Na v5.3 os dois blocos
passam por HMAC, e `rk_r` é indistinguível de uniforme sempre que `K_r` o for. São **2 chamadas a
`HMAC(K_r, ·)` por subchave**, 18 por sessão.

**Observação que vale um termo inteiro da prova:** as entradas dessas 18 chamadas são as constantes
`"EXP|"‖uint32_be(0)` e `"EXP|"‖uint32_be(1)`, que **não dependem de `(x, y)` nem de `n_sess`**.
O adversário não controla nem superpõe essa entrada em regime nenhum. Portanto este passo exige
apenas **Q1-qPRF** de `HMAC`, mesmo em Q2-Superposição-Completa.

### 2.3 A permutação `SPN₈` **[v5.3]**

`fragment_full_v5` injeta `(x,y) ∈ 𝒟` em `X₀ ∈ (𝔽₂¹⁶)³²`. Após o branqueamento `Z₀ = X₀ ⊕ rk₀`,
cada rodada `r = 1..8` aplica:

1. **Camada não linear:** `U_{r,i} = S(Z_{r-1,i}) ⊕ rc_r`, com `S(u) = A₁₆(u⁻¹) ⊕ 0x63A9`, a mesma
   constante `rc_r` nas 32 palavras.
2. **Camada linear [v5.3]:** `V_r = M · U_r` com

   $$M[i][j] = \alpha^i \cdot \big(32 \oplus i \oplus p(j)\big)^{-1}, \qquad \alpha = 2, \quad p(j) = (5j+1) \bmod 32$$

3. **Soma de subchave:** `Z_r = V_r ⊕ rk_r`.

Propriedades agora **verificadas**, não supostas ([`MDS_E_WIDE_TRAIL_VERIFICADO.md`](../docs/evidencia/MDS_E_WIDE_TRAIL_VERIFICADO.md)):
número de ramificação **33**; **66** S-boxes ativas em 4 rodadas e **132** em 8, com padrão de
pesos `1,32,1,32,…`; limites de trilha única `2⁻¹⁸⁴⁸` diferencial e `2⁻⁹²⁴` linear em 8 rodadas.
O grau algébrico da S-box é 15, e `δᵢ = 15` para `i = 1..15` na S-box e na sua inversa
([`GRAU_E_PROPRIEDADE_DE_DIVISAO.md`](../docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md)).

**Anti-DFA [v5.3].** A implementação roda dois fluxos `A` e `B` por `R1..R`, com a mesma entrada e
as mesmas subchaves, e ao final compara: a saída é `state_A` mascarada a zero se `state_A ≠
state_B`. **Na ausência de falhas os dois fluxos coincidem sempre, logo `SPN₈^{AntiDFA} ≡ SPN₈`
como função.** O Anti-DFA dobra o custo e não altera nenhum dos jogos abaixo; ele pertence ao
modelo de falhas, que está fora do QROM. Nenhuma hipótese desta redução fala dele.

### 2.4 Compressão final

Com `raw = serialize_state_v5(S_priv) ∈ {0,1}⁵¹²` e `dom = DOM_V5(R, n_sess)`:

$$F_s^{(256)} = \mathrm{SHA\text{-}256}(\mathrm{dom} \,\|\, \mathrm{raw}), \qquad
F_s^{(512)} = \mathrm{SHAKE256}(\mathrm{dom} \,\|\, \texttt{"|XOF512|"} \,\|\, \mathrm{raw}, 64)$$

### 2.5 `Dupla-Chave SIV` e *folding* de 64 bytes **[v5.3]**

Com `B_{K_j} ∈ ℤ_q^{32×32}` pública, determinística e de posto cheio:

1. `S_priv = SPN₈(x, y; s, n_sess)`, serializada em 64 bytes e lida componente a componente em `ℤ_q³²`.
2. `K_priv = HMAC(s, "RSD-S-V5|DUALKEY|V5.1|SIV|" ‖ uint64_be(n_sess) ‖ S_priv) ∈ {0,1}²⁵⁶`.
3. `e_priv ∈ ℤ_q³²` amostrado do fluxo `SHAKE256("RSD-S-V5|DUALKEY|NOISE|V5.1|" ‖ K_priv)` por
   rejeição uniforme em palavras de 32 bits com limiar `2³² − (2³² mod 65537)`.
4. `Y_pub = (B_{K_j} · S_priv + e_priv) mod 65537`.
5. ***Folding* de 64 B [v5.3].** Um **único** fluxo
   `fold = SHAKE256("RSD-S-V5|DUALKEY|FOLD16|V5.2|" ‖ uint64_be(n_sess) ‖ S_priv, 64)`, lido como
   32 palavras `fold_i` de 16 bits, e a seleção **sem desvio**, por máscara aritmética:

   $$W_i = \begin{cases} Y_{\mathrm{pub}}[i], & Y_{\mathrm{pub}}[i] \le 65535 \\ fold_i, & Y_{\mathrm{pub}}[i] = 65536 \end{cases}$$

   Na v5.1 era uma chamada a `SHA-256` **por coordenada**, com a coordenada `i` no rótulo, e com
   desvio condicional. A v5.3 deriva as 32 palavras de uma vez e seleciona por máscara, o que
   fecha o `RT-F2-04`. Para a prova, a diferença é que o objeto idealizado em `H₄` passa a ser um
   **fluxo de 512 bits**, não 32 saídas independentes — e a seção 5.2 trata disso.

---

## 3. Modelos de ameaça: Q1 e Q2

No QROM (Boneh et al., 2011) o adversário tem acesso em superposição às funções públicas de hash
modeladas como oráculos aleatórios quânticos, `|u,v⟩ → |u, v ⊕ H(u)⟩`, com até `q_H` consultas.
Para o oráculo **chaveado** distinguem-se:

- **Q1 — acesso clássico.** `q_C` consultas clássicas a `F_s`, sobre no máximo `q_S ≤ q_C` sessões
  distintas. É o modelo realista para sistemas implantados.
- **Q2-Sessão-Clássica (principal).** `n_sess` é parâmetro público clássico por sessão;
  superposição apenas sobre `(x,y) ∈ 𝒟`.
- **Q2-Superposição-Completa.** `(x, y, n_sess)` consultados conjuntamente em superposição. Como
  uma única chamada pode superpor até `2⁶⁴` sessões, `q_S ≤ q_Q` deixa de valer. É o modelo
  conservador extremo.

As definições de `qPRF`, `qMAC` (Boneh–Zhandry PO-EUF) e `qIND-CPA`, e a tabela de limites
genéricos quânticos (Grover, BHT/CNS), não dependem da versão e estão em
[`REDUCAO_QROM_RASCUNHO_V5_1.md`](../docs/arquivo/REDUCAO_QROM_RASCUNHO_V5_1.md), seções 3.1 e 3.2. Resumo dos
limites genéricos: busca de chave `Ω(2¹²⁸)`; colisão de saída `O(2⁸⁵·³)` em 256 bits e `O(2¹⁷⁰·⁷)`
em 512 bits; colisão de estado interno `O(2¹⁷⁰·⁷)`.

---

## 4. Teorema 1: redução qPRF de `RSD-S v5.3`

### 4.1 Ferramental

- **Switching Lemma.** Clássico em Q1: `≤ q_C(q_C−1)/2⁵¹³`. Quântico (Zhandry 2015) e Indexado
  (para famílias com *tweak* `n_sess` consultado em superposição): `O(q_Q³ / 2⁵¹²)`.
- **Compressed Oracle (Zhandry 2019).** Em vez de um conjunto secreto estático sobre
  `𝒟 × 𝒩` — que tornaria `P_guess` em O2H igual a `Ω(1)` —, modelam-se bancos comprimidos
  purificados `D_{R₁}` e `D_H`, com `|D_{R₁}| ≤ q` e `|D_H| ≤ q_H`. Cada entrada ativa em `D_{R₁}`
  tem imagem uniforme e nunca revelada, e a amplitude de interseção escala como
  `O(q_H √(q / 2^m))`.

### 4.2 Enunciado **[v5.3]**

**Teorema 1.** *Modelando `H ∈ {SHA-256, SHAKE256}` como QRO, para todo adversário quântico `𝒜` de
tempo `t` com `q_H` consultas a `H` e `q_C` clássicas (Q1) ou `q_Q` em superposição (Q2) a `F_s`:*

1. **Q1:**
   $$\mathbf{Adv}^{\mathrm{Q1\text{-}qPRF}}_{\text{RSD-S v5.3}} \le
   \mathbf{Adv}^{\mathrm{Q1\text{-}qPRF}}_{\mathrm{HMAC}}(17 q_S, t_1)
   + 9 q_S \cdot \mathbf{Adv}^{\mathrm{Q1\text{-}qPRF}}_{\mathrm{HMAC}}(2, t_1')
   + q_S \cdot \mathbf{Adv}^{\mathrm{Q1\text{-}qPRP}}_{\mathrm{SPN}_8}(q_C, t_2)
   + \frac{q_C(q_C-1)}{2^{513}} + O\!\left(q_H \sqrt{\frac{q_C}{2^{512}}}\right)$$

2. **Q2-Sessão-Clássica:**
   $$\le \mathbf{Adv}^{\mathrm{Q1\text{-}qPRF}}_{\mathrm{HMAC}}(17 q_S, t_1)
   + 9 q_S \cdot \mathbf{Adv}^{\mathrm{Q1\text{-}qPRF}}_{\mathrm{HMAC}}(2, t_1')
   + q_S \cdot \mathbf{Adv}^{\mathrm{Q2\text{-}qPRP}}_{\mathrm{SPN}_8}(q_Q, t_2)
   + O\!\left(\frac{q_Q^3}{2^{512}}\right) + O\!\left(q_H \sqrt{\frac{q_Q}{2^{512}}}\right)$$

3. **Q2-Superposição-Completa:**
   $$\le \mathbf{Adv}^{\mathrm{Q2\text{-}qPRF}}_{\mathrm{HMAC}}(17 q_Q, t_1)
   + 9 \cdot \mathbf{Adv}^{\mathrm{Q1\text{-}qPRF}}_{\mathrm{HMAC}}(2, t_1')
   + \mathbf{Adv}^{\mathrm{Q2\text{-}tqPRP}}_{\mathrm{SPN}_8}(q_Q, t_2)
   + O\!\left(\frac{q_Q^3}{2^{512}}\right) + O\!\left(q_H \sqrt{\frac{q_Q}{2^{512}}}\right)$$

*Onde `Adv_{SPN₈}^{qPRP}` refere-se agora à permutação `SPN₈` com **subchaves de rodada uniformes e
independentes** `(rk₀, …, rk₈)` e constantes `(rc₁, …, rc₈)` uniformes — e **não mais** incluindo a
expansão determinística, que ganhou passo próprio. `t₁, t₁', t₂ ≈ t + poly(q_H, q)`.*

> **O que a v5.3 compra aqui.** Na v5.1 o segundo termo não existia e a expansão ficava dentro da
> hipótese estrutural; a hipótese era "`SPN₈` com subchaves derivadas de `K_r` por uma expansão
> fixa, cujos 256 primeiros bits são o próprio `K_r`". Agora a hipótese é sobre `SPN₈` com
> **subchaves uniformes independentes**, que é exatamente o modelo em que o limite de wide-trail
> de 132 S-boxes ativas é enunciado. A hipótese estrutural e o limite que a sustenta passaram a
> falar do mesmo objeto. Isso não é ganho de segurança demonstrado; é a eliminação de uma folga
> entre o que se prova e o que se supõe.

### 4.3 Sequência de jogos `G₀ → G₅` **[v5.3]**

- **`G₀` (real).** `𝒜` interage com o QRO `H` e com `F_s` real, `s ← {0,1}²⁵⁶`, `R = 8`.

- **`G₁` (chaves encadeadas e constantes).** Substituem-se as 17 saídas por sessão derivadas
  diretamente de `s` — `(K₀,…,K₈)` e `(rc₁,…,rc₈)` — por cadeias uniformes independentes. Os três
  domínios são disjuntos.
  - Q1 e Q2-Sessão-Clássica (`n_sess` clássico, `q_K ≤ 17 q_S` chamadas clássicas):
    `|Pr[G₀] − Pr[G₁]| ≤ Adv^{Q1-qPRF}_HMAC(17 q_S, t₁)`.
  - Q2-Superposição-Completa (`n_sess` em superposição):
    `|Pr[G₀] − Pr[G₁]| ≤ Adv^{Q2-qPRF}_HMAC(17 q_Q, t₁)`.

- **`G₂` (expansão de subchave) — passo novo da v5.3.** Com `K₀,…,K₈` já uniformes e independentes
  em `G₁`, substitui-se cada `rk_r = HMAC(K_r, "EXP|"‖0) ‖ HMAC(K_r, "EXP|"‖1)` por uma cadeia
  uniforme de 512 bits. Híbrido sobre as 9 chaves, 2 consultas cada:

  $$|\Pr[G_1] - \Pr[G_2]| \le 9 q_S \cdot \mathbf{Adv}^{\mathrm{Q1\text{-}qPRF}}_{\mathrm{HMAC}}(2, t_1')$$

  **Em todos os três regimes basta Q1-qPRF**, pela razão da seção 2.2: as entradas são duas
  constantes fixas, fora do controle e da superposição do adversário. Em Q2-Superposição-Completa
  o fator `q_S` cai (há uma família de chaves por sessão, mas a expansão é a mesma função fixa),
  e o termo é `9 · Adv^{Q1-qPRF}_HMAC(2, t₁')`.

  *Este jogo não existe na v5.1 e não poderia existir: lá `rk_r` tinha `K_r` nos primeiros 256
  bits e nunca seria uniforme.*

- **`G₃` (`SPN₈` → permutação aleatória).** Substitui-se `SPN₈(·; rk, rc)`, agora com subchaves
  uniformes, por `Π_{n_sess} ← Perm({0,1}⁵¹²)`, mantendo a injeção determinística
  `frag: 𝒟 ↪ {0,1}⁵¹²`.
  - Q1 e Q2-Sessão-Clássica: `≤ q_S · Adv^{qPRP}_{SPN₈}(q, t₂)`.
  - Q2-Superposição-Completa: `≤ Adv^{Q2-tqPRP}_{SPN₈}(q_Q, t₂)`.

- **`G₄` (Switching Lemma).** `Π_{n_sess} ∘ frag → R_{n_sess}: 𝒟 → {0,1}⁵¹²` aleatória secreta.
  Q1: `≤ q_C(q_C−1)/2⁵¹³`. Q2 (ambos): `O(q_Q³/2⁵¹²)`.

- **`G₅` (desacoplamento do QRO).** Em `G₄` o oráculo chaveado responde
  `H(tag(n_sess) ‖ R_{n_sess}(x,y))`. No jogo ideal substitui-se por `ℛ(x,y,n_sess) ← 𝒴`
  independente. Pelo Compressed Oracle, a distinção só ocorre se `𝒜` criar amplitude de
  interseção entre entradas em `D_H` e valores ativos em `D_{R₁}`; como cada valor tem 512 bits
  uniformes ocultos por `H`:

  $$|\Pr[G_4] - \Pr[G_5]| \le O\!\left(q_H \sqrt{q / 2^{512}}\right)$$

Somando por desigualdade triangular obtêm-se os três limites do Teorema 1. `∎`

---

## 5. Teorema 2: redução qPRF de `Dupla-Chave SIV`

### 5.1 Enunciado **[v5.3]**

**Teorema 2.** *Modelando `SHAKE256` e `SHA-256` como QROs independentes (separação por
`NOISE|V5.1|`, `FOLD16|V5.2|`, `XOF512|` e `SIV|`), para todo `𝒜` com `q_H` consultas ao QRO e `q`
ao oráculo `Dupla-Chave SIV`, **mesmo sob reuso arbitrário de `n_sess`**, os limites do Teorema 1
valem com os acréscimos:*

- `+ Adv^{qPRF}_HMAC(q, ·)` pela derivação SIV — **Q1-qPRF em Q1; Q2-qPRF em ambos os regimes Q2**,
  porque a entrada da chamada SIV contém `S_priv`, que depende de `(x,y)` e portanto fica em
  superposição;
- `+ q_C(q_C−1)/2⁵¹³` em Q1, ou `O(q_Q³/2⁵¹²)` em Q2, pela colisão de `R₁` na entrada do SIV
  (somado ao termo do Switching Lemma, totaliza `q_C(q_C−1)/2⁵¹²` em Q1);
- `+ O(q_H √(q / 2²⁵⁶))` pelo Compressed Oracle sobre `SHAKE256` com `K_priv` de 256 bits;
- `+ O(q_H √(q / 2⁵¹²))` pelo Compressed Oracle sobre o fluxo de *folding*, cuja entrada secreta é
  `S_priv` de 512 bits.

*A rejeição é exata (`ε_rej = 0`; falha de buffer `< 2⁻¹⁰⁰⁰`) e a saída de 64 bytes tem `TVD = 0`
da uniforme em `{0,1}⁵¹²`.*

> **O termo que domina.** `O(q_H √(q/2²⁵⁶))` do `K_priv` de 256 bits é maior que
> `O(q_H √(q/2⁵¹²))`. Ele é compatível com o alvo de 128 bits pós-quânticos, mas é o gargalo do
> Teorema 2, e continua sendo a pergunta 3 da seção 7.

### 5.2 Sequência de jogos `H₀ → H₄` **[v5.3]**

- **`H₀` (real).** Execução real no modo `dual_key_stochastic_hardened`.

- **`H₁` (todas as chamadas `HMAC(s, ·)`).** Num único passo, substituem-se as 17 chamadas do
  escalonamento (`RSD-S-V5.1|CORE|`) **e** a derivação SIV (`RSD-S-V5|DUALKEY|V5.1|SIV|`) por
  funções aleatórias independentes — os prefixos são estritamente disjuntos. Em seguida, pelo
  jogo `G₂` do Teorema 1, as subchaves `rk_r` também passam a uniformes, ao custo de
  `9 q_S · Adv^{Q1-qPRF}_HMAC(2, ·)`. Custo da parte `HMAC(s,·)`: até `17 q_S + q_C` chamadas em
  Q1; `17 q_S` clássicas mais `q_Q` em superposição em Q2-Sessão-Clássica; até `18 q_Q` em
  Q2-Superposição-Completa.

- **`H₂` (`SPN₈ → Π → R₁`).** Aplicam-se `G₃` e `G₄`, obtendo `R₁(x,y,n_sess) ∈ {0,1}⁵¹²`
  aleatória secreta.

- **`H₃` (desacoplamento de `K_priv`).** Substitui-se `K_priv = K_priv^rand(n_sess, R₁(x,y,n_sess))`
  por `K_priv^*(x,y,n_sess) ← {0,1}²⁵⁶` independente. Os jogos são idênticos a menos de colisão em
  `R₁`, donde o termo de colisão explícito acima.

- **`H₄` (Compressed Oracle, OTP aditivo e `TVD = 0`).**
  1. **`SHAKE256` sobre `K_priv^*`.** Vantagem de interseção `O(q_H √(q/2²⁵⁶))`; `e_priv` torna-se
     uniforme em `ℤ_q³²`.
  2. **Rejeição exata e máscara descartável.** O limiar `2³² − (2³² mod 65537)` produz variáveis
     perfeitamente uniformes em `ℤ_q` (`ε_rej = 0`). Com `u ← ℤ_q³²` uniforme e independente,
     `Y_pub = (B_{K_j} R₁ + u) mod q` é **informacionalmente uniforme** mesmo com `B_{K_j}` pública
     e invertível — adição de máscara descartável no grupo aditivo. Isso elimina o vazamento
     diferencial `Y_pub' − Y_pub = B_{K_j}(S_priv' − S_priv)` sob reuso de `n_sess` entre entradas
     distintas.
  3. ***Folding* [v5.3] — o passo que mudou.** Na v5.1 havia 32 chamadas independentes a `SHA-256`,
     uma por coordenada, e cada `W_i` era idealizada isoladamente. Na v5.3 há **um** fluxo
     `SHAKE256` de 512 bits, com entrada secreta `S_priv = R₁`. Pelo Compressed Oracle sobre
     `R₁ ∈ {0,1}⁵¹²` (custo `O(q_H √(q/2⁵¹²))`), o fluxo inteiro é substituído por 32 palavras
     uniformes independentes `U₀,…,U₃₁ ← {0,…,65535}`. **A idealização é conjunta, e não por
     coordenada — e isso é o que a prova precisa**, porque as 32 palavras saem de uma única
     invocação. Com a máscara de seleção dependendo apenas de `Y_pub`, já uniforme e independente
     de `u` após o passo 2, as duas fontes são independentes no jogo ideal, e a Lei da
     Probabilidade Total dá, para cada `i` e cada `w ∈ {0,…,65535}`:

     $$\Pr[W_i = w] = \frac{1}{65537} + \frac{1}{65537}\cdot\frac{1}{65536} = \frac{1}{65536}$$

     Logo `TVD = 0` e `Y_pub,64B` é indistinguível de uniforme em `{0,1}⁵¹²`. `∎`

> **Ganho colateral da v5.3.** A seleção por máscara aritmética substituiu o desvio
> `if iv < 65536`, fechando o `RT-F2-04`. A limitação de *constant-time* que a v5.1 registrava na
> seção 6 como "fora do modelo QROM" deixou de existir na camada Python.

---

## 6. Hipóteses explícitas e não provadas

| Categoria | Item | Status | Detalhe |
| :--- | :--- | :--- | :--- |
| **Reduzido (condicional)** | Composição `SPN₈ → H` no QROM, nos três regimes | Provado condicionalmente | Switching Lemma clássico/quântico/indexado e Compressed Oracle, sob qPRP/tqPRP de `SPN₈`. |
| **Reduzido (condicional)** | **[v5.3]** Expansão `rk_r` uniforme sob PRF | Provado condicionalmente | Jogo `G₂`, novo. Só precisa de **Q1**-qPRF, em todos os regimes, porque a entrada é constante. |
| **Reduzido (condicional)** | Máscara aditiva SIV em `ℤ_q³²` | Provado condicionalmente | Uniformidade informacional de `Y_pub`, inclusive sob reuso de `n_sess` entre entradas distintas. |
| **Reduzido (condicional)** | **[v5.3]** `TVD = 0` do *folding* de fluxo único | Provado condicionalmente | Idealização **conjunta** das 32 palavras; Lei da Probabilidade Total. |
| **Reduzido (condicional)** | `qPRF ⇒ qMAC` (Q1 e Q2 PO-EUF) | Provado condicionalmente | Boneh–Zhandry (2013). |
| **Assumido** | **qPRP de `SPN₈`** (8 rodadas) com **subchaves uniformes independentes**, e **Q2-tqPRP** em Q2-Superposição-Completa | **Hipótese estrutural** | É a hipótese central. **[v5.3]** Já não inclui a expansão. Ver a ressalva abaixo. |
| **Assumido** | Q1-qPRF de `HMAC-SHA256`; Q2-qPRF em Q2-Superposição-Completa e na chamada SIV | Hipótese padrão | — |
| **Assumido** | Indiferenciabilidade QRO de `SHA-256` e `SHAKE256` | Idealização QROM | Separação por prefixos de domínio disjuntos. |
| **Assumido** | Ausência de subgrupo oculto ou periodicidade em `SPN₈` ou `B_{K_j}` | Não provado | Sem prova de impossibilidade contra Simon/Kuperberg além dos limites empíricos e da hipótese qPRP. |
| **Fora do modelo** | Canais laterais | Limitação | O QROM de caixa-preta não captura *timing* nem cache. **[v5.3]** O desvio do *folding* foi removido (`RT-F2-04`); os registradores vetoriais passaram a ser zerados (`RT-F2-06`, metade); a pegada de 32 KiB da MDS está medida e é independente do segredo. |

> **Ressalva que um revisor deve ver antes de tudo.** A hipótese qPRP de `SPN₈` é de **chave
> secreta**. Em **chave conhecida** ela é falsa no sentido fraco usual destas construções: existe
> uma partição de soma zero para as 8 rodadas completas, em dois conjuntos de `2⁵¹¹` estados,
> dividida 4 + 4, decorrente do limite de grau de Boura–Canteaut–De Cannière com `γ = 15` medido
> ([`GRAU_E_PROPRIEDADE_DE_DIVISAO.md`](../docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md)).
> Isso **não** contradiz o Teorema 1, que é inteiramente de chave secreta, e distinguidores dessa
> família existem para Keccak-f e para o AES em chave conhecida. Mas o alcance é exatamente 8, e a
> cifra tem exatamente 8 rodadas: por essa métrica a margem é zero, e o revisor deve saber disso.
> No modelo de chave secreta, o mesmo limite dá distinguidor só até 4 rodadas.

---

## 7. Perguntas para revisores externos

1. **qPRP / Q2-tqPRP de `SPN₈`.** A S-box `A₁₆(u⁻¹) ⊕ 0x63A9` sobre `𝔽₂¹⁶` com a MDS `32×32` de
   número de ramificação 33, em 8 rodadas com subchaves uniformes, tem estrutura diferencial,
   integral, de chave relacionada ou polinomial de grau baixo explorável em superposição?
2. **[v5.3] A partição de soma zero de chave conhecida em 8 rodadas** é motivo suficiente para
   recomendar 9 ou 10 rodadas, ou a distância entre chave conhecida e chave secreta torna a
   questão acadêmica para o uso pretendido?
3. **Entropia de `K_priv`.** O termo `O(q_H √(q/2²⁵⁶))` domina o Teorema 2. É aceitável para o alvo
   de 128 bits pós-quânticos, ou convém expandir `K_priv` para 512 bits?
4. **[v5.3] Idealização conjunta do fluxo de *folding*.** A substituição do fluxo `SHAKE256` de 512
   bits por 32 palavras uniformes independentes, em `H₄.3`, está corretamente justificada pelo
   Compressed Oracle sobre a entrada secreta `S_priv`, ou exige um passo intermediário explícito?
5. **Reuso de `n_sess` com a mesma entrada.** A distinção entre proteção SIV sob reuso de `n_sess`
   com entradas **distintas** e a exigência de *nonce* único para IND-CPA está sem ambiguidade?
6. **Independência de `B_{K_j}`.** Conhecer `B_{K_j}`, pública e determinística, ajuda a distinguir
   `Y_pub` depois da adição de `u` uniforme?
7. **[v5.3] O rótulo de domínio literal `"RSD-S-V5.1|CORE|"`**, mantido por compatibilidade de
   vetores, cria algum risco de confusão de domínio entre versões da primitiva que compartilhem a
   mesma chave mestra `s`?
