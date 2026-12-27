# Correção da v5.3: a estrutura da camada linear

A v5.2 deixou abertos os 4 achados de severidade **Baixa** da revisão ofensiva interna. Um deles, o `RT-F1-03`, registrava duas simetrias: a constante de rodada era a mesma nas 32 palavras, e as 32 linhas da matriz MDS tinham a mesma soma (`0x1731`). A remediação prescrita era "variar `rc(r)` por índice de palavra".

A v5.3 fecha o `RT-F1-03` com **uma** correção, a V53-M1, na matriz. A análise da **matriz** foi além do que o registro dizia (seção 1). Para a **constante**, o registro estava certo e completo: ela não quebrava a simetria, e só a subchave o fazia.

**A segunda correção planejada, a V53-M2 (constante de rodada por palavra), foi implementada, medida e retirada antes da publicação.** A remediação prescrita no achado era variar a constante por índice de palavra. A medição mostrou que a V53-M1 sozinha já resolve tudo o que foi medido, que a V53-M2 sozinha não remove nada que um ataque use, e que ela respondia por quase todo o custo de tempo. A seção 2 traz as seis combinações medidas e a decisão. Uma primeira versão deste documento dizia que as duas eram necessárias; isso estava **errado**.

Reproduza:

```bash
python3 ferramentas/verificacao_correcoes_v53/reproduzir.py
```

```bash
python3 ferramentas/verificacao_correcoes_v53/auditoria_afirmacoes.py
```

```bash
python3 ferramentas/verificacao_correcoes_v53/simetrias_e_chaves_fracas.py
```

O primeiro roteiro reconstrói a matriz da v5.2 a partir das fórmulas publicadas e compara as duas versões, em menos de um minuto. O segundo carrega a v5.2 do ramo `main` e recalcula **cada** afirmação deste documento, em cerca de 2 minutos. Resultados: [`correcoes_estruturais.json`](../../resultados/v5_3/correcoes_estruturais.json) e [`auditoria_afirmacoes.json`](../../resultados/v5_3/auditoria_afirmacoes.json).

## Resumo

| Propriedade | v5.2 | **v5.3** |
|---|---|---|
| Somas de linha distintas na MDS (de 32) | 1 (todas `0x1731`) | **32** |
| `(1, …, 1)` é autovetor da MDS | sim | **não** |
| Coeficientes não nulos do polinômio característico (de 33) | 2 (`x³² + 0xb54c`) | **33** |
| Autovalores em GF(2¹⁶) | 1 (`0x1731`, autoespaço de dimensão 1) | 2 (`0xd067` e `0xf616`, dimensão 1 cada) |
| Potências `Mᵏ` escalares até `k = 256` | `k = 32, 64, …, 256` | **nenhuma** |
| Contribuição da constante equivale a um deslocamento **uniforme** da subchave | sim (216 de 216 rodadas) | **não** (0 de 216) |
| Subespaço diagonal `V = {(v, …, v)}` preservado pela rodada sem chave | sim | **não** |
| Permutações de palavras que comutam com a MDS (busca exata) | 1: `σ(i) = i ⊕ 16` | **nenhuma** |
| Auto-similaridade de 8 rodadas com subchaves relacionadas, `E_{σK}(σx) = σ·E_K(x)` | 40 de 40 | não se aplica (não há `σ`) |
| Subespaço de 256 bits `Fix(σ)` invariante por 8 rodadas, com subchaves fracas | 40 de 40 | não se aplica |
| Diagonal invariante por 8 rodadas, com subchaves fracas | 40 de 40 | **0 de 40** |
| Menores MDS não nulos (`1×1` e `2×2`) | 1 024 e 246 016 | 1 024 e 246 016 |
| Número de ramificação | 33 | 33 |

## 1. O que estava errado

### A matriz tinha um autovetor trivial

Na v5.0, a matriz de Cauchy era simétrica e satisfazia `M² = 0x5e26·I`. A v5.1 corrigiu isso permutando as colunas com `p(j) = (5j + 1) mod 32`, e `M²` deixou de ser escalar.

A permutação de colunas, porém, **não altera a soma de cada linha**: só troca a ordem das parcelas. As 32 somas de linha valiam `0x1731` antes e depois da permutação, e portanto

```
M · (1, 1, …, 1) = 0x1731 · (1, 1, …, 1)
```

`(1, …, 1)` era **autovetor**, com autovalor `λ = 0x1731`. O registro do `RT-F1-03` já apontava a soma de linha constante. O que a análise acrescentou foi o resto da estrutura:

- o polinômio característico é `x³² + 0xb54c`, com **2** coeficientes não nulos de 33; como `0x1731³² = 0xb54c`, ele fatora como `(x + 0x1731)³²`;
- há **um único** autovalor em GF(2¹⁶), com autoespaço de dimensão 1;
- `M + λI` é nilpotente de índice exatamente 32;
- e `M³² = 0xb54c·I`.

A v5.1 não removeu a potência escalar: **empurrou-a de `k = 2` para `k = 32`**. Nenhuma permutação de colunas poderia removê-la, porque a causa está nas somas de linha.

### A constante não quebrava a simetria

Em **qualquer** SPN desta forma (S-box, constante, camada linear, subchave), a contribuição da constante depois da camada linear pode ser somada à subchave:

```
M · (S(x) ⊕ c) ⊕ rk  =  M · S(x) ⊕ (rk ⊕ M·c)
```

Isso vale na v5.2, na v5.3 e no AES, e foi conferido no núcleo de referência das duas versões. Com a constante retirada e `M·c` somado à subchave, a saída é idêntica em **20 de 20** casos de 8 rodadas e **8 de 8** em 1, 2 e 4 rodadas, **nas duas versões**. Ser absorvível pela subchave **não** é um defeito da v5.2; é uma propriedade de toda constante de rodada nessa forma.

O defeito da v5.2 estava na **forma** do deslocamento. Com a mesma `rc_r` nas 32 palavras e `(1, …, 1)` autovetor, `M·c = 0x1731·rc_r·(1, …, 1)` é **uniforme**: soma o mesmo valor às 32 palavras e fica dentro do subespaço diagonal. Isso valeu em 216 de 216 constantes de rodada sorteadas. A constante, portanto, não quebrava a simetria diagonal, como o `RT-F1-03` registrava.

### O subespaço diagonal sobrevivia à rodada

Com a S-box agindo palavra a palavra, uma constante uniforme e uma matriz que leva `(v, …, v)` em `(λv, …, λv)`, o subespaço `V = {(v, …, v)}` era preservado pela rodada sem chave. **Só a subchave o quebrava.** Uma subchave dentro de `V` produziria uma classe de chaves fracas, mas a probabilidade é de 2⁻⁴⁹⁶ por subchave (31 palavras iguais à primeira), e nenhuma das 16 000 subchaves sorteadas (2 000 chaves × 8 rodadas) caiu em `V`. Isto não é um ataque. É o tipo de estrutura que serve de ponto de partida para ataques de subespaço invariante.

### A matriz tinha uma simetria de permutação de palavras

Este ponto **não constava** do `RT-F1-03` nem de nenhum documento anterior com as suas consequências. A busca exata por permutações de palavras `σ` com `M[σ(i)][σ(j)] = M[i][j]` encontra, na v5.2, exatamente uma: `σ(i) = i ⊕ 16`, que troca as duas metades do estado. A causa é aritmética: a permutação de colunas `p(j) = 5j + 1 mod 32` satisfaz `p(j ⊕ 16) = p(j) ⊕ 16`, e a matriz de Cauchy base comuta com toda translação diádica.

A S-box age palavra a palavra e comuta com qualquer permutação de palavras; com a matriz comutando com `σ`, a rodada inteira comuta. Medido no núcleo de referência da v5.2, com 8 rodadas e subchaves de rodada sorteadas ([`simetrias_e_chaves_fracas.json`](../../resultados/v5_3/simetrias_e_chaves_fracas.json)):

- **auto-similaridade com subchaves relacionadas:** `E_{σK}(σx) = σ·E_K(x)` em 40 de 40 casos;
- **subespaço invariante de 256 bits:** `Fix(σ) = {x : x = σx}` (metade esquerda igual à direita) continua invariante depois de 8 rodadas quando as subchaves estão em `Fix(σ)`, em 40 de 40 casos. É um subespaço muito maior que a diagonal de 16 bits.

**Isto não é explorável com a agenda real.** Uma subchave derivada por HMAC cai em `Fix(σ)` com probabilidade 2⁻²⁵⁶, e as 9 juntas com 2⁻²³⁰⁴. Pares de chaves mestras cujas subchaves sejam relacionadas por `σ` exigiriam controlar saídas do HMAC. O efeito existe no modelo de **subchaves independentes**, que é o modelo em que argumentos como o *wide-trail* e a hipótese de qPRP do rascunho QROM costumam ser formulados, e para quem reutilizar o SPN com outra agenda de chaves.

**Correção de um relatório anterior.** O relatório R3 da v5.1 ([`r3_metric3_mds_algebra_20261122.md`](../../resultados/v5_sandbox/r3_metric3_mds_algebra_20261122.md), §4.1) viu a translação `a = 16` comutar "sem chave", mas concluiu "0/31 com chave" e "atalhos de reflexão eliminados". Ele testou só com as subchaves reais, que nunca são simétricas. Com subchaves relacionadas ou fracas, a simetria sobrevive às 8 rodadas. Aquela conclusão estava **exagerada**.

## 2. As correções

### V53-M1 — escala de linhas da MDS

```
(M_v5.3)ᵢⱼ = αⁱ · (i ⊕ (32 + p(j)))⁻¹,   α = 2,   p(j) = (5j + 1) mod 32
```

Cada linha `i` é multiplicada por `αⁱ`, as 32 primeiras potências do gerador de GF(2¹⁶)*, todas distintas e não nulas.

**Por que preserva MDS (prova).** Escalar a linha `i` por `dᵢ ≠ 0` multiplica todo menor `k × k` pelo produto dos `dᵢ` das linhas escolhidas. Como todos os `dᵢ` são não nulos, um menor é não nulo em `D·M` se e só se é não nulo em `M`. A matriz de Cauchy é MDS por teorema, e a permutação de colunas também preserva menores; logo `D·M` é MDS, com número de ramificação 33. A medição confirma: 1 024 de 1 024 menores `1×1` e 246 016 de 246 016 menores `2×2` não nulos, e o mínimo de S-boxes ativas segue 66, 99 e 132 em 4, 6 e 8 rodadas.

**O que continua estruturado.** `M_v5.3` é uma matriz de Cauchy escalada, não uma matriz aleatória: sua inversa é a transposta com escala diagonal de colunas, `M⁻¹ = Mᵀ·D'` (na v5.2, `M⁻¹` era múltiplo escalar de `Mᵀ`). Não se conhece ataque que use isso, mas é estrutura, e fica declarada.

### V53-M2 — constante de rodada dependente da palavra (avaliada e retirada)

```
rc_{r,i} = αⁱ · rc_r ⊕ i,   i = 0, …, 31
```

Era a remediação prescrita no `RT-F1-03`. O termo `⊕ i` mantinha as 32 palavras distintas no caso de fronteira `rc_r = 0`. No núcleo C99, `rc_r` é secreta, então o produto usava `gf16_mul_ct`. Foi implementada nas três implementações (Python, C99 e JavaScript), medida, e **não faz parte da v5.3**: a constante continua sendo a mesma `rc_r` nas 32 palavras, como na v5.2.

### O que cada correção resolve

As seis combinações de matriz e constante foram medidas:

| Matriz | Constante | `V` preservado | Deslocamento uniforme | Autovalores em GF(2¹⁶) | `Mᵏ` escalar até 256 |
|---|---|---|---|---|---|
| v5.2 | uniforme (v5.2) | **sim** | **sim** | 1 | `k = 32, 64, …` |
| v5.2 | `rc ⊕ i` | não | não | 1 | `k = 32, 64, …` |
| v5.2 | `αⁱ·rc ⊕ i` (só V53-M2, retirada) | não | não | 1 | `k = 32, 64, …` |
| v5.3 | uniforme (**v5.3**, só V53-M1) | não | não | 2 | nenhuma |
| v5.3 | `rc ⊕ i` | não | não | 2 | nenhuma |
| v5.3 | `αⁱ·rc ⊕ i` (V53-M1 + V53-M2, retirada) | não | não | 2 | nenhuma |

**V53-M1 sozinha já resolve tudo o que foi medido.** Com a matriz escalada, até uma constante uniforme deixa de produzir deslocamento uniforme, porque `M·(rc, …, rc) = 0x1731·rc·(α⁰, …, α³¹)`, e a matriz deixa de ter qualquer permutação de palavras que comute com ela.

**V53-M2 sozinha não remove nada que um ataque use.** Ela muda a rodada **sem chave**, mas, como toda constante pode ser absorvida pela subchave, os ataques com chaves só mudam de forma. Medido no núcleo de 8 rodadas com a matriz da v5.2 e a constante por palavra: a auto-similaridade continua valendo em 40 de 40 casos, com a relação de subchaves ajustada `k'_r = σ(M·c_r ⊕ k_r) ⊕ M·c_r`, e tanto `Fix(σ)` quanto a diagonal continuam invariantes em 40 de 40, com a classe de chaves fracas deslocada para `Fix(σ) ⊕ M·c_r` e `V ⊕ M·c_r`. Uma versão anterior deste documento dizia que V53-M2 sozinha "quebra a simetria da constante"; é verdade só para a rodada sem chave, e isso não protege de nada.

V53-M2 é, portanto, **redundante**: todo o benefício medido vem de V53-M1. Além disso, é ela que respondia por quase todo o custo: medido por ablação, só V53-M1 custa +0,2 % e as duas juntas +1,4 % em 8R ([`custo_ablacao_m1_m2.txt`](../../resultados/v5_3/custo_ablacao_m1_m2.txt)). **Decisão: retirada.** Os argumentos a favor de mantê-la eram ser a remediação prescrita no achado e servir de defesa em profundidade; contra, não remover nada que um ataque use e custar tempo em todas as chamadas. Depois da retirada, o custo da v5.3 sobre a v5.2, medido de novo, é +0,1 % em 8R (seção 3).

## 3. Houve melhora ou degradação?

A bateria de qualidade foi executada **nas duas versões pela mesma ferramenta**, com as mesmas sementes, e portanto com os mesmos pares, diferenças e máscaras. A v5.2 é a do ramo `main`. Antes de qualquer número, o motor de medição é conferido bit a bit contra a referência de cada versão: 30 de 30 casos nas duas, em 1, 2, 3, 4 e 8 rodadas. Dados: [`bateria_qualidade_v52.json`](../../resultados/v5_3/bateria_qualidade_v52.json) e [`bateria_qualidade_v53.json`](../../resultados/v5_3/bateria_qualidade_v53.json).

| Família | v5.2 | v5.3 | Leitura |
|---|---|---|---|
| Diferencial-linear (262 144 pares por rodada, limiar de 4σ = 0,0039) | alcance **1R** (viés 0,0052) | alcance **1R** (viés 0,0050) | igual |
| Integral/Square (2¹⁶ entradas variando uma palavra) | soma zero em 1R e 2R; não nula em 3R | soma zero em 1R e 2R; não nula em 3R | igual; a margem de 6 rodadas sobre 8 se mantém |
| Avalanche, 8 rodadas, 4 096 amostras | média 255,79, desvio 11,29 | média 255,95, desvio 11,43 | as duas perto do ideal (256,0 e 11,31) |
| Avalanche ampliada, 65 536 amostras × 4 chaves | desvio 11,275 a 11,401 | desvio 11,326 a 11,354 | v5.2 até 2,8 erros-padrão do ideal 11,314; v5.3 até 1,3 |
| Ataque Square de 3 rodadas, saída pré-SHA observável | 32/32 palavras, 512 bits | 32/32 palavras, 512 bits, em ≈ 6 s | igual; a fraqueza de 3 rodadas continua e continua declarada |
| Paridade C99 × Python e falhas detectadas | 126/126 e 24/24, nas 3 compilações | 126/126 e 24/24, nas 3 compilações | igual |
| Latência do núcleo, mesma máquina, `-O3 -mavx2`, 8 rodadas | 21,77 µs | 21,79 µs | **+0,1 %**, dentro da variação |

**Nenhuma degradação medida.** O desvio de avalanche maior na amostra pequena desapareceu quando a amostra foi ampliada 16 vezes, então é flutuação de amostra, e não efeito das correções: isso foi medido, e não suposto. O custo em latência é praticamente nulo: +0,1 % em 8 rodadas e 0,0 % em 4 ([`MEDICOES_V5_3.md`](../evidencia/MEDICOES_V5_3.md), §3.2).

## 4. O que estas correções não são

- **Não são a correção de uma quebra.** Nenhum dos achados quebrava a cifra nem reduzia a margem declarada **com a agenda real de chaves**. O que a v5.3 remove são propriedades de probabilidade 1 no modelo de subchaves independentes (auto-similaridade e subespaços invariantes com chaves fracas), que não são alcançáveis com subchaves derivadas por HMAC.
- **Não são prova.** Não haver autovetor trivial, potência escalar nem subespaço diagonal invariante não implica que não haja **outros** subespaços ou invariantes não lineares. A busca foi dirigida aos candidatos que a estrutura sugeria, não exaustiva.
- **Não tornam a matriz aleatória.** Ela continua sendo uma Cauchy escalada (seção 2).
- **Não tornam a primitiva comparável ao AES.** Continua sem revisão independente externa.

## 5. Consequências

- **As saídas mudaram.** Os vetores congelados da v5.2 não reproduzem com este código. Os novos estão em [`testes/vetores_v53.json`](../../testes/vetores_v53.json), gerados por `ferramentas/gerar_vetores_v53.py`, que confere cada um contra o núcleo C99 antes de gravar. `testes/vetores_v52.json` fica como registro histórico.
- **Testes que dependiam da degeneração.** Um caso merece registro: o teste 03 do Lote B calculava a inversa da MDS pelo atalho `M_base² = 0x5e26·I`, isto é, **usava a própria estrutura que esta versão remove**. Agora inverte por eliminação e confere contra a identidade. A suíte ofensiva `test_r5_m4` precisou de uma checagem nova, de que `M·(rc, …, rc)` tem 32 valores distintos. E a auditoria algébrica (`test_r3_metric3_mds_algebra.py`) declarava como fixos no código valores que só valiam na v5.2 (`k = 32`, `x³² + 0xb54c` e a ordem derivada de `M³²`); os três passaram a ser medidos.
- **A tag de domínio continua `RSD-S-V5.1|CORE|`.** Na v5.2 ela foi mantida para não invalidar os vetores. Esse motivo deixou de valer, porque as saídas já mudaram; foi mantida mesmo assim, para que a única diferença entre as versões seja a correção. Trocá-la segue sendo uma escolha livre.
- **O achado `RT-F2-06`** (registradores `xmm` não zerados antes do retorno) foi **meio corrigido depois desta versão**, em trabalho que não altera as saídas: `vzeroall` passou a zerar os 16 registradores vetoriais, e o vazamento medido de 16 das 32 palavras do estado pré-hash caiu a zero. A metade da pegada de cache foi quantificada e **não** é vazamento — a tabela é indexada só por contadores de laço. Ver [`RT_F2_06_REGISTRADORES_E_PEGADA.md`](../evidencia/RT_F2_06_REGISTRADORES_E_PEGADA.md).

## 6. Achado à parte, medido e declarado: o *cast* GF(2¹⁶) → ℤ₆₅₅₃₇

Na mesma investigação foi medida a passagem entre o estado do SPN, em GF(2¹⁶), e o módulo de dupla chave, em ℤ₆₅₅₃₇. **Ela tem correlação alta**, e isso não estava registrado.

- Entre uma máscara de bits em F₂ e um caractere aditivo módulo 65537, a correlação tem fórmula fechada, `|Σₓ (−1)^{a·x} ω^{cx}| / 2¹⁶ = Πᵢ |cos(π·c·2ⁱ/p)| ou |sin(…)|` conforme o bit `i` de `a`, conferida contra a DFT direta com erro máximo de 2·10⁻¹⁴.
- O **máximo exato** sobre todos os caracteres e máscaras é **0,636629 ≈ 2/π**, atingido pelos 32 caracteres `±2ⁱ` (por exemplo, `c = 2` com a máscara `0x4000`, ou `c = 49153` com `0x0002`). Mesmo o pior caractere admite uma máscara com correlação 0,104508 = 2⁻³·²⁶; a mediana é 0,1656. A correlação **nunca** é pequena.
- **Homomorfismos:** não há homomorfismo não trivial de (F₂¹⁶, ⊕) em (ℤ₆₅₅₃₇, +), porque as ordens são 2¹⁶ e o primo 65537; nem de (GF(2¹⁶)*, ×) em (ℤ₆₅₅₃₇*, ×), porque `mdc(65535, 65536) = 1`; nem de (GF(2¹⁶)*, ×) em (ℤ₆₅₅₃₇, +), porque `mdc(65535, 65537) = 1`. **Há**, porém, de (F₂¹⁶, ⊕) em (ℤ₆₅₅₃₇*, ×): `x ↦ (−1)^{a·x}`, porque −1 tem ordem 2 em ℤ₆₅₅₃₇*. Uma primeira versão deste documento dizia que não havia homomorfismo "em nenhum sentido"; isso estava **errado**.
- **No modo endurecido, o que protege é `e_priv`**, uniforme em ℤ₆₅₅₃₇³², e não o *cast*. Não há prova de segurança da composição; ela consta da lista do que o projeto reconhece como não coberto em [`COBERTURA_DE_CRIPTOANALISE.md`](../evidencia/COBERTURA_DE_CRIPTOANALISE.md).

**O modo cru, à parte.** `linear_bandlimited_raw` devolve `B·s mod q` sem ruído. Como `B` é pública e invertível, o estado pré-SHA **inteiro** é recuperado por `B⁻¹` (5 de 5 casos). Isso não depende do *cast*: o modo cru é a linha de base de ablação declarada no código, não um modo de uso. Uma primeira versão deste documento dizia apenas que dava para "isolar uma palavra do estado", o que subestimava o fato.
