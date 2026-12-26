# A propriedade MDS e o limite de wide-trail: verificados, não supostos

Todo o limite de segurança declarado contra diferencial e linear pende de **um número**: o
número de ramificação 33 da camada linear. `implementacao/analise_wide_trail.py` o tomava como
constante — `MDS_BRANCH_NUMBER = STATE_WORDS + 1` — e derivava dele as 132 S-boxes ativas em 8
rodadas e o limite 2^-1848. Este documento fecha essa lacuna para a matriz que está no código,
nas duas versões.

Roteiro: [`ferramentas/verificacao_correcoes_v53/mds_exaustivo.py`](../../ferramentas/verificacao_correcoes_v53/mds_exaustivo.py).
Dados: [`resultados/v5_3/mds_exaustivo.json`](../../resultados/v5_3/mds_exaustivo.json).

## 1. O que a matriz é, exatamente

Medido entrada por entrada nas 1024 posições, nas duas versões:

| Versão | Fórmula verificada |
|---|---|
| v5.2 | `M[i][j] = (32 ⊕ i ⊕ p(j))⁻¹` |
| v5.3 | `M[i][j] = αⁱ · (32 ⊕ i ⊕ p(j))⁻¹`, com α = 2 |

com `p(j) = (5j + 1) mod 32`. **A permutação de colunas `p` já estava na v5.2.** A V53-M1
acrescenta exatamente uma coisa: a escala de linhas `D = diag(αⁱ)`. Nenhum zero na diagonal
de `D`.

Isso corrige um enquadramento mais frouxo que circulava antes, de que a v5.3 mudaria a
"estrutura de Cauchy": não muda. A base de Cauchy é a mesma; o que entra é o fator `αⁱ`.

## 2. A verificação, do mais forte para o mais fraco

### 2.1 Estrutura de Cauchy, exaustiva — cobre **todos** os menores

Escrevendo `C[i][k] = 1/(x_i + y_k)` com `x_i = i` e `y_k = 32 ⊕ k` (em característica 2 a soma
é o XOR), `C` é uma matriz de Cauchy legítima se e só se:

| Condição | Conferidas | Violações |
|---|---:|---:|
| Os `x_i` são distintos entre si (`0..31`) | 32 | **0** |
| Os `y_k` são distintos entre si (`32..63`) | 32 | **0** |
| Nenhuma soma `x_i + y_k` é zero | 1024 | **0** |

**1088 condições, nenhuma violada.** Isso é decisivo, não indicativo: todo menor de uma matriz
de Cauchy, de qualquer ordem, tem **fórmula fechada** — um quociente de produtos dessas
diferenças e somas. Como nenhum fator é zero, nenhum menor pode se anular. Uma matriz cujos
menores são todos não nulos é MDS, e uma matriz MDS de ordem 32 tem número de ramificação
**33**. Nenhuma amostragem de submatrizes chegaria a essa conclusão; o argumento estrutural
chega, e as 1088 condições são o que ele precisa.

### 2.2 A escala de linhas não estraga nada — e isso é um teorema de uma linha

`M = D · C · σ` conferido nas **1024 entradas** de cada versão. Um menor `k × k` de `M` é o
menor correspondente de `C` multiplicado pelo produto dos `k` elementos de `D` daquelas linhas;
permutar colunas reordena, e em característica 2 nem troca sinal. Como nenhum `αⁱ` é zero,
**menor de `M` é zero se e só se o menor de `C` for zero**. Logo `MDS(M) ⟺ MDS(C)`, e o item
2.1 fecha. A V53-M1 **não pode** ter custado o número de ramificação.

### 2.3 Força bruta, como conferência de transcrição

Determinantes calculados por eliminação de Gauss em GF(2^16), para pegar erro entre a
matemática e o código — não para provar o que 2.1 já prova:

| Ordem dos menores | Quantos | Nulos | Exaustivo |
|---|---:|---:|---|
| 1 | 1 024 | **0** | sim |
| 2 | 246 016 | **0** | **sim** |
| 3 a 8, 16, 24, 31 | 120 cada | **0** | não |
| 32 (determinante inteiro) | 1 | **0** | sim |

Idêntico nas duas versões. Os menores de ordem 1 e de ordem 2 foram percorridos **por
inteiro**; os de ordem intermediária, por amostragem, porque `C(32,k)²` cresce rápido demais
(já em ordem 3 seriam 24,6 milhões).

## 3. O limite de wide-trail, agora apoiado em 33 verificado

Com o 33 verificado, a fórmula fechada e a programação dinâmica **concordam em todas as
contagens de rodadas** — a segunda é conferência independente da primeira:

| Rodadas | S-boxes ativas (mínimo) | Padrão de pesos | Limite diferencial | Limite linear |
|---:|---:|---|---:|---:|
| 4 | 66 | 1,32,1,32 | 2^-924 | 2^-462 |
| 6 | 99 | 1,32,1,32,1,32 | 2^-1386 | 2^-693 |
| **8** (oficial) | **132** | 1,32,1,32,1,32,1,32 | **2^-1848** | **2^-924** |
| 10 | 165 | 1,32,…,1,32 | 2^-2310 | 2^-1155 |

Os fatores por S-box ativa são os da S-box medidos exatamente em
[`BATERIA_AMPLA_V52_V53.md`](BATERIA_AMPLA_V52_V53.md) §2: `2^-14` por S-box no diferencial
(uniformidade 4) e `2^-7` no linear (|Walsh| máximo 512).

### O que este limite não cobre

Quatro ressalvas, e nenhuma é pequena:

1. **É de característica única.** Não soma todas as trilhas que podem contribuir para o mesmo
   diferencial ou para a mesma aproximação linear. O *clustering* pode encurtar a distância
   entre o limite e a realidade, e não foi medido.
2. **Supõe subchaves independentes.** A agenda real expande 256 bits de semente em 4608 bits
   de subchave (9 × 512), então a suposição é **modelo, não fato**. O espaço de chaves efetivo
   é o da semente: 256 bits.
3. **132 é um limite inferior de S-boxes ativas, não uma trilha exibida.** Não há garantia de
   que exista uma característica que atinja esse mínimo; o limite é conservador na direção
   segura, mas sua folga real é desconhecida.
4. **Só fala de diferencial e linear de característica única.** Integral, algébrico, invariante
   e canal lateral ficam de fora por construção — estão nos outros documentos de evidência.
