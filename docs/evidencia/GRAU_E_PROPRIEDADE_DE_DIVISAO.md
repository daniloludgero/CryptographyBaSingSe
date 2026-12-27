# Grau algébrico e propriedade de divisão — RSD-S v5.3

A cobertura de criptoanálise declarava a **propriedade de divisão** como limite não testado: é
por onde os integrais modernos avançam, e a bateria ampla tinha parado na soma zero medida, que
alcança 2 rodadas. Este documento fecha parte dessa lacuna e diz com precisão qual parte continua
aberta.

O resultado tem uma parte tranquilizadora e uma incômoda, e as duas estão aqui.

Ferramentas: [`delta_sbox.c`](../../ferramentas/verificacao_correcoes_v53/delta_sbox.c) e
[`escada_de_graus.py`](../../ferramentas/verificacao_correcoes_v53/escada_de_graus.py).
Dados: [`resultados/v5_3/propriedade_de_divisao.json`](../../resultados/v5_3/propriedade_de_divisao.json).

---

## 1. O parâmetro γ, medido em vez de suposto

O limite de **Boura–Canteaut–De Cannière** (FSE 2011, Teorema 2) é a ferramenta padrão para o
crescimento do grau em cifras cuja camada não linear é uma concatenação de S-boxes. Para `F` =
camada de S-boxes balanceadas de `n₀` bits sobre um estado de `n` bits:

$$\deg(G \circ F) \le n - \frac{n - \deg(G)}{\gamma}, \qquad \gamma = \max_{1 \le i \le n_0-1} \frac{n_0 - i}{n_0 - \delta_i}$$

onde `δᵢ` é o **grau máximo do produto de quaisquer i coordenadas** da S-box. Esse `δᵢ` é
normalmente estimado. Aqui ele foi computado:

`delta_sbox.c` percorre **todos os 65 535 subconjuntos não vazios** das 16 coordenadas, monta a
tabela-verdade do produto em 65 536 bits empacotados, aplica a transformada de Möbius sobre as 16
variáveis e toma o grau exato. Roda em 1,1 s.

| i | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `δᵢ` da S-box | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 16 |
| `δᵢ` da inversa | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 15 | 16 |

Daí **γ = 15 exatamente**, atingido em `i = 1`, igual nas duas direções. O `δ₁₆ = 16` não entra
no máximo (o índice vai até `n₀ − 1`) e é esperado: o produto das 16 coordenadas é o indicador do
único `x` com `S(x) = 0xFFFF`, peso 1, ímpar, logo grau 16.

Vale notar que **o limite de BCD aqui coincide com o genérico** `γ = n₀ − 1`. Isso não é acaso:
para uma S-box balanceada, o produto de `i < 16` coordenadas tem peso `2^{16-i}`, que é par, logo
grau no máximo 15; e `δ₁ = 15` é o próprio grau da S-box. Então `(16-i)/(16-δᵢ) ≤ 16-i`, máximo em
`i = 1`. A medição confirma o argumento em vez de substituí-lo.

A S-box **inversa** também tem grau 15 e γ 15, o que é o que autoriza usar a mesma escada para
trás — e isso importa na seção 4.

---

## 2. A escada de grau

A camada linear e a soma de subchave são bijeções afins e não mexem no grau, então a escada
depende só da camada de S-boxes. A cada rodada toma-se o menor entre o limite do produto
(`deg(G)·deg(F)`) e o de BCD, e tudo é teto­ado em 511, porque toda coordenada de uma permutação
de `F₂⁵¹²` é balanceada — peso `2⁵¹¹`, par — logo tem grau no máximo 511.

| Rodadas | Limite do produto | Limite de BCD | **Limite usado** |
|---:|---:|---:|---:|
| 1 | 15 | — | **15** |
| 2 | 225 | 478 | **225** |
| 3 | 3375 | 492 | **492** |
| 4 | — | 510 | **510** |
| 5 | — | 511 | **511** |
| 6 e além | — | 511 | **511** (saturado) |

O produto manda nas duas primeiras rodadas; o BCD manda da terceira em diante. A saturação em 511
na quinta rodada é definitiva: nenhuma rodada adicional baixa esse número.

---

## 3. O que isso dá com chave secreta

Uma soma zero sobre um cubo de dimensão `d` é garantida quando o grau é menor que `d`.

| Rodadas | Limite de grau | Cubo necessário | Dados | Não trivial? |
|---:|---:|---:|---:|---|
| 1 | 15 | 16 | 2¹⁶ | sim |
| 2 | 225 | 226 | 2²²⁶ | sim |
| 3 | 492 | 493 | 2⁴⁹³ | sim |
| 4 | 510 | 511 | 2⁵¹¹ | sim |
| 5 e além | 511 | 512 | 2⁵¹² | **não** |

`d = 512` é o espaço inteiro, cuja soma é nula para qualquer permutação: não distingue nada. Então
**o limite de grau dá distinguidor de chave secreta até 4 rodadas, e nada a partir de 5.** A cifra
tem 8. Nesse modelo, que é o que interessa para uso real, a margem é de 4 rodadas.

**O limite é frouxo, e a medição é melhor que ele.** Para 2 rodadas ele exige `d = 226`; a medição
direta mostra soma zero já com `d = 32` ([`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md),
§4). Para 1 rodada os dois concordam em `d = 16`. Ou seja: o limite não explica o alcance medido
de 2 rodadas, e o alcance medido não contradiz o limite. São informações complementares, e o que
limita de verdade o alcance prático continua sendo a medição.

---

## 4. O que isso dá com chave conhecida, e por que incomoda

Na técnica **de dentro para fora** (Aumasson–Meier, Boura–Canteaut), escolhe-se um cubo num estado
intermediário e propaga-se para os dois lados. A soma é nula nas duas pontas quando a dimensão
excede o grau nas duas direções. Como a S-box inversa também tem grau 15 e γ 15 (seção 1), a
escada para trás é idêntica à de frente.

Com `d = 511`, a maior dimensão não trivial, cabem **4 rodadas para trás e 4 para a frente**:

> **Existe uma partição de soma zero para as 8 rodadas completas do núcleo**, em dois conjuntos de
> 2⁵¹¹ estados, dividida 4 + 4.

E não cabem 9: a quinta rodada em qualquer das direções exigiria `d = 512`, que é trivial.

**Por que isso não é uma quebra.** Quatro razões, todas verificáveis:

1. É **modelo de chave conhecida**. Para montar o cubo no meio é preciso saber a chave e andar para
   trás. Não há aqui ataque de recuperação de chave nem distinguidor de chave secreta — a seção 3
   mostra que esse para em 4 rodadas.
2. São **2⁵¹¹ estados por conjunto**, metade do espaço inteiro. Nenhum cenário de uso chega perto.
3. Cobre **só o núcleo SPN**. A primitiva completa passa a saída por um hash final, que a partição
   não atravessa.
4. É uma propriedade de **toda permutação iterada com grau de rodada limitado**. Keccak-f e o AES
   em chave conhecida têm distinguidores da mesma família. Não é sinal de defeito de projeto.

**Por que mesmo assim incomoda, e isso fica registrado.** O alcance é exatamente 8, e a cifra tem
exatamente 8 rodadas. Por esta métrica, e só por esta, **a margem é zero**. Uma nona rodada poria
a construção fora do alcance desta ferramenta, porque o limite de grau satura em 511 na quinta
rodada em cada direção. Não é razão para quebrar compatibilidade agora — o modelo é de chave
conhecida e os dados são impossíveis —, mas é um dado que uma decisão futura sobre a contagem de
rodadas deveria levar em conta, e é melhor estar escrito aqui do que ser descoberto por terceiros.

---

## 5. O que este documento **não** mostra

- **A propriedade de divisão por bit, com MILP, não foi feita.** É a ferramenta que às vezes vê
  mais que o limite de grau. Dois obstáculos concretos: a tabela de trilhas de divisão de uma
  S-box de 16 bits tem até 2³² entradas, e a camada linear densa de 512×512 daria cerca de 262 144
  variáveis binárias por rodada. Não é "difícil", é fora de alcance com os meios aqui.
- **A propriedade de divisão por palavra também não.** A regra de propagação pela camada MDS, que
  age sobre o estado inteiro e não palavra a palavra, não tem forma fechada que eu conseguisse
  conferir. Preferi não publicar uma regra que não sei verificar. O que se pode dizer sem ela:
  uma palavra cheia entra na primeira camada com valor de divisão 16 e sai com 2, e a MDS espalha
  esses 2 por 32 palavras — o que é consistente com o alcance de 2 rodadas que a medição mostra.
- **O limite de grau é limite superior.** Ele não exibe cubo nenhum; diz que acima de certa
  dimensão a soma é forçada a zero. O grau real pode ser bem menor que o limite, e nesse caso
  existem distinguidores que esta análise não vê. É assimétrico de propósito: serve para dar
  garantia, não para dar conforto.
- **Nada sobre a agenda de chaves.** A escada vale rodada a rodada com qualquer subchave, então
  não depende da agenda; mas também não diz nada sobre ela.
