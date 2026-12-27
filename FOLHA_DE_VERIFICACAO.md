# Folha de verificação — RSD-S v5.3

Esta é a página para quem vai avaliar a primitiva. Ela traz os parâmetros, cada
afirmação com a sua proveniência, os vetores congelados e os comandos exatos para
refazer tudo. Em inglês: [`VERIFICATION_SHEET.md`](VERIFICATION_SHEET.md).

Três palavras aparecem ao lado de cada afirmação, e só elas:

| Palavra | O que significa |
| :--- | :--- |
| **Verificado** | Conferido por enumeração exaustiva ou fórmula fechada. Não depende de amostragem. |
| **Medido** | Resultado de execução, nas condições nomeadas. Outra máquina ou outra semente dá outro número. |
| **Afirmado** | Hipótese. Não há prova, e a segurança da construção depende dela. |

Nada nesta folha é auditoria independente, validação FIPS ou revisão por pares.
Nenhuma das três existe. A primitiva é um protótipo de pesquisa.

---

## 1. Parâmetros

| Parâmetro | Valor |
| :--- | :--- |
| Construção | Rede de substituição e permutação, chaveada |
| Estado | 512 bits — 32 palavras de 16 bits, *big-endian* |
| Corpo | `GF(2^16) ≅ 𝔽₂[z]/(P(z))`, `P` dado por `0x1100B` |
| Rodadas | **8** |
| Chave mestra | 256 bits |
| Entrada | `(x, y) ∈ 𝔽ₚ × 𝔽ₚ`, `p = 2²⁵⁵ − 19`, logo `≈ 2⁵¹⁰` de entropia |
| Saída | 256 bits (`SHA-256`) ou 512 bits (`SHAKE256`) |
| S-box | `S(u) = A₁₆(u⁻¹) ⊕ 0x63A9`, inversão em `GF(2^16)` seguida de mapa afim |
| Camada linear | Cauchy `32×32`, `M[i][j] = αⁱ · (32 ⊕ i ⊕ p(j))⁻¹`, com `α = 2` e `p(j) = (5j+1) mod 32` |
| Constante de rodada | `rc_r`, a mesma nas 32 palavras |
| Escalonamento | `HMAC-SHA256` encadeado: 17 chamadas por sessão com a chave mestra, mais 2 por subchave na expansão |
| Proteção contra falhas | Dois fluxos A/B por todas as rodadas, comparados ao final; saída zerada se divergirem |

Especificação completa: [`especificacao/ESPECIFICACAO_V5_3.md`](especificacao/ESPECIFICACAO_V5_3.md).

---

## 2. Propriedades estruturais

| Propriedade | Valor | Proveniência | Como foi obtido |
| :--- | ---: | :--- | :--- |
| Número de ramificação da MDS | **33** | **Verificado** | As 1088 condições de Cauchy conferidas uma a uma, donde todo menor é não nulo por fórmula fechada; e por força bruta os 1024 menores de ordem 1, os **246 016** de ordem 2 e o determinante de ordem 32. Nenhum nulo. |
| Uniformidade diferencial da S-box | 4 | **Medido** | DDT calculada por inteiro para **160 diferenças de entrada sorteadas** — as 65 536 saídas de cada uma. Deu 4 nas 160, sem exceção. **Não é exaustiva** sobre as 65 535 diferenças possíveis. |
| Grau algébrico da S-box | 15 | **Verificado** | Transformada de Möbius nas 16 coordenadas. |
| Correlação linear máxima da S-box | `2⁻⁷` | **Medido** | Maior \|Walsh\| = 512 = `2⁹`, não linearidade 32 512 — os três valores esperados para a inversão em `GF(2^16)`. Transformada rápida para 48 máscaras de saída, cobrindo **todas** as 65 536 máscaras de entrada em cada caso. |
| Probabilidade diferencial máxima da S-box | `2⁻¹⁴` | **Medido** | Mesma amostragem de 160 diferenças da linha acima. |
| Pontos fixos da S-box | 0 | **Verificado** | Enumeração dos `2¹⁶` valores. |
| `δᵢ` da S-box, `i = 1..15` | 15 | **Verificado** | Exaustivo sobre os **65 535** subconjuntos não vazios das 16 coordenadas, na S-box e na inversa. Donde `γ = 15` exatamente, atingido já em `i = 1`. |
| S-boxes ativas, 4 rodadas | 66 | **Verificado** | Programação dinâmica sobre o padrão de pesos. |
| S-boxes ativas, 8 rodadas | 132 | **Verificado** | Idem. Padrão `1, 32, 1, 32, …`. |
| Permutações de palavra que comutam com a MDS | 0 | **Verificado** | Busca exata sobre as permutações candidatas. |

Detalhe: [`docs/evidencia/MDS_E_WIDE_TRAIL_VERIFICADO.md`](docs/evidencia/MDS_E_WIDE_TRAIL_VERIFICADO.md)
e [`docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md`](docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md).

---

## 3. Limites de trilha

| Limite | Valor | Proveniência | Ressalva |
| :--- | ---: | :--- | :--- |
| Diferencial, característica única, 8 rodadas | `2⁻¹⁸⁴⁸` | **Verificado** | É o limite de **uma** característica. **Não soma trilhas** e não é prova de segurança diferencial. |
| Linear, característica única, 8 rodadas | `2⁻⁹²⁴` | **Verificado** | Mesma ressalva. |

---

## 4. Alcance de ataque

O número que importa numa avaliação: em quantas rodadas cada ataque ainda vê
alguma coisa, contra as 8 que a primitiva tem.

| Ataque | Alcance | Proveniência | Observação |
| :--- | ---: | :--- | :--- |
| Recuperação de subchave equivalente, estrutural | **3 de 8** | **Medido** | 512 bits em ≈ 6 s. A extensão a 4 rodadas custa `2⁵¹²`, porque `M⁻¹` não tem entrada nula e desfazer uma palavra exige a subchave inteira. |
| Soma zero de ordem superior, cubos de `d = 16` a `d = 32` | **2 de 8** | **Medido** | Alcance não muda com a dimensão, inclusive em `d = 32` com duas palavras inteiras ativas (`4 294 967 296` estados). O análogo da coluna cheia do AES, que lá compra uma rodada e aqui não compra nenhuma. |
| Distinguidor por limite de grau, **chave secreta** | **4 de 8** | **Verificado** | Decorre de `γ = 15` medido. Exige `2⁵¹¹` dados. |
| Partição de soma zero, **chave conhecida** | **8 de 8** | **Verificado** | Dois conjuntos de `2⁵¹¹` estados, divisão 4 + 4. **Não cobre 9.** Ler a seção 8. |
| Bumerangue, ioiô, diferencial impossível, meet-in-the-middle, rotacional-XOR, invariância de subcorpo | nada além do acima | **Medido** | Trinta e três famílias no total. Cobertura: [`docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md`](docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md). |

**Nenhum ataque de recuperação de chave nas 8 rodadas foi encontrado.** Também
nenhum foi procurado por alguém de fora do projeto, que é a parte que falta.

---

## 5. Implementação

| Item | Valor | Proveniência |
| :--- | :--- | :--- |
| Implementações | C99 (AVX2 e escalar), Python de referência, JavaScript | — |
| Paridade entre as três | bit a bit, nos vetores congelados e de 1 a 8 rodadas | **Medido** |
| Latência do núcleo, 8 rodadas | **11,4 µs** | **Medido** — Intel Xeon 2,30 GHz, máquina virtual, gcc 13.3.0, `-O3 -mavx2`, 21 repetições × 8 passadas, mediana das medianas |
| Ciclos por byte | ≈ **410** | **Medido**, mesmas condições |
| Vazão | 5,35 MiB/s | **Medido**, mesmas condições |
| Peso da S-box no núcleo | 66 % antes da otimização de implementação; a S-box ficou 1,91× mais rápida sem mudar saída nenhuma | **Medido**, por ablação |
| Peso da MDS no núcleo | **49,2 %** depois dessa otimização | **Medido**, por ablação |
| Vazamento de tempo, TVLA | máx. \|t\| = 1,81 em 18 execuções; 3,50 com recorte; controle 1,89; limiar 4,5 | **Medido** |
| Registradores vetoriais na saída | zerados (`vzeroall`) | **Medido** — sonda em assembly em linha: 0 de 256 bytes com material de estado |

**O que a latência não inclui:** derivação das chaves de rodada (≈ 11 µs de
`HMAC`), a compressão final e o módulo de dupla chave. Não é vazão de cifra — a
RSD-S não é uma cifra. Em outra CPU o número muda.

Detalhe: [`docs/evidencia/MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md) e
[`docs/evidencia/RT_F2_06_REGISTRADORES_E_PEGADA.md`](docs/evidencia/RT_F2_06_REGISTRADORES_E_PEGADA.md).

---

## 6. Vetores congelados e reprodução

| Item | Valor |
| :--- | :--- |
| Arquivo | [`testes/vetores_v53.json`](testes/vetores_v53.json) |
| `SHA-256` | `c9a34ec9a2557c353efc6ef6dd8435f203f48aac6c6d5b1bffcf6fabcecd5151` |
| Suíte | **199 testes e 203 subtestes**, todos passando |

Conferir o hash dos vetores:

```bash
sha256sum testes/vetores_v53.json
```

Rodar a suíte inteira (≈ 11 minutos):

```bash
python3 -m pytest testes/ -q
```

Conferir só os vetores contra o núcleo C99:

```bash
python3 ferramentas/rsd_cli.py kat53
```

Refazer o número de ramificação por força bruta:

```bash
python3 ferramentas/verificacao_correcoes_v53/mds_exaustivo.py
```

Refazer o `γ` do limite de grau, exaustivo (≈ 1 s):

```bash
gcc -O2 -o /tmp/delta ferramentas/verificacao_correcoes_v53/delta_sbox.c && /tmp/delta
```

Refazer a escada de grau e o alcance dos distinguidores:

```bash
python3 ferramentas/verificacao_correcoes_v53/escada_de_graus.py
```

---

## 7. Hipóteses — o que **não** está provado

A segurança da construção depende destas, e nenhuma tem prova:

| Hipótese | Proveniência | Nota |
| :--- | :--- | :--- |
| `SPN₈` é uma permutação pseudoaleatória quântica (qPRP), com subchaves uniformes independentes | **Afirmado** | É a hipótese central. Não há prova incondicional contra ataques estruturais de 8 rodadas. |
| `HMAC-SHA256` é uma função pseudoaleatória quântica | **Afirmado** | Hipótese padrão da literatura. |
| `SHA-256` e `SHAKE256` se comportam como oráculos aleatórios quânticos independentes | **Afirmado** | Idealização do modelo QROM. Separação por prefixos de domínio disjuntos. |
| Não há subgrupo oculto nem periodicidade em `SPN₈` nem em `B_{K_j}` | **Afirmado** | Sem prova de impossibilidade contra algoritmos tipo Simon ou Kuperberg. |
| As subchaves são computacionalmente independentes | **Afirmado**, com medição parcial | A independência informacional está **excluída por construção**: as `2²⁵⁶` tuplas alcançáveis são fração `2⁻⁴³⁵²` das possíveis. Medido com 20 000 sementes: viés de bit máximo 3,96σ (p = 0,29); **10 614 528** pares de bits com desvio máximo 5,49σ contra 5,69σ esperado por acaso (p = 0,35). Nenhuma estrutura detectável — o que não é prova de que não haja. |

A redução no modelo QROM é **condicional** e depende destas hipóteses:
[`especificacao/REDUCAO_QROM_RASCUNHO_V5_3.md`](especificacao/REDUCAO_QROM_RASCUNHO_V5_3.md).
Ela não passou por revisão externa.

---

## 8. A margem, dita sem suavizar

Existe uma partição de soma zero de **chave conhecida** cobrindo **exatamente as
8 rodadas** — dois conjuntos de `2⁵¹¹` estados, divisão 4 para trás e 4 para a
frente. Não cobre 9. Decorre do limite de grau de Boura–Canteaut–De Cannière com
`γ = 15` medido exaustivamente.

**Por essa métrica, a margem é zero.** O alcance é 8 e a primitiva tem 8 rodadas.

Não é uma quebra, por quatro razões independentes:

1. **É chave conhecida.** Quem monta a partição precisa da chave. O modelo serve
   para avaliar a permutação como objeto, não para recuperar segredo. Em chave
   secreta, o mesmo limite dá distinguidor só até **4** rodadas.
2. **Exige `2⁵¹¹` dados.** É propriedade matemática, não procedimento executável.
3. **Atinge só o núcleo SPN.** A saída real passa por `SHA-256` ou `SHAKE256`
   depois, e a partição não sobrevive à compressão final.
4. **Keccak-f e o AES têm o mesmo.** Soma zero de chave conhecida cobrindo todas
   as rodadas é conhecida para Keccak-f desde 2009. Toda permutação iterada de
   grau limitado tem essa propriedade em algum número de rodadas. A pergunta útil
   nunca é "existe?", é "em quantas?".

Está aqui porque a resposta à pergunta útil deu exatamente 8, e um revisor
calcula isso numa tarde. Se descobrir sozinho e não achar escrito, a pergunta
dele deixa de ser técnica.

Derivação completa: [`docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md`](docs/evidencia/GRAU_E_PROPRIEDADE_DE_DIVISAO.md).

---

## 9. Limites genéricos quânticos

| Alvo | Saída de 256 bits | Saída de 512 bits | Base |
| :--- | :--- | :--- | :--- |
| Busca da chave de 256 bits | `Ω(2¹²⁸)` | `Ω(2¹²⁸)` | BBHT (1998) |
| Pré-imagem na saída | `Ω(2¹²⁸)` | `Ω(2²⁵⁶)` | Grover sobre QRO |
| Colisão na saída | `O(2⁸⁵·³)` | `O(2¹⁷⁰·⁷)` | Brassard–Høyer–Tapp |
| Colisão no estado interno | `O(2¹⁷⁰·⁷)` | `O(2¹⁷⁰·⁷)` | Espaço de `2⁵¹²` |

Estes limites valem para **qualquer** função com essas larguras. Não dizem nada
sobre esta construção em particular.

---

## 10. O que não existe

- **Auditoria independente:** nenhuma.
- **Validação FIPS ou certificação:** nenhuma.
- **Revisão por pares:** pendente.
- **Prova formal:** só o rascunho condicional, dependente das hipóteses da seção 7.
- **Ataques de recuperação de chave nas 8 rodadas avaliados por terceiros:** nenhum.
- **Canais laterais em outra microarquitetura:** não medidos. O TVLA vale para um
  compilador e uma CPU, em máquina virtual ruidosa, com sensibilidade limitada.

A primitiva **não** se baseia em fatoração nem em logaritmo discreto, e isso
**não** implica segurança contra computadores quânticos.

---

## Para atacar isto

Tudo o que é preciso está no repositório: especificação, três implementações,
vetores congelados, as ferramentas de cada medição desta folha e os comandos para
refazê-las. Se um resultado aqui não reproduzir, isso por si só é um achado.

Relato de problema de segurança: abra uma issue. O projeto **não promete prazo de
resposta nem de divulgação**. Licença e uso comercial: [`COMMERCIAL.md`](COMMERCIAL.md).

A muralha se prova, quando exposta ao fogo.
