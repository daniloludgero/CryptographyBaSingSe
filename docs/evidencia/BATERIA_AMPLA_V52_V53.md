# Bateria ampla de ataques e propriedades: v5.2 contra v5.3

Segunda bateria, mais larga e mais exigente que a de
[`ATAQUES_PAREADOS_V52_V53.md`](ATAQUES_PAREADOS_V52_V53.md). Doze famílias novas, nenhuma
repetida da primeira: propriedades **exatas** da S-box, famílias de ataque que não tinham
sido testadas (bumerangue/yoyo, soma zero de ordem superior, avalanche estrito bit a bit,
rotacional-XOR na cifra inteira, pontos fixos) e a agenda de chaves.

Roteiro: [`ferramentas/verificacao_correcoes_v53/ataques_amplos.py`](../../ferramentas/verificacao_correcoes_v53/ataques_amplos.py).
Dados: [`resultados/v5_3/ataques_amplos.json`](../../resultados/v5_3/ataques_amplos.json).

## 1. Como foi feito

Os dois núcleos são carregados ao mesmo tempo: a v5.2 vem do ramo `main`, a v5.3 da árvore
de trabalho. Antes de qualquer medição o motor vetorizado é conferido bit a bit contra a
referência oficial de cada versão: **30/30 nas duas**. Todas as sementes são determinísticas,
então as duas versões recebem exatamente as mesmas entradas, chaves e diferenças — sem isso a
comparação mediria ruído em vez de versão.

Três fatos foram **verificados, não supostos**, e decidem onde a comparação pareada faz sentido:

| | Resultado |
|---|---|
| S-box idêntica nas duas versões (65.536 valores) | **sim** |
| Agenda de chaves idêntica nas duas versões | **32/32** |
| Matriz MDS idêntica | **não** — é a única coisa que muda |

Por isso as famílias B1, B2, B3 e B11 rodam **uma vez só**: dependem apenas da S-box ou da
agenda, e qualquer diferença entre versões ali seria ruído de amostragem.

## 2. A S-box, medida do zero

Cálculo exato, não amostragem estatística. A referência anterior destes números vinha de
`lote_b_cryptanalysis`; aqui foram recalculados por outro caminho, e conferem.

| Propriedade | Medido | Esperado para inversão em GF(2^16) |
|---|---:|---:|
| Maior entrada da DDT (uniformidade diferencial) | **4** | 4 |
| Probabilidade diferencial máxima | **2^-14** | 2^-14 |
| Maior \|Walsh\| (linearidade) | **512** | 512 = 2^9 |
| Correlação linear máxima | **2^-7** | 2^-7 |
| Não linearidade | **32 512** | 32 512 |
| Grau algébrico, todas as 16 coordenadas | **15** | 15 |
| Pontos fixos `S(x) = x` | **0** | — |
| Pontos `S(x) = x ⊕ 0xffff` | **0** | — |
| Involuções `S(S(x)) = x` | **0** | — |

A DDT foi calculada por inteiro para 160 diferenças de entrada sorteadas: para cada uma, as
65.536 saídas. A maior entrada deu **4 em todas as 160**, sem exceção. O espectro de Walsh foi
calculado por transformada rápida para 48 máscaras de saída, o que cobre **todas as 65.536
máscaras de entrada** em cada caso, não uma amostra delas.

## 3. As doze famílias

| # | Família | v5.2 | v5.3 | Leitura |
|---|---|---|---|---|
| B1 | Uniformidade diferencial da S-box | 4 | 4 | igual por construção |
| B2 | Linearidade da S-box | 512 | 512 | igual por construção |
| B3 | Grau, pontos fixos, involuções | 15 / 0 / 0 | 15 / 0 / 0 | igual por construção |
| B4 | Soma zero de ordem superior | alcance 2R | alcance 2R | **empate** |
| B5 | Número de ramificação na prática | 33 em 1R | 33 em 1R | **empate** |
| B6 | Bumerangue / yoyo em 2R, 3R, 4R | 0 de 4096 | 0 de 4096 | **empate** |
| B7 | Avalanche estrito 512×512, 8R | 13 células > 4σ | 11 células > 4σ | **empate** (16,2 esperadas) |
| B8 | Avalanche sobre a semente da chave | 256,9 ± 10,6 | 255,2 ± 11,5 | **empate** |
| B9 | Rotacional-XOR, 8 rodadas | 0/64 | 0/64 | **empate** |
| B10 | Pontos fixos e ciclos de ordem 2 | 0 e 0 | 0 e 0 | **empate** |
| B11 | Agenda de chaves | 0 colisões, viés 2,5σ | idem (agenda idêntica) | igual por construção |
| B12 | Barreira de extensão a 4R | 0 entradas nulas em M⁻¹ | 0 entradas nulas em M⁻¹ | **empate** |

**Placar: 0 a favor de qualquer das duas, 12 empates.** Era o resultado esperado e é o
resultado desejável: a V53-M1 mexe só na estrutura de simetria da camada linear, e não deveria
tocar em nenhuma dessas propriedades. A diferença entre as versões continua sendo a da primeira
bateria — o subespaço invariante — e esta bateria confirma que o preço dessa correção em todas
as outras frentes é **zero**.

### O que cada família mediu

**B4. Soma zero de ordem superior.** A soma XOR das saídas sobre um cubo de dimensão `d` é
nula quando o grau algébrico nessas `d` variáveis é menor que `d`. Duas colocações do cubo
foram testadas, e a distinção importa:

- **concentrado numa palavra** (o conjunto-Λ clássico): soma nula em `d = 16` e `d = 17`, em 1R
  e 2R, e **não** em 3R. É o alcance de 2 rodadas que a primeira bateria já tinha achado, agora
  medido em bits em vez de palavras.
- **espalhado, um bit por palavra**: soma nula para todo `d` de 2 a 17 em 1R, mas isso é
  trivial — cada S-box depende de menos de `d` variáveis do cubo, então a derivada de ordem `d`
  de cada parcela é nula por construção. A partir de 2R o teste passa a dizer algo, e dá o
  mesmo alcance: nulo em 16 e 17, nada em 3R.

Alcance idêntico nas duas versões. Em Python a dimensão para em 17 por custo; acima disso o
teste foi refeito no núcleo C99 — ver §4.

**B5. Número de ramificação na prática.** Em 1R o mínimo de palavras ativas na saída é **32**,
que com a palavra ativa de entrada dá **33**: é o número de ramificação declarado, confirmado
por medição e não só por prova. Em 2R e 3R aparecem mínimos de 31, o que **não** é propriedade
nenhuma: são **1,00 palavras nulas esperadas ao acaso** em 2048 amostras de 32 palavras, e é
exatamente o que se observa. O número de ramificação vale para uma camada MDS, isto é, para
1 rodada; lê-lo em 2R ou 3R é erro de leitura.

**B6. Bumerangue / yoyo.** Quarteto montado pelo caminho certo: cifra `P1` e `P2 = P1 ⊕ α`,
desvia as duas saídas por `β`, **decifra** as duas e pergunta se `P3 ⊕ P4` voltou a valer `α`.
Exige a inversa da cifra, que foi implementada para isto (S-box invertida por tabela, MDS
invertida por eliminação de Gauss em GF(2^16)) e **conferida**: `E⁻¹(E(x)) = x`. Em 4096
quartetos por contagem de rodadas, **nenhum retorno** em 2R, 3R ou 4R, contra `2^-512` ao acaso.

**B7. Avalanche estrito.** Matriz completa de 512×512: para cada bit de entrada, com que
frequência cada bit de saída vira. 49.152 pares avaliados por versão. A média ficou em
**0,5000**. Das 262.144 células, **13 na v5.2 e 11 na v5.3** passaram de 4σ, contra **16,2
esperadas pela cauda binomial exata** — abaixo do esperado nas duas, não acima. A cauda
binomial exata foi usada de propósito no lugar da aproximação normal, que com 48 amostras por
célula erraria.

**B8. Avalanche sobre a chave.** Vira um bit da semente de 256 bits, refaz a agenda HMAC
inteira e mede o peso de Hamming da diferença na saída de 8 rodadas. Esperado 256,00 ± 11,31;
medido **256,89 ± 10,61** na v5.2 e **255,20 ± 11,50** na v5.3. `z` da média: 1,08 e −0,98.

**B9. Rotacional-XOR.** Gira a entrada, as nove subchaves e as oito constantes em um bit e
pergunta se a saída sai girada. **0 de 64** nas duas versões, nas 8 rodadas. A camada afim A16
e a constante 0x63A9 não comutam com rotação, e é o que se vê.

**B10. Pontos fixos.** Em 4096 amostras: **nenhum** `E(x) = x`, **nenhum** `E(E(x)) = x`. As
coincidências palavra a palavra (1 e 2 em 131.072) batem com as 2,0 esperadas ao acaso.

**B11. Agenda de chaves.** 512 sementes: **nenhuma colisão** na tupla completa de 9 subchaves,
viés máximo de bit **2,53σ** sobre 147.456 bits (16 posições testadas; o máximo de 16 desvios
normais fica perto disso), e a distância de Hamming entre subchaves de rodadas diferentes fica
a **2,47σ** de 256 nos 36 pares. Nada que distinga a agenda de aleatório.

**B12. Por que o Square não chega a 4 rodadas.** Para desfazer **uma** palavra da última rodada
é preciso uma linha inteira de `M⁻¹`. Medido: `M` e `M⁻¹` têm **zero entradas nulas** (e a
inversa foi conferida contra `M`). Logo essa linha toca as 32 palavras do texto cifrado, e
portanto as 32 palavras da subchave: o palpite palavra a palavra que estende o Square no AES
custaria aqui **2^512**, a subchave inteira, não 2^16 por palavra. É a MDS de estado inteiro
que compra isso.

## 4. Dimensão acima de 17: o teste no núcleo C99

Em Python, `2^17` estados já custam dezenas de segundos por ponto. O núcleo C99 faz uma rodada
em menos de um microssegundo, então a soma zero foi refeita lá, com um enumerador dedicado:
[`cubo_dimensao_alta.c`](../../ferramentas/verificacao_correcoes_v53/cubo_dimensao_alta.c) e
[`cubo_dimensao_alta.sh`](../../ferramentas/verificacao_correcoes_v53/cubo_dimensao_alta.sh).
Dados: [`resultados/v5_3/cubo_dimensao_alta.json`](../../resultados/v5_3/cubo_dimensao_alta.json).

Três coisas o tornam viável: o cubo é percorrido por **código de Gray**, então cada passo muda
um bit só do estado; as somas de **todas** as contagens de rodadas são acumuladas numa passagem
única, porque a soma XOR é associativa; e o percurso é partido entre as linhas de execução, pelo
mesmo motivo. Vazão medida: **655 mil estados por segundo** a 5 rodadas, com 4 linhas.

**Conferência antes de confiar.** O enumerador em C foi comparado com o Python em `d = 16` e
`d = 17`, com as mesmas chaves e as mesmas posições, e reproduz exatamente: soma zero em 1R e
2R, 32 palavras não nulas em 3R e 4R. (Na primeira tentativa ele dava soma zero em *todas* as
rodadas — eu havia referenciado `init_cauchy_mds` sem chamá-la, as tabelas da MDS ficaram
zeradas e a camada devolvia zero. A conferência contra o Python foi o que pegou isso.)

| Colocação | d | Estados | 1R | 2R | 3R | 4R | Alcance |
|---|---:|---:|---|---|---|---|---:|
| concentrado | 18 | 262 144 | zero | zero | 32 palavras | 32 palavras | 2R |
| concentrado | 20 | 1 048 576 | zero | zero | 32 palavras | 32 palavras | 2R |
| concentrado | 22 | 4 194 304 | zero | zero | 32 palavras | 32 palavras | 2R |
| concentrado | 24 | 16 777 216 | zero | zero | 32 palavras | 32 palavras | 2R |
| concentrado | 26 | 67 108 864 | zero | zero | 32 palavras | 32 palavras | 2R |
| espalhado | 20 | 1 048 576 | zero | zero | 32 palavras | 32 palavras | 2R |
| espalhado | 24 | 16 777 216 | zero | zero | 32 palavras | 32 palavras | 2R |
| espalhado | 26 | 67 108 864 | zero | zero | 32 palavras | 32 palavras | 2R |
| duas palavras | 32 | 4 294 967 296 | zero | zero | 32 palavras | 32 palavras | 2R |

**O alcance não se move: 2 rodadas, de `d = 16` a `d = 32`, nas três colocações.** Aumentar a
complexidade de dados em 65 mil vezes não compra nem uma rodada.

### Por que aumentar o cubo não ajuda aqui, e ajuda no AES

No AES a extensão existe: o integral clássico vai a 3 rodadas com um byte ativo (`2^8`), e vai a
4 rodadas com uma coluna inteira ativa (`2^32`). O motivo é que o MixColumns age sobre **4
bytes**, então um byte ativo precisa de uma rodada só para encher a coluna, e o `2^32` paga essa
rodada adiantado.

Aqui a MDS age sobre o **estado inteiro**: uma palavra ativa já ativa as 32 palavras em uma
rodada (número de ramificação 33, confirmado por medição em §3, B5). Não há rodada de difusão
para comprar — a difusão já está completa. O que limita o alcance a 2 rodadas não é a difusão,
é que depois de duas camadas de S-box a dependência deixa de ser bijetiva em qualquer eixo, e
nenhum tamanho de cubo conserta isso.

A previsão que isso produz é testável, e foi testada: **`d = 32` com duas palavras inteiras
ativas** — o análogo exato da coluna cheia do AES — dá o mesmo alcance de 2 rodadas, e não 3.
`4 294 967 296` estados, três linhas de execução, cerca de duas horas: soma zero em 1R e 2R,
32 palavras não nulas em 3R e em 4R. O análogo da jogada que no AES compra uma rodada aqui
não compra nenhuma, que é o que o argumento acima previa.

## 5. O que esta bateria não mostra

- **Nada sobre 8 rodadas completas além do que foi medido.** B6 a B10 testam a cifra inteira,
  mas com amostras finitas e nos eixos escolhidos. Ausência de detecção não é prova de ausência.
- **As propriedades da S-box são da S-box isolada**, não da composição com a MDS e a agenda.
  Uniformidade diferencial 4 limita uma S-box ativa; o que limita a cifra é o número de
  S-boxes ativas, que é o argumento de wide-trail, medido em `analise_wide_trail.py`.
- **O limite de wide-trail supõe subchaves independentes.** A agenda real expande 256 bits de
  semente em 4608 bits de subchave (9 × 512), então essa suposição é **modelo, não fato**. As
  512 tuplas testadas em B11 não mostraram nenhuma estrutura, mas isso não é o mesmo que
  independência.
- **A soma zero foi testada até `d = 26` por amostragem de colocações, e `d = 32` só na
  colocação de duas palavras inteiras.** Outras colocações em dimensão alta, e a propriedade de
  divisão propriamente dita (que é mais fina que a soma zero), não foram testadas.
- **O espaço de chaves efetivo é o da semente: 256 bits**, não os 4608 bits expandidos.
- Os dois núcleos foram comparados na **referência Python**, que é o que define a primitiva. O
  núcleo C99 é conferido contra ela por paridade bit a bit (126/126 nas três compilações), e a
  otimização da S-box não muda nenhuma saída, então estes resultados valem igualmente para ele.
