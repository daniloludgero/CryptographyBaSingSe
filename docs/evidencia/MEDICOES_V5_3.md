# Medições da RSD-S v5.3

Este documento registra o que foi **medido na v5.3**, como foi medido, em que máquina, e o que cada número **não** mostra. Todo número do [`README`](../../README.md) sobre a v5.3 aponta para cá. As medições da v5.2 ficam em [`MEDICOES_V5_2.md`](../arquivo/MEDICOES_V5_2.md), como registro.

Os dados brutos estão em [`resultados/v5_3/`](../../resultados/v5_3/) e o roteiro para reproduzir está em [`ferramentas/medicao_v53/`](../../ferramentas/medicao_v53/). O que mudou da v5.2 para a v5.3, e por quê, está em [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md).

## 1. O que foi medido

| Item | Valor |
|---|---|
| Código | `implementacao/c_core/rsd_s_v5_ct.c`, `rsd_s_v5_hardened.py`, `bandlimited_dual_key.py` e `site/src/js/engine/rsd.js` (v5.3) |
| Identificação | SHA-256 de cada arquivo em [`medicoes_v53_20261226.json`](../../resultados/v5_3/medicoes_v53_20261226.json) |
| Núcleo C | Escala de linhas da MDS (V53-M1). A constante de rodada é a mesma nas 32 palavras, como na v5.2 (a V53-M2 foi avaliada e retirada; ver [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md)). Executa **os dois fluxos A e B em todas as rodadas** (Anti-DFA). O custo de ~2× já está incluído em todos os tempos abaixo |
| Vetores | `testes/vetores_v53.json` (6 vetores) |

Todas as medições deste documento foram feitas **depois** de retirada a V53-M2, sobre o código atual: o arquivo de identificação guarda o SHA-256 de cada arquivo medido. As medições anteriores, feitas com as duas correções, foram descartadas e refeitas; só a ablação de custo (seção 3.2) vem delas, e é rotulada como tal.

## 2. Ambiente

| | |
|---|---|
| CPU | Intel Xeon @ 2,30 GHz, **máquina virtual** |
| Compilador | gcc 13.3.0 |
| Software | Python 3.13.18, NumPy 2.5.3, Linux 6.18 |
| Controle | Processo fixado em um núcleo (`taskset`); aquecimento antes de cada medição |
| **Limite** | VM compartilhada, sem controle de frequência, de *turbo* nem de vizinhos. Os números são de **uma máquina** e servem como ordem de grandeza reprodutível, não como especificação |

A v5.2 foi medida em **outra** CPU (Xeon @ 2,10 GHz). Os tempos das duas páginas **não são comparáveis** entre si. A comparação justa entre as versões está na seção 3.2, com as duas medidas na mesma máquina.

## 3. Resultados

### 3.1 Latência do núcleo C99 (uma chamada = 64 bytes de estado)

21 repetições por passada, 8 passadas independentes no caminho AVX2 (2 nas demais). Mediana das medianas.

| Compilação | Rodadas | Latência (µs) | Vazão (MiB/s) | Ciclos por byte |
|---|---:|---:|---:|---:|
| `-O3 -mavx2` | **8** (oficial) | **11,4** | 5,35 | ≈ 410 |
| `-O3 -mavx2` | 4 | 5,74 | 10,63 | ≈ 206 |
| `-O2`, sem AVX2 (escalar) | 8 | 254 | 0,24 | ≈ 9 130 |
| `-O0` | 8 | ≈ 1 370 | 0,04 | ≈ 49 400 |

**O que não mostra:** é a latência do **núcleo** (o SPN). Não inclui derivação das chaves de rodada (HMAC), a compressão final (SHA-256/SHAKE256) nem o módulo de dupla chave. Não é vazão de cifra: a RSD-S não é uma cifra. Em outra CPU o resultado muda.

#### Otimização da implementação da S-box: 1,91× sem mudar nenhuma saída

A S-box era **66 %** do custo do núcleo e a MDS apenas **24 %**, medido por ablação
(núcleo completo 21,9 µs; com a S-box trocada pela identidade 7,5 µs; com a MDS trocada
pela identidade 16,8 µs).

A causa era uma incoerência entre a matemática e o código. A cadeia de Itoh-Tsujii que
calcula `x^65534` existe para **trocar multiplicações gerais por elevações ao quadrado**:
são 15 quadrados e 6 multiplicações. Mas a implementação fazia
`gf16_sq_avx2(a) = gf16_mul_avx2(a, a)`, isto é, cada quadrado custava uma multiplicação
completa de 16 iterações, e a vantagem inteira da cadeia era jogada fora.

Em GF(2^16) a elevação ao quadrado é **F₂-linear**, porque `(a+b)² = a² + b²` em
característica 2, e o mesmo vale para `x → x^(2^k)`. Cada um desses mapas cabe em quatro
tabelas de 16 entradas lidas por `vpshufb`, que é embaralhamento de registrador, **sem
acesso a memória indexado por valor secreto**. Os 15 quadrados viram 7 mapas lineares:
`x²`, `x⁸` no lugar de `sqn(·,3)` e `x¹²⁸` no lugar de `sqn(·,7)`.

| 8 rodadas, `-O3 -mavx2`, CPU fixa, 8 passadas intercaladas | Antes | Depois |
|---|---:|---:|
| Latência | 21,79 µs | **11,42 µs** |
| Ciclos por byte | 783 | **410** |
| Vazão | 2,80 MiB/s | **5,35 MiB/s** |

**Ganho de 1,91×.** Isto é otimização de implementação, **não** uma versão nova: a
especificação não muda, os vetores congelados continuam valendo e as saídas são idênticas.
Conferido: a S-box AVX2 bate com a referência escalar nos **65 536** valores possíveis, e
o núcleo produz as **512** mesmas saídas (1R a 8R, 64 entradas por contagem de rodadas) de
antes da mudança. O caminho escalar, sem AVX2, **não** foi alterado — é justamente contra
ele que a conferência exaustiva é feita.

### 3.2 Custo da correção: v5.2 contra v5.3 na mesma máquina

As duas versões do núcleo foram compiladas com a mesma linha de comando (`-O3 -mavx2`) e medidas na mesma CPU fixa, em 8 passadas **intercaladas** de 21 repetições. O núcleo da v5.2 foi tirado do ramo `main`. Roteiro: [`custo_pareado.sh`](../../ferramentas/medicao_v53/custo_pareado.sh).

| Rodadas | v5.2 (mediana) | v5.3 (mediana) | Custo | Pelo mínimo |
|---:|---:|---:|---:|---:|
| 8 | 21,77 µs | 21,79 µs | **+0,1 %** | −1,2 % |
| 4 | 10,94 µs | 10,94 µs | **0,0 %** | 0,0 % |

O custo é **nulo dentro da variação da medição**: o código da v5.3 difere do da v5.2 só na inicialização da tabela da MDS, e a rodada executa as mesmas operações. Esta comparação foi feita com a implementação **anterior** da S-box nas duas versões, para isolar a V53-M1; a otimização descrita logo abaixo veio depois e se aplica igualmente às duas. Dados: [`custo_v52_vs_v53.txt`](../../resultados/v5_3/custo_v52_vs_v53.txt) e [`custo_v52_vs_v53.jsonl`](../../resultados/v5_3/custo_v52_vs_v53.jsonl).

**Por que a V53-M2 foi retirada.** Uma versão intermediária da v5.3 tinha também a constante por palavra, e custava +1,4 % em 8R e +1,7 % em 4R sobre a v5.2, pela mediana. A ablação, que isola a escala de linhas, deu +0,2 % e +0,3 % ([`custo_ablacao_m1_m2.txt`](../../resultados/v5_3/custo_ablacao_m1_m2.txt)): quase todo o custo vinha das 32 multiplicações em GF(2¹⁶) por rodada da constante. Como a V53-M2 não removia nada que um ataque use (seção 2 de [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md)), foi retirada, e o custo medido acima é o da versão final.

**Uma tentativa anterior foi descartada.** A primeira rodada de uma comparação como esta foi feita com outra medição pesada rodando ao mesmo tempo, e as medianas saíram com +22 % e +15 %, enquanto os mínimos davam +1,6 % e +1,9 %. A diferença entre mediana e mínimo denunciou a interferência; a medição foi refeita com a máquina livre.

### 3.3 Camadas Python (referência pedagógica)

| Operação (8 rodadas) | Tempo por chamada |
|---|---:|
| Estado pré-SHA | ≈ 55 ms |
| API oficial, saída de 32 B | ≈ 55 ms |
| API oficial, saída de 64 B | ≈ 55 ms |
| Módulo de dupla chave (`refactor_public_output`) | ≈ 55 ms |
| Derivação das chaves de rodada | ≈ 11 µs |

O Python é cerca de 2 500 vezes mais lento que o núcleo C. **Não use a referência em Python para nada além de verificar vetores e estudar.**

### 3.4 Correção: paridade e detecção de falhas

| Compilação | Paridade C99 × Python | Falha injetada detectada, saída zerada |
|---|---:|---:|
| `-O3 -mavx2` | 126 / 126 | 24 / 24 |
| `-O2`, sem AVX2 | 126 / 126 | 24 / 24 |
| `-O0` | 126 / 126 | 24 / 24 |

As 126 entradas são os 6 vetores congelados mais 120 entradas aleatórias, em 1, 2, 4 e 8 rodadas. As 24 falhas são injeções em cada uma das rodadas 1 a 8, em 3 posições de palavra. O motor JavaScript do site concorda com o Python nos mesmos vetores (`site/testes/paridade.test.js`).

**O que não mostra:** que as implementações estão **corretas** em relação a uma especificação independente (elas concordam entre si e com os vetores). Falhas aplicadas **aos dois fluxos de forma idêntica** não são detectadas, por construção.

### 3.5 Tempo constante (TVLA, teste de Welch)

100 000 amostras por grupo, aquisição intercalada e aleatorizada, com aquecimento, 6 execuções independentes por teste, núcleo `-O3 -mavx2`, 8 rodadas. Limiar de reprovação: |t| > 4,5.

| Teste | |t| máximo (bruto) | |t| máximo (recorte de 1 % superior) |
|---|---:|---:|
| Estado fixo contra aleatório | 1,15 | 2,02 |
| Zeros contra uns | 1,81 | 3,50 |
| **Controle:** aleatório contra aleatório | 1,23 | 1,89 |

Nas 18 execuções o máximo de |t| bruto foi **1,96**, abaixo de 4,5. Com o recorte, uma execução do teste fixo contra aleatório (2,88) e duas de zeros contra uns (2,68 e 2,80) ficam acima do máximo do controle (1,15); as demais ficam entre 0,35 e 1,38. Nenhuma chega perto do limiar. Dois pontos de honestidade: o controle desta rodada saiu mais baixo que o da v5.2 (2,18), então o ruído desta VM varia entre medições; e, no teste fixo contra aleatório, 5 das 6 execuções têm sinal positivo, o que acontece por acaso em cerca de 22 % das vezes. **Nenhum vazamento detectável nesta máquina.** O código da v5.3 difere do da v5.2 só na inicialização da tabela da MDS, então não há operação nova que dependa de dado secreto.

**O que não mostra:** a sensibilidade desta VM é limitada pelo ruído, então um efeito muito pequeno poderia passar despercebido. Vale para este compilador, esta CPU e esta versão; **não** garante ausência de vazamento em outra microarquitetura, nem de canais laterais de cache fora do modelo (não houve medição com cache preparado por um adversário). O módulo Python **não** é tempo constante e não é alvo desta medição.

### 3.6 Wide-trail

Executado por `implementacao/analise_wide_trail.py`. **Igual à v5.2**, como esperado: a escala de linhas preserva a propriedade MDS e o número de ramificação 33 (prova em [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md)).

| Rodadas | S-boxes ativas (mínimo) | Limite diferencial de característica única | Correlação linear |
|---:|---:|---:|---:|
| 4 | 66 | 2^-924 | 2^-462 |
| 6 | 99 | 2^-1386 | 2^-693 |
| 8 | 132 | 2^-1848 | 2^-924 |

**O que não mostra:** vale para **uma** característica. Não soma trilhas e não é prova de segurança.

### 3.7 Qualidade antes e depois das correções

Executado por [`bateria_qualidade.py`](../../ferramentas/verificacao_correcoes_v53/bateria_qualidade.py) **nas duas versões**, com as mesmas sementes: os mesmos pares, diferenças e máscaras, de modo que a comparação é pareada. A v5.2 é carregada do ramo `main` (`--versao v52`). Antes de qualquer número, o motor vetorizado da bateria é conferido bit a bit contra a referência de cada versão: **30 de 30** casos nas duas, em 1, 2, 3, 4 e 8 rodadas. Dados: [`bateria_qualidade_v52.json`](../../resultados/v5_3/bateria_qualidade_v52.json) e [`bateria_qualidade_v53.json`](../../resultados/v5_3/bateria_qualidade_v53.json).

| Família | v5.2 | v5.3 |
|---|---|---|
| Diferencial-linear (262 144 pares por rodada; limiar de 4σ = 2/√n = 0,0039): maior viés por rodada | 1R 0,0052 · 2R 0,0023 · 3R 0,0010 · 4R 0,0012: alcance **1R** | 1R 0,0050 · 2R 0,0020 · 3R 0,0024 · 4R 0,0016: alcance **1R** |
| Integral/Square (2¹⁶ entradas variando a palavra 0) | soma zero nas 32 palavras em 1R e 2R; não nula nas 32 em 3R | igual |
| Avalanche em 8 rodadas (1 bit virado, 512 bits de saída, 4 096 amostras) | média 255,79, desvio 11,29, faixa 208 a 305 | média 255,95, desvio 11,43, faixa 216 a 304 |

O ideal da avalanche é média 256,0 e desvio 11,31. Com 4 096 amostras, o erro-padrão do desvio é cerca de 0,125, e os dois valores ficam dentro de 1 erro-padrão do ideal. Para ter uma medida mais firme, ela foi repetida com amostra 16 vezes maior e quatro chaves ([`avalanche_ampliada.py`](../../ferramentas/verificacao_correcoes_v53/avalanche_ampliada.py); erro-padrão do desvio 0,031, da média 0,044):

| 65 536 amostras por chave | v5.2 | v5.3 |
|---|---|---|
| Média, 4 chaves | 255,912 · 256,013 · 255,925 · 256,059 | 255,946 · 256,052 · 255,938 · 256,042 |
| Desvio, 4 chaves | 11,275 · 11,401 · 11,316 · 11,309 | 11,328 · 11,354 · 11,348 · 11,326 |
| Maior afastamento do desvio ideal | 2,8 erros-padrão | 1,3 erro-padrão |

**Nenhuma degradação medida** nas três famílias. (Uma versão intermediária, com a V53-M2, tinha dado desvio 11,57 na amostra pequena, 2,1 erros-padrão acima do ideal; a amostra ampliada mostrou flutuação. Essa versão foi retirada.) Dados: [`avalanche_ampliada_v52.json`](../../resultados/v5_3/avalanche_ampliada_v52.json) e [`avalanche_ampliada_v53.json`](../../resultados/v5_3/avalanche_ampliada_v53.json).

**Erros corrigidos antes da publicação.**

- A primeira execução da bateria rotulava o limiar como 4σ, mas o calculava como 4/√n, que é 8σ para a paridade de um bit (o desvio padrão da média é 0,5/√n). Com esse limiar errado, o alcance saía 0R. O cálculo foi corrigido para 2/√n.
- A coluna da v5.2 tinha saído, numa versão anterior desta página, de uma medição fora do repositório, e citava um viés de 0,0056 em 1R. A medição pela ferramenta do repositório, sobre o código do `main`, dá **0,0052**. O alcance (1R) não muda.

### 3.8 Ataque Square/Integral em 3 rodadas (reproduzido na v5.3)

Modelo: chave desconhecida, textos claros escolhidos, saída **pré-SHA** (64 B) observável. Alvo: a subchave equivalente da 3ª rodada, `k*₃ = rc₃ ⊕ M⁻¹·rk₃` (512 bits).

| Item | Resultado |
|---|---|
| Textos claros escolhidos | 131 072 (2 Λ-conjuntos de 2^16) |
| Palavras recuperadas, conferidas contra a subchave verdadeira | **32 / 32** (512 bits) |
| Tempo total | ≈ 5,9 s (4,3 s de consultas ao núcleo + 1,6 s de análise) |

A correção da v5.3 **não** afeta este ataque, e não era de esperar que afetasse: ele explora a propriedade integral, que depende da S-box e do número de rodadas, não da estrutura que foi removida. O ataque **não** se estende a 4 rodadas. Roteiro: [`ataque_square_3r.py`](../../ferramentas/medicao_v53/ataque_square_3r.py).

**O que não mostra:** a API pública (`diffuse_rsd_s_v5`) passa a saída por SHA-256 ou SHAKE256 e **não expõe** o estado pré-SHA; este ataque vale para quem o observa. Não diz nada sobre 8 rodadas.

### 3.9 Comparativo com o AES (harness de ataques automatizados)

"Alcance" é a maior rodada em que o ataque detecta o objeto. Os dados são da execução na v5.3 ([`r5_m1_resultados_v53.json`](../../resultados/v5_3/r5/r5_m1_resultados_v53.json), [`r5_m2_resultados_v53.json`](../../resultados/v5_3/r5/r5_m2_resultados_v53.json) e [`comparativo_linear.txt`](../../resultados/v5_3/medicao_local/comparativo_linear.txt)).

| Ataque | AES-128 (10R) | AES-256 (14R) | RSD-S v5.3 (8R) |
|---|---:|---:|---:|
| Integral / Square | 3R | 3R | **2R** |
| Diferencial e truncado | 2R | 2R | **1R** |
| Linear / Walsh, **máscaras genéricas** (N = 524 288, 64 máscaras) | 1R (z = 68,4) | 1R (z = 68,4) | **0R** (1R com z = 3,0, abaixo do limiar) |
| Linear / Walsh, máscaras que cancelam a MDS (1 S-box ativa) | n/a | n/a | 1R (z = 6,1; igual na v5.2) |
| Algébrico (grau não saturado) | 3R | 3R | 2R |
| Proxy de consulta quântica (QROM analógico) | 3R | 3R | 1R |

Os alcances da RSD-S são **iguais** aos da v5.2 em todas as linhas.

**Sobre a linha das máscaras estruturais.** As máscaras de saída são escolhidas como `(Mᵀ)⁻¹·(β na palavra j)`, o que cancela a camada linear inteira: a correlação medida em 1R é exatamente a de um par `(α, β)` de **uma única S-box** (|c| ≥ 2⁻⁷). Por isso o z é idêntico na v5.2 e na v5.3 (6,088). Essa linha **não mede a qualidade da MDS**; confirma só que uma rodada tem uma aproximação linear com uma S-box ativa, o que vale para qualquer SPN. Uma versão anterior deste documento a apresentava como detecção "desenhada para a MDS".

**O que não mostra:** o alcance mede o que **este harness** detecta, não segurança. O AES tem mais de 25 anos de criptoanálise pública e ataques mais fortes que o harness. Menos rodadas detectáveis pode significar difusão mais rápida, não maior segurança.

### 3.10 NIST SP 800-22 sobre a serialização de 64 B

O módulo de dupla chave e a função de *folding* **não mudaram** na v5.3 (`bandlimited_dual_key.py` é idêntico ao do ramo `main`). O resultado da v5.2 continua valendo para essa etapa: **10 de 10** testes principais e **12 de 12** estendidos em 1 024 000 bits ([`r3_metric2_nist_folding_20261122.json`](../../resultados/v5_sandbox/r3_metric2_nist_folding_20261122.json)), e `testes/test_r3_metric2_nist_folding.py` passa (4 de 4).

**O que não mostra:** a entrada do teste são **vetores sintéticos uniformes em ℤ₆₅₅₃₇**, não saídas do motor completo. É teste de sanidade estatística, não de segurança.

## 4. Suítes de teste

| Suíte | Resultado |
|---|---|
| Suíte determinística da CI (11 arquivos) | **94 de 94** |
| `testes/suite_testes_completa.py` (MDS, bijetividade, avalanche, ausência de linearidade, cobertura de bits) | **5 de 5** |
| Campanhas pytest: TVLA AVX2 (R3), QROM analógico (R4), margem endurecida, comparativo com o AES e red-team ofensivo (R5), mais a auditoria algébrica da MDS | **26 de 26** |
| Wide-trail (`implementacao/analise_wide_trail.py`) | 66, 99 e 132 S-boxes ativas em 4, 6 e 8 rodadas |
| Lote B de criptoanálise (`test_lote_b_cryptanalysis.py`) | incluído nos 94 da suíte da CI |
| Site (`npm run test:tudo`: paridade, glifos, feixe, E2E com rede zero e acessibilidade) | **52 de 52** |

## 5. Reproduzir

```bash
ferramentas/medicao_v53/executar_medicao.sh 2 resultados/v5_3/minha_medicao
```

```bash
python3 ferramentas/verificacao_correcoes_v53/reproduzir.py
```

```bash
python3 ferramentas/verificacao_correcoes_v53/bateria_qualidade.py --versao v53 resultados/v5_3/minha_bateria.json
```

```bash
python3 ferramentas/verificacao_correcoes_v53/auditoria_afirmacoes.py resultados/v5_3/minha_auditoria.json
```

O primeiro exige `gcc`, `python3`, `numpy` e `scipy`, e leva cerca de 4 minutos. O custo pareado contra a v5.2 tem roteiro próprio, `ferramentas/medicao_v53/custo_pareado.sh` (cerca de 2 minutos). A bateria leva cerca de 4 minutos por versão (`--versao v52` mede a v5.2 do ramo `main`). Fixe a CPU (o primeiro argumento) e feche outros programas: a seção 3.2 mostra o que acontece quando não se faz isso. **Seus números vão diferir.** Compare a ordem de grandeza e as conclusões, não o último dígito.
