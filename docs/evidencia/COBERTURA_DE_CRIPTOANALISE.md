# Cobertura de criptoanálise

O que já foi tentado contra a RSD-S, com o resultado e a fonte. Todos os números são do projeto, na linha v5.1 salvo indicação, e **não substituem revisão externa**.

As seis últimas linhas da tabela são famílias abertas na v5.3, que não constavam das campanhas anteriores. Duas delas encontraram estrutura explorável e levaram à correção V53-M1 ([`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md)). Doze dessas famílias foram rodadas de novo contra as **duas** versões, pareadas, em [`ATAQUES_PAREADOS_V52_V53.md`](../arquivo/ATAQUES_PAREADOS_V52_V53.md): 5 a favor da v5.3, 7 empates, nenhuma a favor da v5.2.

## Ataques tentados

| Família | Resultado | Fonte |
|---|---|---|
| **Diferencial e linear sobre a S-box** | Uniformidade diferencial 4 (p ≤ 2^-14); não linearidade 32512, \|W\| máx. 512; grau 15; 0 pontos fixos. Recalculado por outro caminho e confere: [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md) §2 | `resultados/v5_sandbox/lote_b_cryptanalysis_report.md` |
| **Wide-trail** | Mínimo de 66, 99 e 132 S-boxes ativas em 4, 6 e 8 rodadas; limite de característica única 2^-1848. O número de ramificação 33 de que isso depende é **verificado**, não suposto: [`MDS_E_WIDE_TRAIL_VERIFICADO.md`](MDS_E_WIDE_TRAIL_VERIFICADO.md) | `implementacao/analise_wide_trail.py` |
| **Algébrico (bilinear da v4)** | Quebrava a v4 em 25 ms; **bloqueado** pela camada afim da v5 | `lote_b_cryptanalysis_report.md` |
| **Algébrico e integral em rodadas reduzidas** | 1R quebrada em 0,244 s; **3R quebrada** por Square/Integral (131 072 entradas; ≈ 6 s, **reproduzido na v5.3**); 4R destrói a propriedade | `lote_b_cryptanalysis_report.md`, [`MEDICOES_V5_3.md`](MEDICOES_V5_3.md) |
| **Integral/Square (harness R5)** | Detectado até 2R; margem de 6R sobre 8R (reexecutado na v5.3) | `docs/evidencia/CONSOLIDADO_R5.md`, [`MEDICOES_V5_3.md`](MEDICOES_V5_3.md) |
| **Linear / Walsh** | Máscaras genéricas: 0R (z = 3,0 na v5.3; 2,8 na v5.2), contra 1R no AES. Máscaras que cancelam a MDS: 1R (z = 6,1), mas isso mede **uma única S-box** (a máscara de saída é `(Mᵀ)⁻¹·β`) e não a MDS; o z é idêntico nas duas versões | [`MEDICOES_V5_3.md`](MEDICOES_V5_3.md) |
| **Boomerang** | Sonda alinhada: 500/500 em 1R, 0/500 em 2R a 4R | `resultados/v5_sandbox/r5_m4_red_team_offensive.md` |
| **Diferencial impossível e MitM** | Diferencial impossível de 2R (0/8192) violado em 3R; barreira de MitM com dependência total | `r5_m4_red_team_offensive.md` |
| **Slide e chave relacionada** | Distâncias de Hamming normalizadas em torno de 0,49 a 0,50 | `r5_m4_red_team_offensive.md` |
| **DFA (falha injetada)** | Recuperava a subchave final da v4 com 64 falhas; detectado na v5.1; contornado em `R-1` (RT-F2-01), corrigido na v5.2 | `RELATORIO_M4_ATAQUES_SOBRE_A_V4.md`, `r5_m4_red_team_offensive.md` |
| **Tempo e cache (TVLA)** | v4: \|t\| = 42 e 817 (vazava); núcleo C99 da **v5.2**: máx. \|t\| = 2,30 em 36 execuções (3 testes × 6, na medição e na réplica) de 100 000 amostras por grupo, contra 2,18 do controle | `r3_metric4_avx2_tvla_20261122.md` (v4/v5.1), [`MEDICOES_V5_3.md`](MEDICOES_V5_3.md) (v5.2) |
| **Reticulados (LLL, Kannan, CVP) no módulo de dupla chave** | Controle positivo recuperado; modo endurecido: 0 de 3 recuperações | `lote_a_lattice_report.md` |
| **Reuso de `n_sess` no módulo de dupla chave** | v5.0 vazava a diferença de estados privados; v5.1 com SIV: 0 de 1000 vazamentos | `lote_a_lattice_report.md`, `r3_metric1_siv_z65537_20261122.md` |
| **Aleatoriedade (NIST SP 800-22)** | 10/10 na saída pública de 64 B; a serialização antiga de 3 B/palavra falhava 9/10 | `lote_a_lattice_report.md`, `r3_metric2_nist_folding_20261122.md` |
| **Concorrência (ThreadSanitizer)** | Corrida em `init_cauchy_mds()` (RT-F2-02); corrigida na v5.2 | `r5_m4_red_team_offensive.md` |
| **Fuzzing de fronteira da API** | 41 de 41 casos tratados | `r5_m4_red_team_offensive.md` |
| **SAT/SMT** | Modelos de 1 rodada e de camadas da 2ª rodada; **não** cobrem 8 rodadas | `ferramentas/`, `implementacao/` |
| **Subespaço invariante** | **Encontrado na v5.2:** o subespaço diagonal V = {(v, …, v)} sobrevivia à S-box, à constante de rodada e à MDS; só a subchave o quebrava. Uma subchave em V tem probabilidade 2^-496 (31 palavras iguais à primeira; 0 de 16 000 subchaves sorteadas). Um subespaço de coordenadas não pode ser invariante pela MDS, porque toda coluna dela tem as 32 entradas não nulas. **Corrigido na v5.3** (V53-M1 basta; V53-M2 reforça) | [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md), `auditoria_afirmacoes.py` |
| **Estrutura algébrica da MDS** | **Encontrado na v5.2:** as 32 somas de linha valiam 0x1731, logo (1, …, 1) era autovetor; polinômio característico x^32 + 0xb54c = (x + 0x1731)^32, com 2 de 33 coeficientes não nulos; um único autovalor, autoespaço de dimensão 1, M + λI nilpotente de índice 32 e M^32 = 0xb54c·I. A permutação de colunas da v5.1 não podia corrigir isso: permutar colunas não altera soma de linha. **Corrigido na v5.3** (V53-M1): 32 somas distintas, 33 de 33 coeficientes, 2 autovalores em GF(2^16), nenhuma potência escalar até k = 256. **Continua estruturada:** é uma Cauchy escalada, e M^-1 = Mᵀ·D' com D' diagonal | [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md), `testes/test_r3_metric3_mds_algebra.py`, `auditoria_afirmacoes.py` |
| **Simetria de permutação de palavras e auto-similaridade** | **Encontrado na v5.2, não documentado antes:** a busca exata acha uma permutação de palavras que comuta com a MDS, `σ(i) = i ⊕ 16`; com subchaves de rodada independentes, a cifra de 8 rodadas satisfaz `E_{σK}(σx) = σ·E_K(x)` (40 de 40) e o subespaço de 256 bits `Fix(σ)` é invariante com subchaves fracas (40 de 40). Com a agenda HMAC, a probabilidade de subchaves nessa classe é 2^-2304: não explorável. O relatório R3 da v5.1 dizia que os atalhos de reflexão estavam eliminados; isso valia só para as subchaves reais. **Na v5.3:** nenhuma permutação comuta com a MDS. A constante por palavra (V53-M2) sozinha **não** remove a simetria (40 de 40 com a relação de subchaves ajustada). A busca cobre só permutações de palavras, não outras transformações lineares | [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md), `simetrias_e_chaves_fracas.py` |
| **Simetria da constante de rodada** | **Encontrado na v5.2:** em qualquer SPN desta forma, a contribuição da constante depois da MDS, M·c, pode ser somada à subchave (conferido no núcleo de referência das duas versões: 20/20 em 8 rodadas e 8/8 em 1, 2 e 4). Na v5.2 esse deslocamento era **uniforme** (216 de 216) e não quebrava a simetria diagonal. **Na v5.3**, a escala de linhas da MDS (V53-M1) torna o deslocamento não uniforme: 0 de 216. Uma constante por palavra (V53-M2) foi medida e retirada: não remove simetria nenhuma, só desloca a classe de chaves fracas | [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md), `auditoria_afirmacoes.py` |
| **Diferencial-linear** | Alcance **1R** na v5.3: viés acima do limiar de 4σ só em 1 rodada, nada em 2R, 3R e 4R, com 262 144 pares por rodada. Coerente com boomerang (1R) e integral (2R). Medido também na v5.2, com a mesma ferramenta e as mesmas sementes ([`MEDICOES_V5_3.md`](MEDICOES_V5_3.md), §3.7) | `ferramentas/verificacao_correcoes_v53/bateria_qualidade.py` |
| **Invariância de subcorpos e rotacional** | A S-box **não** leva nenhum elemento de subcorpo para dentro do subcorpo: 0 de 4 em GF(2²), 0 de 16 em GF(2⁴), 0 de 256 em GF(2⁸) (a inversão sozinha preserva os três). A camada afim A16 é circulante e **comuta** com rotação de 1 bit; a S-box inteira comuta em só 2 dos 65 536 pontos, e a inversão em 3 | `auditoria_afirmacoes.py` |
| **Correlação do *cast* GF(2^16) → ℤ₆₅₅₃₇** | A passagem entre os dois mundos **tem** correlação alta, e isso está medido: entre máscara de bits em F₂ e caractere aditivo módulo 65537, o máximo exato é **0,636629 ≈ 2/π**, atingido pelos 32 caracteres ±2ⁱ; o pior caractere ainda admite máscara com 0,104508 = 2^-3,26; a mediana é 0,1656. Fórmula fechada conferida contra a DFT direta (erro 2·10⁻¹⁴). Não há homomorfismo não trivial de (F₂¹⁶, ⊕) em (ℤ₆₅₅₃₇, +), nem de GF(2¹⁶)* em ℤ₆₅₅₃₇* ou em (ℤ₆₅₅₃₇, +); de (F₂¹⁶, ⊕) em (ℤ₆₅₅₃₇*, ×) há: x ↦ (−1)^{a·x}. No modo endurecido, o que protege é e_priv, não o *cast* | `auditoria_afirmacoes.py` |

## O que o projeto reconhece como não coberto

- **Revisão independente externa**: nenhuma.
- **Ataques de rodada completa**: nada foi provado nem refutado para 8 rodadas além dos limites de característica única.
- **Soma de trilhas e *clustering* diferencial/linear** em rodadas altas.
- **Ataques quânticos específicos** à estrutura (além dos limites genéricos) e à derivação de chaves.
- **Chave relacionada em modelo forte**, **multi-chave** e **multi-sessão em larga escala**.
- **Canais laterais em outras plataformas**, compiladores e microarquiteturas, e na v5.3 em particular.
- **Falhas coordenadas** nos dois fluxos do Anti-DFA.
- **Reprodutibilidade numérica** da matriz `B` em `float64` entre plataformas.
- **Prova** de que o *cast* GF(2^16) → ℤ₆₅₅₃₇ não introduz linearidade explorável: há a medição exata da correlação acima e a lista dos homomorfismos possíveis, mas **não** há prova de segurança da composição.
- **Modo cru** `linear_bandlimited_raw`: não tem proteção nenhuma, por construção. Devolve `B·s mod q` sem ruído, e o estado pré-SHA inteiro sai por `B⁻¹` (5 de 5). É a linha de base de ablação, não um modo de uso.
- **Invariantes não lineares** além dos subespaços lineares e dos subcorpos testados acima.
- **Busca automatizada de subespaços invariantes** a partir de sementes arbitrárias; o que foi feito foi verificação dirigida dos candidatos que a estrutura sugeria.
- **Propriedade de divisão por bit com MILP.** O limite de grau foi feito e está em [`GRAU_E_PROPRIEDADE_DE_DIVISAO.md`](GRAU_E_PROPRIEDADE_DE_DIVISAO.md), mas a propagação por bit, que às vezes vê mais, está fora de alcance aqui: a tabela de trilhas de divisão de uma S-box de 16 bits tem até 2^32 entradas, e a camada linear densa de 512×512 daria cerca de 262 144 variáveis binárias por rodada. A propagação por palavra também não foi feita, por não haver regra de camada MDS que eu conseguisse verificar.
- **Independência das subchaves**, que o limite de wide-trail supõe. A agenda real expande 256 bits de semente em 4608 bits de subchave (9 × 512), então a suposição é modelo, não fato; as 512 tuplas testadas não mostraram estrutura, o que não é o mesmo que independência. O espaço de chaves efetivo é o da semente: **256 bits**.

## Famílias abertas na bateria ampla

Doze famílias novas, nenhuma repetida das anteriores, pareadas contra as duas versões com as
mesmas sementes. Detalhe e números em [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md).

| Família | Resultado | Fonte |
|---|---|---|
| **Bumerangue / yoyo** | Nenhum retorno em 4096 quartetos por contagem, em 2R, 3R e 4R, contra 2^-512 ao acaso. Exigiu a inversa da cifra, implementada e conferida (`E⁻¹(E(x)) = x`) | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B6 |
| **Soma zero de ordem superior** | Alcance **2R** em bits, com cubos de dimensão até 17 em Python e até 32 no núcleo C99 (4 294 967 296 estados, duas palavras inteiras ativas), em três colocações. Igual nas duas versões; confirma em bits o alcance que o integral dava em palavras | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B4 |
| **Avalanche estrito (SAC)** | Matriz completa de 512×512 em 8 rodadas: média 0,5000; 13 (v5.2) e 11 (v5.3) células acima de 4σ contra **16,2 esperadas pela binomial exata** — abaixo do esperado, não acima | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B7 |
| **Avalanche sobre a semente da chave** | Vira 1 bit dos 256 da semente e refaz a agenda HMAC: peso de Hamming 256,9 ± 10,6 (v5.2) e 255,2 ± 11,5 (v5.3), contra 256,00 ± 11,31 esperado | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B8 |
| **Rotacional-XOR na cifra completa** | 0 de 64 nas 8 rodadas, nas duas versões, girando entrada, subchaves e constantes | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B9 |
| **Pontos fixos e ciclos de ordem 2** | Nenhum `E(x) = x` nem `E(E(x)) = x` em 4096 amostras; coincidências palavra a palavra batem com as 2,0 esperadas | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B10 |
| **Agenda de chaves** | 512 sementes: nenhuma colisão na tupla de 9 subchaves; viés máximo de bit 2,53σ; distância entre rodadas a 2,47σ de 256 nos 36 pares. **Verificado: a agenda é idêntica nas duas versões (32/32)** | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B11 |
| **Barreira de extensão do Square a 4R** | `M` e `M⁻¹` têm **zero** entradas nulas, logo desfazer uma palavra da última rodada exige as 32 palavras da subchave: a extensão custaria 2^512, não 2^16 por palavra | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B12 |
| **Número de ramificação medido** | 33 confirmado em 1R por medição. Os mínimos de 31 em 2R e 3R são coincidência: **1,00 palavra nula esperada ao acaso** em 2048 amostras | [`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B5 |

## Como acrescentar um resultado

Abra uma issue com o modelo "Cryptanalysis finding" ([`docs/DESAFIO.md`](../DESAFIO.md)). Resultados reproduzíveis entram nesta tabela com crédito a quem os produziu.
