# RT-F2-06: registradores e pegada de cache

O achado `RT-F2-06`, de severidade Baixa, estava aberto desde a revisão ofensiva da v5.1 e juntava
duas coisas diferentes num item só:

1. o núcleo emite `vzeroupper`, que zera só a metade alta dos registradores `ymm`, e **não** zera
   `xmm0..15` antes de retornar;
2. a tabela `CAUCHY_BIT_BASIS` ocupa 32 KiB e, dizia o achado, "o cache L1D inteiro".

São problemas de natureza distinta e foram tratados separadamente. **A primeira metade está
corrigida. A segunda foi quantificada, teve a mitigação construída e medida, e a mitigação não foi
adotada** — pelo motivo que a medição mostra.

Ferramentas: [`sonda_registradores.c`](../../ferramentas/verificacao_correcoes_v53/sonda_registradores.c)
e [`estudo_pegada_mds.sh`](../../ferramentas/verificacao_correcoes_v53/estudo_pegada_mds.sh).
Dados: [`resultados/v5_3/rt_f2_06_registradores_e_pegada.json`](../../resultados/v5_3/rt_f2_06_registradores_e_pegada.json).

---

## 1. Registradores: corrigido

### O vazamento, medido

A sonda despeja `xmm0..15` por assembly em linha **imediatamente** depois do retorno do núcleo,
sem nenhuma chamada no meio que pudesse sujá-los, e procura material conhecido. Antes da correção:

| O que | Quanto |
|---|---:|
| Bytes não nulos em `xmm0..15` | **160 de 256** |
| Palavras do **estado final pré-hash** presentes | **16 de 32** |
| Palavras de estado intermediário (1R a 7R) | 0 |
| Palavras de subchave | 0 |

O que fica é o estado final do SPN, e isso importa: esse estado **não é público**. A primitiva
completa o passa por um hash final, e é a saída do hash que sai. Quem conseguisse ler os
registradores depois da chamada — código no mesmo espaço de endereçamento, um tratador de sinal,
um despejo de memória — levaria 256 bits do estado pré-hash de graça.

Vale registrar que nenhuma rodada intermediária vaza: a limpeza de pilha por `secure_wipe`, que já
existia, cobre isso. O buraco era só nos registradores.

### A correção

`vzeroall` antes do retorno, precedido de barreira de memória para garantir que a escrita de
`out_state` já aconteceu (`vzeroall` não é barreira, e sem ela o compilador poderia adiar o
armazenamento). Depois:

| O que | Antes | Depois |
|---|---:|---:|
| Bytes não nulos | 160 | **0** |
| Palavras do estado presentes | 16 | **0** |

Saída bit a bit inalterada (`4cbb b590 ec35 edda ...`). Paridade C↔Python **126/126** nas três
compilações, falhas detectadas zeram a saída **24/24**. Compila limpo com `-Wall -Wextra
-Wpedantic` em `-O3 -mavx2`, `-O3` escalar e `-O0`.

**Custo: −0,14 %**, contra um espalhamento de 1,90 % da própria linha de base. Ou seja: grátis, uma
instrução por chamada de núcleo de 11 µs.

**Limite declarado.** Isto cobre os registradores vetoriais. Os registradores de uso geral do
caminho escalar continuam não zerados: não há maneira portátil de fazê-lo em C sem presumir a ABI,
e tentar quebraria o compilador. O achado, portanto, não está fechado por inteiro — está fechado na
parte que dá para fechar com as ferramentas disponíveis.

O teste `test_06` da suíte ofensiva mudou de papel: antes **confirmava** o achado (afirmava que
`vzeroall` não era emitido), agora **guarda a correção** contra regressão.

---

## 2. Pegada de cache: quantificada, mitigação medida, não adotada

### Primeiro, o que isto não é

`CAUCHY_BIT_BASIS` é indexada por `j`, `bit` e `i`, que são **contadores de laço**. A tabela
inteira é percorrida na mesma ordem a cada camada MDS, qualquer que seja a entrada. **Não há acesso
indexado por valor secreto, logo não há vazamento de padrão de acesso.** Um atacante com
Prime+Probe aprende que a RSD-S rodou; não aprende nada sobre a chave. É interação de desempenho e
de isolamento, não canal lateral de dados.

Uma correção de fato ao enunciado do achado: ele diz que a tabela "ocupa o cache L1D inteiro", o
que vale para os 32 KiB clássicos da Intel. A máquina desta medição tem **L1D de 48 KiB** por
núcleo, e a tabela ocupa dois terços. A afirmação depende da microarquitetura e não é universal.

### Quanto custa a quem chama

O teste de poluição dá ao chamador um conjunto de trabalho próprio, percorrido por perseguição de
ponteiro em ordem aleatória (uma linha de cache por passo, para derrotar o prefetcher), e cronometra
**só a travessia do chamador**; a chamada ao núcleo fica fora da região cronometrada, de modo que o
único efeito dela é poluir o cache.

| Conjunto do chamador | Atraso com tabela de 32 KiB | Atraso com variante de 2 KiB |
|---:|---:|---:|
| 8 KiB | +6,0 % | −7,6 % |
| 16 KiB | **+11,8 %** | +1,6 % |
| 32 KiB | **+13,6 %** | +2,2 % |
| 48 KiB | **+17,4 %** | −2,6 % |

A tabela de 32 KiB atrasa de verdade o conjunto de trabalho de quem chama, de 6 % a 17 %, e o efeito
cresce com o conjunto. A variante de 2 KiB fica em torno de zero, dentro do ruído, nas quatro
medidas.

### A mitigação construída

Como `CAUCHY_BIT_BASIS[j][bit][i] = M[i][j] · 2^bit`, dá para guardar **só as 32 colunas de `M`**
(2048 bytes) e derivar as 16 potências por duplicação em `GF(2^16)` dentro dos registradores —
`x << 1` com redução condicional por máscara, sem desvio e sem leitura de memória. Redução de
pegada: **16×**.

Paridade conferida antes de medir: **1600 de 1600** saídas idênticas, de 1 a 8 rodadas, 200 casos
por rodada.

| | Tabela de 32 KiB | Variante de 2 KiB |
|---|---:|---:|
| Latência de 8 rodadas | **11,37 µs** | 17,12 µs |
| Ciclos por byte | 408 | 615 |
| Vazão | 5,37 MiB/s | 3,55 MiB/s |

**A variante custa 1,51× em latência.**

### Por que não foi adotada

O núcleo pagaria **+51 % na própria latência** — 5,7 µs absolutos por chamada — para poupar de 6 % a
17 % do tempo de travessia do conjunto de trabalho de quem chama, que no teste é da ordem de
centenas de nanossegundos. Para qualquer chamador cujo trabalho não domine esmagadoramente a
chamada, o negócio é ruim. O padrão fica como está.

Fica registrada e reproduzível, num só comando, para quem tiver o compromisso invertido: sistemas
embarcados com L1D pequeno, ou código que divida um núcleo com um processo sensível a latência de
cache. A medição está aqui para que essa escolha seja informada em vez de adivinhada.

---

## 3. O que continua aberto

- **Registradores de uso geral** no caminho escalar, pelo motivo da seção 1.
- **A escolha da tabela** continua sendo um compromisso, não uma solução: nenhuma das duas opções é
  boa nos dois eixos ao mesmo tempo. Uma terceira via — tabela intermediária, por exemplo 8 KiB com
  4 potências armazenadas e 2 duplicações por passo — não foi medida.
