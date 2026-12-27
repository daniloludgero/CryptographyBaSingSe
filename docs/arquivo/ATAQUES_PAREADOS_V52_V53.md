# Tabela de ataques: RSD-S v5.2 contra v5.3, medida

Doze famílias de ataque rodadas contra as **duas versões**, com as mesmas chaves, os mesmos
pares, as mesmas máscaras e os mesmos Λ-conjuntos. A comparação é pareada: a diferença,
quando existe, é da versão e não da amostra.

- Ferramenta: [`ferramentas/verificacao_correcoes_v53/ataques_pareados.py`](../../ferramentas/verificacao_correcoes_v53/ataques_pareados.py)
- Dados brutos: [`resultados/v5_3/ataques_pareados.json`](../../resultados/v5_3/ataques_pareados.json)
- A v5.2 é lida do ramo `main`; a v5.3, da árvore de trabalho.
- Antes de qualquer ataque, o motor vetorizado é conferido bit a bit contra a referência
  oficial de cada versão, em 1, 2, 3, 4 e 8 rodadas: **30/30 na v5.2 e 30/30 na v5.3**.
  Sem o acerto, o programa não mede nada.
- Tempo total: cerca de 6 minutos.

A coluna **melhor** é a ótica do defensor: "empate" quer dizer que o ataque funciona
igualmente bem nas duas versões.

## A tabela

| # | Ataque | O que mede | v5.2 (`main`) | v5.3 | Melhor |
|---|---|---|---|---|---|
| A1 | Distinguidor integral / Square | Maior nº de rodadas com soma XOR nula sobre um Λ-conjunto de 2¹⁶ | **2 rodadas** (3R e 4R: 32/32 palavras com soma não nula) | **2 rodadas** (idem) | empate |
| A2 | **Square: recuperação de subchave em 3 rodadas** | Bits da subchave equivalente da 3ª rodada recuperados com 2·2¹⁶ textos claros escolhidos | **512 de 512 bits**, 32/32 palavras com candidato único e correto, 6,1 s | **512 de 512 bits**, 32/32, 6,2 s | empate |
| A3 | Distinguidor diferencial-linear | Maior viés sobre 2¹⁸ pares; limiar de 4 σ = 0,003906 | **1 rodada** (1R 0,005177; 2R 0,002312; 3R 0,001030; 4R 0,001225) | **1 rodada** (1R 0,004990; 2R 0,001984; 3R 0,002365; 4R 0,001598) | empate |
| A4 | Diferencial truncado (1 palavra ativa) | Palavras de saída que ficam sem diferença, contra o esperado ao acaso | mínimo 32/32 palavras ativas em 1R; colisões em 2R e 3R dentro do acaso (z ≤ 0,71) | idem (z ≤ 0,71) | empate |
| A5 | Algébrico de 1 rodada | Recuperar `rk[1]` inteira, com `rk[0]` conhecido, usando 1 consulta | **8/8** | **8/8** | empate |
| A6 | **Subespaço invariante: diagonal de 16 bits** | O estado diagonal `(v,…,v)` sobrevive a 8 rodadas, com subchaves fracas e independentes? | **40/40 — invariante** | **0/40** | **v5.3** |
| A7 | **Subespaço invariante `Fix(σ)` de 256 bits** | Idem, para o subespaço fixo da permutação de palavras que comuta com a MDS | **40/40 — invariante** | **não se aplica: não existe tal permutação** | **v5.3** |
| A8 | **Auto-similaridade (chave relacionada)** | `E_{σK}(σx) = σ·E_K(x)` em 8 rodadas, com subchaves independentes | **40/40 — vale** | **não se aplica** | **v5.3** |
| A9 | Deslizamento (*slide*) | Duas rodadas com a mesma subchave **e** a mesma constante, em 5 600 pares de rodadas | 0 pares — impossível | 0 pares — impossível | empate |
| A10 | Rotacional | A rodada comuta com rotação de 1 bit por palavra, girando chave e constante junto? | **0/64** | **0/64** | empate |
| A11 | **Potência escalar da camada linear** | Menor `k ≤ 256` com `Mᵏ = c·I` | **k = 32** | **nenhum até 256** | **v5.3** |
| A12 | **Autovetor trivial** | `(1,…,1)` é autovetor de `M`? Somas de linha distintas | **é autovetor**; 1 soma de linha distinta de 32 | **não é**; 32 somas distintas | **v5.3** |

**Placar: 5 famílias a favor da v5.3, 7 empates, nenhuma a favor da v5.2.**

## Como ler isso

**A v5.3 nunca sai pior.** Em nenhuma das doze famílias um ataque funciona melhor contra a
v5.3 do que contra a v5.2. Isso não era óbvio de antemão: escalar as linhas da MDS podia ter
piorado as propriedades diferenciais ou lineares, e não piorou.

**Onde a v5.3 ganha é uma família só, a estrutural.** A6, A7, A8, A11 e A12 são cinco faces
da mesma coisa: na v5.2, as 32 linhas da matriz tinham a mesma soma, e disso saíam o
autovetor trivial, a potência escalar `M³² = 0xb54c·I`, a permutação `σ(i) = i ⊕ 16` que
comutava com a matriz, e os dois subespaços invariantes. A escala de linhas corta a raiz, e
as cinco caem juntas.

**Essas cinco vitórias valem no modelo de subchaves independentes, não com a chave real.**
Os ataques A6, A7 e A8 precisam que as subchaves caiam numa classe estreita. Com a agenda
real por HMAC-SHA256, a chance é 2⁻⁴⁹⁶ por subchave na diagonal e 2⁻²⁵⁶ por subchave em
`Fix(σ)` — 2⁻²³⁰⁴ para as nove subchaves de 8 rodadas. **Nenhum desses ataques era
explorável na v5.2 com a chave real.** O que a v5.3 remove é estrutura, não um ataque.

**Os ataques que de fato funcionam continuam funcionando igual.** O mais forte da tabela, de
longe, é o A2: 512 bits de subchave recuperados em 6 segundos, nas duas versões, com 131 072
textos claros escolhidos. Nenhuma das correções da v5.3 o toca, porque ele usa a propriedade
integral da S-box e da difusão, que não mudou. O mesmo vale para o A5 e para o alcance dos
distinguidores. A margem declarada — 8 rodadas contra um alcance de 2 a 3 — é a mesma nas
duas versões.

A conclusão honesta é a que o `README` já traz: **endurecimento estrutural, sem melhoria de
segurança demonstrada**. A tabela mede isso em vez de afirmar.

## O que a tabela não mostra

- **Nenhum ataque de 8 rodadas.** Tudo que funciona aqui funciona em 1, 2 ou 3 rodadas. A
  tabela não diz nada sobre a cifra completa, nem na v5.2 nem na v5.3.
- **Não é uma busca por ataques novos.** São famílias conhecidas, instanciadas contra esta
  primitiva. Um ataque fora dessas doze famílias não aparece aqui.
- **Canal lateral fica de fora.** Tempo, cache e falhas têm medição própria em
  [`MEDICOES_V5_3.md`](../evidencia/MEDICOES_V5_3.md), §3.5 e §3.6.
- **Os tamanhos de amostra são modestos** em A4 (4 096 pares), A6–A8 (40 casos), A9 (5 600
  pares de rodadas) e A10 (64 casos). Servem para separar "vale sempre" de "nunca vale",
  que é o que está em jogo nessas famílias; não servem para medir um viés pequeno.
- **A3 mede a S-box através de uma máscara**, não a camada linear. O viés de 1 rodada é
  quase o mesmo nas duas versões porque é a mesma S-box.
- **O módulo de dupla chave em ℤ₆₅₅₃₇ não entra.** Esta tabela é só da RSD-S.

## Reprodução

```bash
python3 ferramentas/verificacao_correcoes_v53/ataques_pareados.py
```

Precisa de `numpy` e de `git` (para ler a v5.2 do ramo `main`). A saída vai para
`resultados/v5_3/ataques_pareados.json`. As famílias A6–A8 e A10 usam chaves aleatórias de
verdade, então os números dessas linhas variam de execução para execução; os veredictos
(40/40 contra 0/40, 0/64) não variam.
