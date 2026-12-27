# Arquivo — registro, não documentação vigente

> [!IMPORTANT]
> **Nada nesta pasta descreve a versão em uso.** A versão vigente é a **RSD-S
> v5.3**, e o que vale sobre ela está na [folha de verificação](../../FOLHA_DE_VERIFICACAO.md),
> na [especificação](../../especificacao/ESPECIFICACAO_V5_3.md) e em
> [`docs/evidencia/`](../evidencia/). Os documentos aqui descrevem versões que
> não existem mais, e alguns deles contêm afirmações que depois se mostraram
> erradas. O texto original foi mantido, inclusive onde errou.

## Por que isto não foi apagado

Parte do que a v5.3 prova é **relativa**. "Nenhuma das trinta e três famílias de
ataque saiu pior do que na versão anterior" é uma afirmação sobre a versão
anterior: sem ela no repositório, ninguém pode conferir. O mesmo vale para o
custo de `+0,1 %` da correção da MDS e para a prova de que os cinco achados de
severidade Alta e Média foram de fato fechados — essa prova **executa** o exploit
antigo contra o código novo, e para isso o exploit antigo tem de existir.

É também o que os repositórios de referência fazem. O ML-KEM mantém as
especificações das rondas 1, 2 e 3 do processo do NIST e os ataques aos
parâmetros antigos. O racional de projeto do Rijndael está publicado inteiro. O
repositório do SIKE ainda documenta a própria quebra. A credibilidade de uma
primitiva vem do registro, não de parecer que nunca errou.

## O que está aqui

| Documento | O que é |
| :--- | :--- |
| [`CORRECOES_V5_2.md`](CORRECOES_V5_2.md) | Os 9 achados da revisão ofensiva e a prova de que os 5 de severidade Alta e Média foram fechados, executando o exploit da v5.1 contra o código novo. |
| [`CORRECOES_V5_3.md`](CORRECOES_V5_3.md) | A simetria algébrica da camada linear que a v5.3 corrigiu, e a remediação que foi implementada, medida e **retirada** por não remover nada que um ataque use. |
| [`ATAQUES_PAREADOS_V52_V53.md`](ATAQUES_PAREADOS_V52_V53.md) | Doze famílias de ataque rodadas contra as duas versões com as mesmas chaves, os mesmos pares e os mesmos Λ-conjuntos. |
| [`BATERIA_AMPLA_V52_V53.md`](BATERIA_AMPLA_V52_V53.md) | Mais doze famílias, nenhuma repetida, igualmente pareadas. |
| [`MEDICOES_V5_2.md`](MEDICOES_V5_2.md) | As medições da versão anterior, em outra CPU. Não são comparáveis com as atuais. |
| [`CONSOLIDADO_R5.md`](CONSOLIDADO_R5.md) | O consolidado da campanha R5, que levou à revisão ofensiva. |
| [`REDUCAO_QROM_RASCUNHO_V5_1.md`](REDUCAO_QROM_RASCUNHO_V5_1.md) | O rascunho de redução QROM da linha v5.1, substituído pelo [da v5.3](../../especificacao/REDUCAO_QROM_RASCUNHO_V5_3.md). |
| [`historia/`](historia/) | A narrativa do projeto desde a v0, com os erros incluídos. Os relatórios da v4 trazem nota de leitura crítica no topo. |

Os vetores congelados das versões anteriores continuam em
[`testes/vetores_v52.json`](../../testes/vetores_v52.json) e
[`testes/vetores_v4.json`](../../testes/vetores_v4.json). Eles **não** reproduzem
com o código atual — as saídas da v5.3 são diferentes de propósito.
