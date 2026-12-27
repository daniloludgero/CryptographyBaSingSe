# Garantias e limites

Esta página lista o que o projeto afirma, com que base, e o que isso **não** garante. Leia junto com o [objetivo e modelo de ameaça](OBJETIVO_E_MODELO_DE_AMEACA.md).

## Classes de evidência

| Marca | Significado |
|---|---|
| **Documentada** | Vem de especificação, padrão ou literatura citada |
| **Observada** | Medida ou executada pelo projeto, com comando reproduzível |
| **Inferida** | Conclusão do projeto a partir de outras evidências |
| **Desconhecida** | O projeto não sabe |

## Tabela

| Afirmação | Classe | O que **não** garante |
|---|---|---|
| As implementações Python, C99 e JavaScript produzem as mesmas saídas nos 6 vetores v5.3 | Observada | Que a construção é segura; apenas que as implementações concordam |
| A S-box tem uniformidade diferencial 4, nenhum ponto fixo e grau 15 | Observada | Segurança da primitiva completa |
| A matriz MDS tem *branch number* 33 | Observada | Segurança da primitiva completa |
| No mínimo 66 S-boxes ativas em 4 rodadas e 132 em 8; limite diferencial de característica única 2^-1848 | Documentada e conferida por programação dinâmica | Não soma trilhas. Não é prova de segurança |
| O núcleo C99 da v5.3 não mostra vazamento de tempo detectável (TVLA, máx. \|t\| = 1,81 em 18 execuções, 3,50 com recorte, contra 1,89 do controle; limiar 4,5) | Observada | Vale para um compilador e uma CPU (VM ruidosa, sensibilidade limitada). Não prova ausência de vazamento em outra microarquitetura nem de canais de cache |
| Desempenho do núcleo de 8 rodadas: 29,6 µs por chamada, com Anti-DFA de dois fluxos | Observada | Uma VM Xeon 2,10 GHz. Não inclui HMAC nem hash final |
| A função de *folding* do módulo de dupla chave passa na bateria NIST SP 800-22 **com entrada sintética uniforme em ℤ₆₅₅₃₇** (não com saídas do motor completo) | Observada | Teste de sanidade estatística; não indica segurança |
| Rodadas reduzidas (1 a 3) são quebradas por ataques estruturais; a subchave equivalente de 3 rodadas é recuperada em ≈ 6 s, **igual na v5.2 e na v5.3** ([`ATAQUES_PAREADOS_V52_V53.md`](../arquivo/ATAQUES_PAREADOS_V52_V53.md), A2). A extensão a 4 rodadas custaria 2^512, porque `M⁻¹` não tem entrada nula e desfazer uma palavra exige a subchave inteira ([`BATERIA_AMPLA_V52_V53.md`](../arquivo/BATERIA_AMPLA_V52_V53.md), B12) | Observada | Não diz nada sobre 8 rodadas, mas mostra onde a margem começa |
| **Em chave conhecida existe partição de soma zero para as 8 rodadas completas**, em dois conjuntos de 2^511 estados, pelo limite de grau de Boura–Canteaut–De Cannière com `γ = 15` medido exaustivamente ([`GRAU_E_PROPRIEDADE_DE_DIVISAO.md`](GRAU_E_PROPRIEDADE_DE_DIVISAO.md)) | Observada | Por **esta** métrica a margem é zero: o alcance é exatamente 8 e a cifra tem exatamente 8 rodadas. Não é quebra — é chave conhecida, exige 2^511 dados, atinge só o núcleo SPN e aparece em Keccak-f e no AES pelo mesmo motivo. Em chave secreta o mesmo limite só dá distinguidor até 4 rodadas |
| A construção **não** se baseia em fatoração nem em logaritmo discreto | Documentada | Não implica segurança contra computadores quânticos |
| Rascunho de redução QROM (Teoremas 1 e 2) | Documentada, **condicional** | Refeito para a v5.3 ([`REDUCAO_QROM_RASCUNHO_V5_3.md`](../../especificacao/REDUCAO_QROM_RASCUNHO_V5_3.md)); depende de hipóteses não provadas (qPRP do SPN de 8 rodadas); **sem revisão externa** |
| Segurança contra todos os ataques de rodada completa | **Desconhecida** | — |

## O que o projeto **não** declara

- Que a RSD-S é segura, pós-quântica, certificada, auditada ou pronta para produção.
- Que o resultado de um teste estatístico, de avalanche ou de limite de característica única é prova de segurança.
- Que "512 bits de estado" equivale a "512 bits de segurança".
- Que um resultado de uma versão anterior vale para a v5.3 sem nova medição, exceto onde a correção é a causa da mudança.

## Achados do red-team interno

Revisão ofensiva interna da v5.1, com 9 achados. Estado atual (prova antes × depois com o mesmo exploit em [`CORRECOES_V5_2.md`](../arquivo/CORRECOES_V5_2.md) para os 5 Altos e Médios, e em [`CORRECOES_V5_3.md`](../arquivo/CORRECOES_V5_3.md) para o `RT-F1-03`):

| ID | Severidade | Descrição curta | Estado |
|---|---|---|---|
| RT-F2-01 | Alta | Anti-DFA contornado por falha na penúltima rodada | **Corrigido na v5.2** (dois fluxos por `R1..R`) |
| RT-F2-02 | Alta | Corrida de dados em `init_cauchy_mds()` | **Corrigido na v5.2** (sincronização atômica) |
| RT-F1-01 | Média | Subchave expunha `K_r` literalmente | **Corrigido na v5.2** (HMAC em todos os blocos) |
| RT-F2-03 | Média | API devolvia o estado privado | **Corrigido na v5.2** (opt-in explícito) |
| RT-F2-04 | Média | Vazamento de tempo no *folding* em Python | **Corrigido na v5.2** (seleção por máscara) |
| RT-F1-02 | Baixa | Dois bits mais significativos fixos na entrada | Dissipa-se após a 1ª rodada |
| RT-F1-03 | Baixa | Simetria de constante de rodada e soma de linha da MDS | **Corrigido na v5.3** pela escala de linhas da MDS. A constante por palavra, que era a remediação prescrita, foi medida e retirada: toda constante é absorvível pela subchave, então ela não remove nada que um ataque use |
| RT-F2-05 | Baixa | Colisão 2 para 1 na função isolada de *folding* | Não corrigido; a não injetividade está documentada na especificação (§3.2). A validação de faixa veio com a correção do RT-F2-04 |
| RT-F2-06 | Baixa | Pegada de cache L1D e registradores AVX2 não zerados | **Metade corrigida.** Os registradores vetoriais passaram a ser zerados com `vzeroall`: o vazamento medido de 16 das 32 palavras do estado pré-hash caiu a zero, a custo de −0,14 % (dentro do ruído). A pegada de 32 KiB é interação de desempenho, não vazamento — a tabela é indexada só por contadores de laço —, está quantificada (atrasa o chamador de 6 % a 17 %) e a mitigação de 2 KiB foi construída, medida e **não adotada**, por custar 1,51×. Continuam abertos os registradores de uso geral do caminho escalar ([`RT_F2_06_REGISTRADORES_E_PEGADA.md`](RT_F2_06_REGISTRADORES_E_PEGADA.md)) |

Esta revisão foi feita **pelo próprio projeto**. Não substitui auditoria independente.
