<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/derivados/cabecalho-readme-noite-640x320.png">
    <img src="assets/derivados/cabecalho-readme-dia-640x320.png" width="640" height="320" alt="Ilustração em pixel art de uma muralha de pedra com portão em arco de ferradura, torres com bandeiras azuis, um edifício de 32 janelas acesas e apagadas e dunas ao entardecer. Título: BaSingSe, RSD-S v5.2.">
  </picture>
</p>

# BaSingSe

**Laboratório de criptoanálise para a RSD-S v5.3, uma primitiva simétrica experimental. A muralha se prova, quando exposta ao fogo.**

[![CI](https://github.com/daniloludgero/CryptographyBaSingSe/actions/workflows/ci.yml/badge.svg)](https://github.com/daniloludgero/CryptographyBaSingSe/actions/workflows/ci.yml)
[![Licença: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/licen%C3%A7a-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE)
![Versão 0.7.0](https://img.shields.io/badge/vers%C3%A3o-0.7.0-informational)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

> **Protótipo de pesquisa. Não use em produção.** A RSD-S não teve auditoria independente, não tem validação FIPS e não tem prova de segurança. O código-fonte está disponível para estudo e pesquisa, mas esta **não é uma licença open source**: uso comercial exige licença do autor ([`COMMERCIAL.md`](COMMERCIAL.md)).

[English](README.en.md)

## Estado das garantias

| Garantia | Estado |
|---|---|
| Auditoria independente | **Nenhuma** |
| Validação FIPS | **Não** |
| Prova formal de segurança | **Rascunho condicional**, escrito para a v5.1 e ainda não atualizado para a v5.3 ([`REDUCAO_QROM_RASCUNHO_V5_1.md`](especificacao/REDUCAO_QROM_RASCUNHO_V5_1.md)). Não certifica segurança pós-quântica |
| Revisão ofensiva interna (red-team) | 9 achados. Os 2 de severidade **Alta** e os 3 **Médios** foram corrigidos na v5.2, e o mesmo exploit da v5.1 falha contra o código novo ([prova](docs/evidencia/CORRECOES_V5_2.md)). Dos 4 **Baixos**, 1 foi corrigido na v5.3 (simetria da constante de rodada e da MDS, [prova](docs/evidencia/CORRECOES_V5_3.md)); dos outros 3, 1 se dissipa na 1ª rodada, 1 é uma propriedade documentada da função isolada e **1 segue aberto** (pegada de cache L1D e limpeza parcial de registradores AVX2) |
| Revisão por pares | **Pendente** |

Detalhes e o que cada linha **não** garante: [`docs/evidencia/GARANTIAS_E_LIMITES.md`](docs/evidencia/GARANTIAS_E_LIMITES.md).

## O que é

A RSD-S mistura um estado de 512 bits (32 palavras de 16 bits em GF(2^16)) por 8 rodadas. Cada rodada aplica uma S-box por inversão com camada afim, uma matriz MDS de Cauchy 32×32 e uma chave de rodada derivada por HMAC-SHA256. O repositório traz as implementações de referência em Python e C99 (com AVX2), os vetores de teste congelados, os modelos SAT/SMT e os relatórios de criptoanálise, inclusive os que mostram onde a construção cede em poucas rodadas.

```text
(x, y) ──fragmenta──▶ 32 palavras ──⊕ rk0──▶ [ S-box ⊕ rc  →  MDS 32×32  →  ⊕ rk_r ] × 8
                                                                  │
   dois fluxos A e B (Anti-DFA), comparados ao final ◀────────────┘
                                                                  ▼
                              SHA-256 (32 B)  ou  SHAKE256 (64 B)  ──▶  saída
```

Especificação completa: [`especificacao/ESPECIFICACAO_V5_3.md`](especificacao/ESPECIFICACAO_V5_3.md).

## Comece em 60 segundos

```bash
git clone https://github.com/daniloludgero/CryptographyBaSingSe.git
cd CryptographyBaSingSe
pip install -r requirements.txt
python3 ferramentas/rsd_cli.py kat53
```

O último comando confere os 6 vetores congelados da v5.3. Para a suíte determinística completa:

```bash
python3 -m unittest discover -s testes -p "test_*.py"
```

`testes/test_vetores_v53.py` também compila o núcleo C99 e confere a paridade bit a bit com o Python, então exige `gcc`.

## O que a v5.3 corrigiu

A v5.3 fecha o achado `RT-F1-03`, de severidade Baixa, aberto desde a v5.1. O achado registrava duas simetrias: a constante de rodada era a mesma nas 32 palavras, e as 32 linhas da matriz MDS tinham a mesma soma. A análise da matriz foi além do registro: `(1, …, 1)` era autovetor, a matriz tinha um único autovalor e `M³² = 0xb54c·I`, e havia uma permutação de palavras (a troca das duas metades do estado) que comutava com a matriz. Por causa disso, a contribuição da constante equivalia a somar à subchave um valor **uniforme**, que não quebrava a simetria. A correção é **uma só**: escalar as linhas da MDS.

| Propriedade | Na v5.2 | Na v5.3 |
|---|---|---|
| Somas de linha distintas na MDS | 1 de 32 | 32 de 32 |
| Menor potência escalar `Mᵏ` | `k = 32` | nenhuma até `k = 256` |
| Contribuição da constante equivale a deslocamento uniforme da subchave | 216 de 216 | 0 de 216 |
| Propriedade MDS e número de ramificação 33 | sim | sim |
| Permutações de palavras que comutam com a MDS | 1 (a troca das duas metades) | nenhuma |
| Custo, mesma máquina, 8 rodadas | 21,77 µs | 21,79 µs (+0,1 %) |

```bash
python3 ferramentas/verificacao_correcoes_v53/reproduzir.py
```

A correção **não** foi resposta a uma quebra: nenhum dos achados reduzia a margem declarada, e as classes de chaves fracas que ela elimina têm probabilidade 2⁻²⁵⁶ ou menor com a agenda real de chaves (HMAC). É **endurecimento estrutural**, sem ganho de segurança demonstrado. A remediação prescrita no achado, uma constante por palavra, foi implementada, medida e **retirada**: toda constante pode ser absorvida pela subchave, então ela não remove nada que um ataque use, e custava +1,4 % de latência. As doze famílias de ataque da tabela pareada ([`ATAQUES_PAREADOS_V52_V53.md`](docs/evidencia/ATAQUES_PAREADOS_V52_V53.md)) dão 5 a favor da v5.3, 7 empates e nenhuma a favor da v5.2: a v5.3 nunca sai pior, e o ataque mais forte da tabela, que recupera 512 bits de subchave em 3 rodadas, funciona igual nas duas. Diferencial-linear, integral/Square e avalanche foram medidos nas duas versões pela mesma ferramenta, e o ataque de 3 rodadas segue recuperando os 512 bits. **As saídas mudaram**, então os vetores da v5.2 não reproduzem com este código. Detalhes, prova e limites: [`docs/evidencia/CORRECOES_V5_3.md`](docs/evidencia/CORRECOES_V5_3.md).

## O que a v5.2 corrigiu

A revisão ofensiva da v5.1 achou 5 falhas de severidade Alta e Média. Todas foram corrigidas. A prova abaixo executa **o mesmo exploit** escrito contra a v5.1 sobre os dois códigos:

| Achado | Severidade | Na v5.1 | Na v5.2 |
|---|---|---|---|
| RT-F2-01: proteção contra injeção de falhas (Anti-DFA) | **Alta** | Falha nas rodadas 1 a 7 passava sem detecção | Detectada nas 8 rodadas, em C99 e Python |
| RT-F2-02: inicialização concorrente da tabela MDS | **Alta** | Corrida de dados com 16 *threads* (ThreadSanitizer) | Nenhuma corrida |
| RT-F1-01: subchave expunha a chave de rodada | Média | Metade da subchave reconstruída sem a chave mestra | Bloqueado |
| RT-F2-03: API devolvia o estado secreto | Média | `s_priv_state` no retorno público | Só com opção explícita de depuração |
| RT-F2-04: vazamento de tempo no *folding* | Média | Welch t = 13,2 | t = 0,12 |

```bash
python3 ferramentas/verificacao_correcoes_v52/reproduzir.py
```

Os 4 achados de severidade Baixa **não** foram corrigidos na v5.2; 1 deles foi corrigido na v5.3 (acima), e 1 (resíduos em registradores AVX2) segue aberto. Detalhes, custos e limites: [`docs/evidencia/CORRECOES_V5_2.md`](docs/evidencia/CORRECOES_V5_2.md).

## Laboratório no navegador

Inverta um bit, dispare o feixe de espelhos, injete uma falha nas duas sentinelas e confira cada vetor, **sem instalar nada**. O laboratório executa a RSD-S v5.3 no seu navegador, em português e inglês, nos modos Explorar e Verificar. Os valores são calculados, e o código do motor é conferido bit a bit contra o Python e o núcleo C.

**<https://daniloludgero.github.io/CryptographyBaSingSe/lab/>** (disponível depois que o dono ativar o GitHub Pages). Como funciona e o que não cobre: [`site/README.md`](site/README.md).

## Resultados verificados e o que eles **não** mostram

| Resultado | O que **não** mostra |
|---|---|
| **Vetores v5.3**: 6 vetores e 120 entradas aleatórias com paridade C99 × Python (126 de 126) em três compilações, e 24 de 24 falhas injetadas detectadas ([`testes/vetores_v53.json`](testes/vetores_v53.json)) | Que a construção é segura. Mostra que duas implementações concordam entre si |
| **Wide-trail**: no mínimo 66 S-boxes ativas em 4 rodadas e 132 em 8; limite diferencial de característica única 2^-1848 | Não soma trilhas e não é prova de segurança |
| **Tempo constante** (v5.3): TVLA com 100 000 amostras por grupo; \|t\| máximo 1,81 em 18 execuções (3,50 com recorte, contra 1,89 do controle aleatório×aleatório); limiar 4,5; `-O3 -mavx2` | Ausência de vazamento em outra CPU ou compilador. A VM de medição é ruidosa e limita a sensibilidade |
| **Desempenho** (v5.3): 11,4 µs por chamada do núcleo AVX2 de 8 rodadas (≈ 5,35 MiB/s, ≈ 410 ciclos por byte); a v5.3 custa +0,1 % sobre a v5.2 na mesma máquina, dentro da variação. A S-box passou a calcular as elevações ao quadrado como mapas F₂-lineares em tabela de nibble, o que vale 1,91× **sem mudar nenhuma saída**. Na v5.2, o Anti-DFA custava 1,95× | Vale para uma VM Xeon de 2,30 GHz, diferente da usada na v5.2. É o núcleo do SPN, sem HMAC nem hash final. A referência em Python leva ≈ 55 ms |
| **NIST SP 800-22** (executado na v5.2; a etapa testada não mudou na v5.3): 10 de 10 testes principais e 12 de 12 estendidos em 1 024 000 bits da serialização de 64 B | Os dados são vetores uniformes sintéticos passados pela função de *folding*, não o motor de ponta a ponta. É sanidade estatística, não segurança |

Método, ambiente, limites e comando para reproduzir: [`docs/evidencia/MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md). Dados brutos em [`resultados/v5_3/`](resultados/v5_3/).

## Rodadas reduzidas já quebradas

A RSD-S não esconde onde cede. Com poucas rodadas, ataques estruturais funcionam: com a saída pré-SHA observável, um ataque Square/Integral recupera 512 bits da subchave equivalente de 3 rodadas com 131 072 textos claros escolhidos, em cerca de 6 segundos (reproduzido na v5.3: [`ataque_square_3r.py`](ferramentas/medicao_v53/ataque_square_3r.py)). Com 4 rodadas a propriedade integral desaparece, e a API pública esconde o estado pré-SHA. A versão oficial usa 8 rodadas. Veja [`docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md`](docs/evidencia/COBERTURA_DE_CRIPTOANALISE.md) e o [desafio público](docs/DESAFIO.md).

## Comparação com o AES

Um harness de 5 ataques automatizados rodou sobre AES-128, AES-256 e a RSD-S v5.3 com as mesmas ferramentas. O alcance máximo em que o ataque funciona (em rodadas) foi:

| Ataque no harness | AES-128 (10R) | AES-256 (14R) | RSD-S v5.3 (8R) |
|---|---:|---:|---:|
| Integral / Square | 3R | 3R | 2R |
| Diferencial e truncado | 2R | 2R | 1R |
| Linear / Walsh (máscaras genéricas, mesmo N) | 1R | 1R | 0R |

**Leia com cuidado.** Esse alcance mede o que o harness detecta, não segurança. O AES tem mais de 25 anos de criptoanálise pública, ataques conhecidos mais fortes que o harness e aceleração por hardware. A RSD-S tem 8 rodadas e nenhuma revisão externa. Com máscaras que cancelam a MDS, o teste linear detecta 1R, mas isso mede uma única S-box, vale para qualquer SPN e dá o mesmo z na v5.2 e na v5.3. Método e fonte: [`docs/evidencia/MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md).

## Segurança

Vulnerabilidades de implementação ou de cadeia de suprimentos: relato privado, conforme [`SECURITY.md`](SECURITY.md). Achados contra a própria construção são bem-vindos como issue pública: veja o [desafio](docs/DESAFIO.md).

## Licença e uso comercial

O código-fonte usa a licença [PolyForm Noncommercial 1.0.0](LICENSE).

- **Sem pedir nada:** estudo, pesquisa, uso pessoal e uso por instituições de ensino, pesquisa e interesse público, nos termos da licença.
- **Exige licença do autor:** qualquer uso comercial, integração em produto ou serviço, oferta como serviço hospedado. Ninguém pode comercializar este trabalho sem autorização escrita de Danilo Ludgero. Veja [`COMMERCIAL.md`](COMMERCIAL.md).
- Versões anteriores (v0.4.0 a v0.5.2) foram publicadas sob licença MIT. Essa concessão continua valendo para quem as obteve ([`NOTICE`](NOTICE)).

## Como contribuir e como citar

Contribuições passam por um acordo de licença do contribuinte ([`CLA.md`](CLA.md)); veja [`CONTRIBUTING.md`](CONTRIBUTING.md). Para citar, use [`CITATION.cff`](CITATION.cff) (o GitHub oferece o botão "Cite this repository").

## Histórico

A primitiva nasceu como uma transformação linear (v0) e passou por versões de diagnóstico até a v4. Depois vieram a v5.0, a v5.1, a v5.2 e a v5.3, cada uma corrigindo falhas encontradas por ataques do próprio projeto. A narrativa completa, com os erros incluídos, está em [`docs/historia/RELATORIO_FINAL.md`](docs/historia/RELATORIO_FINAL.md).

---

Autor e titular: **Danilo Ludgero**. © 2026. Veja [`NOTICE`](NOTICE).
