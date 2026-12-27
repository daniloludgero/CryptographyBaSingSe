<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/derivados/cabecalho-readme-noite-640x320.png">
    <img src="assets/derivados/cabecalho-readme-dia-640x320.png" width="640" height="320" alt="Ilustração em pixel art de uma muralha de pedra com portão em arco de ferradura, torres com bandeiras azuis, um edifício de 32 janelas acesas e apagadas e dunas ao entardecer. Título: BaSingSe, RSD-S v5.3.">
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

## Avaliar em um minuto

| | |
|---|---|
| Construção | Rede de substituição e permutação chaveada, estado de 512 bits, **8 rodadas**, `GF(2^16)` |
| Número de ramificação da MDS | **33** — verificado por enumeração, não suposto |
| S-boxes ativas | **66** em 4 rodadas, **132** em 8 — verificado por programação dinâmica |
| Melhor ataque conhecido | recuperação da subchave equivalente em **3 de 8** rodadas, 512 bits em ≈ 6 s |
| Distinguidor por grau, chave secreta | **4 de 8** rodadas, com `2⁵¹¹` dados |
| Partição de soma zero, chave conhecida | **8 de 8** rodadas — por esta métrica, margem zero ([por que não é quebra](FOLHA_DE_VERIFICACAO.md#8-a-margem-dita-sem-suavizar)) |
| Recuperação de chave em 8 rodadas | nenhuma encontrada; nenhuma procurada por terceiros |
| Hipótese central | `SPN₈` é uma qPRP — **afirmada, sem prova** |
| Desempenho do núcleo | **11,4 µs**, ≈ **410** ciclos por byte (Xeon 2,30 GHz, VM, gcc 13.3.0, `-O3 -mavx2`) |
| Vetores congelados | [`testes/vetores_v53.json`](testes/vetores_v53.json), `SHA-256` `c9a34ec9a2557c35…` |
| Suíte de testes | **199 testes, 203 subtestes**, todos passando |
| Auditoria independente | **nenhuma** |

**[Folha de verificação completa →](FOLHA_DE_VERIFICACAO.md)** — cada número acima com a sua proveniência, uma de três: *verificado* por enumeração exaustiva, *medido* nas condições nomeadas, ou *afirmado* sem prova. Mais os comandos exatos para refazer tudo.

### Conferir sem ler nada

```bash
sha256sum testes/vetores_v53.json
```

```bash
python3 ferramentas/rsd_cli.py kat53
```

```bash
python3 -m pytest testes/ -q
```

O que cada garantia **não** cobre: [`docs/evidencia/GARANTIAS_E_LIMITES.md`](docs/evidencia/GARANTIAS_E_LIMITES.md).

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

## Registro das versões anteriores

A v5.3 é a versão vigente, e é a única que este README e o site descrevem. As versões que vieram antes, os achados que elas tinham e as medições pareadas que compararam uma com a outra ficam em [`docs/arquivo/`](docs/arquivo/), com aviso de que são **registro, não documentação vigente**.

O registro existe de propósito, e não por descuido: parte do que a v5.3 prova é relativa — "nenhuma família de ataque ficou pior que na versão anterior" é uma afirmação sobre a versão anterior, e sem ela ninguém a pode conferir. Repositórios de referência fazem o mesmo: o ML-KEM mantém as especificações das rondas 1, 2 e 3; o racional de projeto do Rijndael está publicado inteiro.

A narrativa completa, com os erros incluídos, está em [`docs/historia/RELATORIO_FINAL.md`](docs/arquivo/historia/RELATORIO_FINAL.md).

## Laboratório no navegador

Inverta um bit, dispare o feixe de espelhos, injete uma falha nas duas sentinelas e confira cada vetor, **sem instalar nada**. O laboratório executa a RSD-S v5.3 no seu navegador, em português e inglês, nos modos Explorar e Verificar. Os valores são calculados, e o código do motor é conferido bit a bit contra o Python e o núcleo C.

**<https://daniloludgero.github.io/CryptographyBaSingSe/lab/>** (disponível depois que o dono ativar o GitHub Pages). Como funciona e o que não cobre: [`site/README.md`](site/README.md).

## Resultados verificados e o que eles **não** mostram

| Resultado | O que **não** mostra |
|---|---|
| **Vetores v5.3**: 6 vetores e 120 entradas aleatórias com paridade C99 × Python (126 de 126) em três compilações, e 24 de 24 falhas injetadas detectadas ([`testes/vetores_v53.json`](testes/vetores_v53.json)) | Que a construção é segura. Mostra que duas implementações concordam entre si |
| **Wide-trail**: no mínimo 66 S-boxes ativas em 4 rodadas e 132 em 8; limite diferencial de característica única 2^-1848 | Não soma trilhas e não é prova de segurança |
| **Tempo constante** (v5.3): TVLA com 100 000 amostras por grupo; \|t\| máximo 1,81 em 18 execuções (3,50 com recorte, contra 1,89 do controle aleatório×aleatório); limiar 4,5; `-O3 -mavx2` | Ausência de vazamento em outra CPU ou compilador. A VM de medição é ruidosa e limita a sensibilidade |
| **Desempenho**: 11,4 µs por chamada do núcleo AVX2 de 8 rodadas (≈ 5,35 MiB/s, ≈ 410 ciclos por byte). A S-box calcula as elevações ao quadrado como mapas F₂-lineares em tabela de nibble, o que vale 1,91× **sem mudar nenhuma saída** | Vale para uma VM Xeon de 2,30 GHz. É o núcleo do SPN, sem HMAC nem hash final. A referência em Python leva ≈ 55 ms |
| **NIST SP 800-22**: 10 de 10 testes principais e 12 de 12 estendidos em 1 024 000 bits da serialização de 64 B. **Executado numa versão anterior**; a função de *folding* testada não mudou desde então, mas a bateria não foi refeita | Os dados são vetores uniformes sintéticos passados pela função de *folding*, não o motor de ponta a ponta. É sanidade estatística, não segurança |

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

**Leia com cuidado.** Esse alcance mede o que o harness detecta, não segurança. O AES tem mais de 25 anos de criptoanálise pública, ataques conhecidos mais fortes que o harness e aceleração por hardware. A RSD-S tem 8 rodadas e nenhuma revisão externa. Com máscaras que cancelam a MDS, o teste linear detecta 1R, mas isso mede uma única S-box e vale para qualquer SPN. Método e fonte: [`docs/evidencia/MEDICOES_V5_3.md`](docs/evidencia/MEDICOES_V5_3.md).

## Segurança

Vulnerabilidades de implementação ou de cadeia de suprimentos: relato privado, conforme [`SECURITY.md`](SECURITY.md). Achados contra a própria construção são bem-vindos como issue pública: veja o [desafio](docs/DESAFIO.md).

## Licença e uso comercial

O código-fonte usa a licença [PolyForm Noncommercial 1.0.0](LICENSE).

- **Sem pedir nada:** estudo, pesquisa, uso pessoal e uso por instituições de ensino, pesquisa e interesse público, nos termos da licença.
- **Exige licença do autor:** qualquer uso comercial, integração em produto ou serviço, oferta como serviço hospedado. Ninguém pode comercializar este trabalho sem autorização escrita de Danilo Ludgero. Veja [`COMMERCIAL.md`](COMMERCIAL.md).
- Versões anteriores (v0.4.0 a v0.5.2) foram publicadas sob licença MIT. Essa concessão continua valendo para quem as obteve ([`NOTICE`](NOTICE)).

## Como contribuir e como citar

Contribuições passam por um acordo de licença do contribuinte ([`CLA.md`](CLA.md)); veja [`CONTRIBUTING.md`](CONTRIBUTING.md). Para citar, use [`CITATION.cff`](CITATION.cff) (o GitHub oferece o botão "Cite this repository").

---

Autor e titular: **Danilo Ludgero**. © 2026. Veja [`NOTICE`](NOTICE).
