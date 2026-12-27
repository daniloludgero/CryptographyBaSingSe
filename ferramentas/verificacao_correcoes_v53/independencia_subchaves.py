#!/usr/bin/env python3
"""
Independência das subchaves: quanto dá para medir, e o que não dá.

O limite de wide-trail supõe subchaves independentes. A agenda real expande
256 bits de semente em 4608 bits de subchave (9 x 512) por HMAC-SHA256, então
a suposição é modelo, não fato. Este roteiro separa as duas coisas:

  (a) O que é **impossível** por construção, e portanto não se testa: as 4608
      saídas vêm de 256 bits, logo há no máximo 2^256 tuplas de subchave entre
      as 2^4608 possíveis. Independência informacional está excluída de saída.
      O que a suposição realmente pede é independência **computacional**, que
      nenhuma amostragem decide: qualquer subconjunto de tamanho 2^256 parece
      uniforme para todo teste com menos de 2^128 amostras.

  (b) O que **dá** para medir: estrutura detectável. Se houvesse relação linear
      ou viés entre bits de subchave de rodadas diferentes, um ataque poderia
      usá-la, e isso aparece em amostra pequena. Aqui se mede o conjunto
      completo de correlações entre pares de bits — as 10.608.128 combinações
      dos 4608 bits — contra o máximo que o acaso produz.

Uso: python3 independencia_subchaves.py [n_amostras]
"""
from __future__ import annotations

import json
import math
import os
import sys

import numpy as np

_RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, _RAIZ)
sys.path.insert(0, os.path.join(_RAIZ, "implementacao"))

from rsd_s_v5_hardened import (  # noqa: E402
    R_V5,
    W,
    derive_keys_v5,
    expand_key_words_v5,
)

BITS_POR_SUBCHAVE = W * 16          # 512
N_SUBCHAVES = R_V5 + 1              # 9: rk_0 (whitening) ... rk_8
D = N_SUBCHAVES * BITS_POR_SUBCHAVE  # 4608
BITS_DE_SEMENTE = 256


def tupla_de_subchaves(semente: bytes, n_sess: int = 0) -> np.ndarray:
    """Os 4608 bits de subchave de uma semente, como vetor de 0/1 uint8."""
    chaves = derive_keys_v5(semente, n_sess, R_V5)
    palavras = np.concatenate([expand_key_words_v5(k) for k in chaves])
    assert palavras.shape == (N_SUBCHAVES * W,), palavras.shape
    return np.unpackbits(palavras.astype(">u2").view(np.uint8))


def amostrar(n: int, semente_rng: int = 20261226) -> np.ndarray:
    rng = np.random.default_rng(semente_rng)
    sementes = rng.integers(0, 256, size=(n, BITS_DE_SEMENTE // 8), dtype=np.uint8)
    X = np.empty((n, D), dtype=np.uint8)
    for i in range(n):
        X[i] = tupla_de_subchaves(bytes(sementes[i]))
    return X


def p_do_maximo(z: float, m: int) -> float:
    """P(máx de m normais padrão em módulo >= z), com as m tratadas como independentes."""
    cauda = math.erfc(z / math.sqrt(2.0))      # = 2*Phi(-z)
    if cauda <= 0.0:
        return 0.0
    if m * cauda < 1e-9:
        return m * cauda
    return 1.0 - (1.0 - cauda) ** m


def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    X = amostrar(n)

    # --- viés de bit isolado ---
    freq = X.mean(axis=0)
    z_bit = np.abs(freq - 0.5) * 2.0 * math.sqrt(n)     # desvios padrão
    i_bit = int(np.argmax(z_bit))

    # --- correlação entre todos os pares de bits ---
    # C = (2X-1)^T (2X-1) / n ; acumulada em blocos para não estourar memória.
    C = np.zeros((D, D), dtype=np.float32)
    passo = 2000
    for a in range(0, n, passo):
        bloco = (X[a:a + passo].astype(np.float32) * 2.0) - 1.0
        C += bloco.T @ bloco
    C /= float(n)

    triu = np.triu_indices(D, k=1)
    corr = C[triu]
    z_par = np.abs(corr) * math.sqrt(n)
    k = int(np.argmax(z_par))
    i_par, j_par = int(triu[0][k]), int(triu[1][k])
    m_pares = corr.size

    # Pares que cruzam rodadas diferentes: são os que o modelo de independência
    # entre subchaves realmente afirma.
    rodada = (np.arange(D) // BITS_POR_SUBCHAVE)
    cruzado = rodada[triu[0]] != rodada[triu[1]]
    z_cruzado = z_par[cruzado]
    k2 = int(np.argmax(z_cruzado))
    idx_cruzado = np.nonzero(cruzado)[0][k2]
    i_c, j_c = int(triu[0][idx_cruzado]), int(triu[1][idx_cruzado])

    saida = {
        "amostras": n,
        "bits_de_subchave": D,
        "subchaves": N_SUBCHAVES,
        "bits_por_subchave": BITS_POR_SUBCHAVE,
        "bits_de_semente": BITS_DE_SEMENTE,

        "o_que_e_impossivel_por_construcao": {
            "tuplas_de_subchave_alcancaveis": f"2^{BITS_DE_SEMENTE}",
            "tuplas_de_subchave_possiveis": f"2^{D}",
            "fracao": f"2^-{D - BITS_DE_SEMENTE}",
            "conclusao": (
                "independência informacional está excluída de saída; a suposição do "
                "limite de wide-trail só pode ser computacional, e nenhuma amostragem a decide"
            ),
        },

        "vies_de_bit_isolado": {
            "maior_desvio_sigma": round(float(z_bit[i_bit]), 4),
            "no_bit": i_bit,
            "na_subchave": i_bit // BITS_POR_SUBCHAVE,
            "bits_testados": D,
            "p_do_maximo_ao_acaso": float(f"{p_do_maximo(float(z_bit[i_bit]), D):.4g}"),
        },

        "correlacao_entre_pares_de_bits": {
            "pares_testados": int(m_pares),
            "maior_desvio_sigma": round(float(z_par[k]), 4),
            "no_par": [i_par, j_par],
            "entre_subchaves": [i_par // BITS_POR_SUBCHAVE, j_par // BITS_POR_SUBCHAVE],
            "maior_correlacao_absoluta": float(f"{abs(corr[k]):.6g}"),
            "p_do_maximo_ao_acaso": float(f"{p_do_maximo(float(z_par[k]), int(m_pares)):.4g}"),
            "sigma_esperado_do_maximo": round(math.sqrt(2.0 * math.log(m_pares)), 4),
        },

        "correlacao_apenas_entre_subchaves_distintas": {
            "pares_testados": int(cruzado.sum()),
            "maior_desvio_sigma": round(float(z_cruzado[k2]), 4),
            "no_par": [i_c, j_c],
            "entre_subchaves": [i_c // BITS_POR_SUBCHAVE, j_c // BITS_POR_SUBCHAVE],
            "p_do_maximo_ao_acaso": float(
                f"{p_do_maximo(float(z_cruzado[k2]), int(cruzado.sum())):.4g}"
            ),
            "nota": "é exatamente o que o modelo de subchaves independentes afirma",
        },

        "ressalva": (
            "as correlações entre pares não são independentes entre si, então o p do máximo "
            "é aproximação, não valor exato; serve para ordem de grandeza"
        ),
    }
    print(json.dumps(saida, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
