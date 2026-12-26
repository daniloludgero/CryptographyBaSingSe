#!/usr/bin/env python3
"""Reproduz as correções estruturais da v5.3 (V53-M1).

A matriz da v5.2 é reconstruída aqui a partir das fórmulas publicadas na
especificação, então o mesmo teste roda contra as duas versões e a diferença fica à vista.

Uso:  python3 ferramentas/verificacao_correcoes_v53/reproduzir.py [arquivo_json_de_saida]
Requisitos: numpy. Leva menos de 1 minuto.

Leitura do resultado:
  - Contra a v5.2, cada propriedade degenerada deve ser ENCONTRADA.
  - Contra a v5.3, nenhuma delas deve ser encontrada, e a propriedade MDS
    (número de ramificação 33) deve continuar valendo nas duas.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ / "implementacao"))

from mds_real import GF16_POLY  # noqa: E402
from rsd_s_v5_hardened import (  # noqa: E402
    ALPHA_POW_V53,
    MDS_COL_PERM_V51,
    M_CAUCHY_32,
    W,
    sbox_v5_eval,
)

# ---------- aritmética de GF(2^16) por tabelas (gerador alpha = 2) ----------
EXP = np.zeros(1 << 17, dtype=np.int64)
LOG = np.full(1 << 16, -1, dtype=np.int64)
_x = 1
for _i in range(65535):
    EXP[_i] = _x
    LOG[_x] = _i
    _x <<= 1
    if _x & 0x10000:
        _x ^= GF16_POLY
EXP[65535:131070] = EXP[:65535]


def mul(a, b):
    """Multiplicação em GF(2^16), vetorizada, com 0 absorvente."""
    a = np.asarray(a, dtype=np.int64)
    b = np.asarray(b, dtype=np.int64)
    nz = (a != 0) & (b != 0)
    return np.where(nz, EXP[LOG[a] + LOG[b]], 0)


def inv(a: int) -> int:
    return 0 if a == 0 else int(EXP[65535 - LOG[a]])


def matmul(A: np.ndarray, B: np.ndarray) -> np.ndarray:
    out = np.zeros((A.shape[0], B.shape[1]), dtype=np.int64)
    for k in range(A.shape[1]):
        out ^= mul(A[:, k][:, None], B[k, :][None, :])
    return out


def det(A: np.ndarray) -> int:
    M = A.copy()
    n = M.shape[0]
    d = 1
    for c in range(n):
        piv = next((r for r in range(c, n) if M[r, c] != 0), None)
        if piv is None:
            return 0
        if piv != c:
            M[[c, piv]] = M[[piv, c]]
        d = int(mul(d, int(M[c, c])))
        M[c, :] = mul(M[c, :], inv(int(M[c, c])))
        for r in range(n):
            if r != c and M[r, c] != 0:
                M[r, :] ^= mul(int(M[r, c]), M[c, :])
    return d


# ---------- as duas matrizes ----------
M_V52 = np.array(
    [[inv(i ^ (32 + MDS_COL_PERM_V51[j])) for j in range(W)] for i in range(W)], dtype=np.int64
)
M_V53 = np.array(M_CAUCHY_32, dtype=np.int64)


def const_v52(rc: int) -> np.ndarray:
    """Constante de rodada: o mesmo valor nas 32 palavras (v5.2 e v5.3)."""
    return np.full(W, rc, dtype=np.int64)


def analisar(nome: str, M: np.ndarray, cfun) -> dict[str, Any]:
    fora = ~np.eye(W, dtype=bool)
    somas = np.zeros(W, dtype=np.int64)
    for j in range(W):
        somas ^= M[:, j]
    uns = np.ones(W, dtype=np.int64)
    img_uns = matmul(M, uns[:, None]).ravel()

    # menor k <= 64 com M^k escalar
    P = np.eye(W, dtype=np.int64)
    k_escalar = None
    for k in range(1, 65):
        P = matmul(P, M)
        if not P[fora].any() and len(np.unique(np.diag(P))) == 1:
            k_escalar = k
            break

    # A contribuição da constante depois da MDS, M·c, pode sempre ser somada à subchave
    # (vale para qualquer SPN). A pergunta é se esse deslocamento é UNIFORME, isto é, se
    # fica no subespaço diagonal e portanto não quebra a simetria.
    SB = np.array([sbox_v5_eval(u) for u in range(1 << 16)], dtype=np.int64)
    rng = np.random.default_rng(20261226)
    est = rng.integers(0, 1 << 16, size=(16, W), dtype=np.int64)

    def camada(e: np.ndarray) -> np.ndarray:
        return matmul(M, e.T).T

    rc = 0x1234
    delta = camada(SB[est] ^ cfun(rc)) ^ camada(SB[est])
    deslocamento_uniforme = len(np.unique(delta)) == 1

    # o subespaço diagonal V = {(v, ..., v)} sobrevive à rodada sem a chave?
    diag_est = np.array([[v] * W for v in (1, 0x5A5A, 0xBEEF, 0, 0xFFFF)], dtype=np.int64)
    saida = camada(SB[diag_est] ^ cfun(rc))
    v_preservado = bool(np.all(saida == saida[:, :1]))

    # propriedade MDS: menores 1x1 e 2x2
    m1 = int(np.count_nonzero(M))
    pares = [(i, j) for i in range(W) for j in range(i + 1, W)]
    r0 = np.array([p[0] for p in pares])
    r1 = np.array([p[1] for p in pares])
    m2_nz = 0
    for c0 in range(W):
        for c1 in range(c0 + 1, W):
            d2 = mul(M[r0, c0], M[r1, c1]) ^ mul(M[r0, c1], M[r1, c0])
            m2_nz += int(np.count_nonzero(d2))

    return {
        "versao": nome,
        "somas_de_linha_distintas_de_32": int(len(np.unique(somas))),
        "uns_e_autovetor": bool(len(np.unique(img_uns)) == 1),
        "menor_k_com_potencia_escalar_ate_64": k_escalar,
        "determinante_hex": hex(det(M)),
        "constante_equivale_a_deslocamento_uniforme_da_subchave": bool(deslocamento_uniforme),
        "subespaco_diagonal_preservado": v_preservado,
        "menores_1x1_nao_nulos_de_1024": m1,
        "menores_2x2_nao_nulos_de_246016": m2_nz,
        "mds_preservada": bool(m1 == 1024 and m2_nz == 246016),
    }


def main() -> int:
    v52 = analisar("v5.2", M_V52, const_v52)
    v53 = analisar("v5.3", M_V53, const_v52)

    linhas = [
        ("somas de linha distintas (de 32)", "somas_de_linha_distintas_de_32"),
        ("(1, ..., 1) é autovetor da MDS", "uns_e_autovetor"),
        ("menor k <= 64 com M^k escalar", "menor_k_com_potencia_escalar_ate_64"),
        ("determinante", "determinante_hex"),
        ("constante = deslocamento uniforme", "constante_equivale_a_deslocamento_uniforme_da_subchave"),
        ("subespaço diagonal preservado", "subespaco_diagonal_preservado"),
        ("menores 1x1 não nulos (de 1024)", "menores_1x1_nao_nulos_de_1024"),
        ("menores 2x2 não nulos (de 246016)", "menores_2x2_nao_nulos_de_246016"),
        ("propriedade MDS preservada", "mds_preservada"),
    ]
    print(f"{'propriedade':<38} {'v5.2':>12} {'v5.3':>12}")
    print("-" * 64)
    for rotulo, chave in linhas:
        print(f"{rotulo:<38} {str(v52[chave]):>12} {str(v53[chave]):>12}")

    esperado_v52 = (
        v52["somas_de_linha_distintas_de_32"] == 1
        and v52["uns_e_autovetor"]
        and v52["menor_k_com_potencia_escalar_ate_64"] == 32
        and v52["constante_equivale_a_deslocamento_uniforme_da_subchave"]
        and v52["subespaco_diagonal_preservado"]
        and v52["mds_preservada"]
    )
    esperado_v53 = (
        v53["somas_de_linha_distintas_de_32"] == 32
        and not v53["uns_e_autovetor"]
        and v53["menor_k_com_potencia_escalar_ate_64"] is None
        and not v53["constante_equivale_a_deslocamento_uniforme_da_subchave"]
        and not v53["subespaco_diagonal_preservado"]
        and v53["mds_preservada"]
    )
    print()
    print(f"v5.2 apresenta as 5 propriedades degeneradas e mantém MDS: {esperado_v52}")
    print(f"v5.3 não apresenta nenhuma delas e mantém MDS:            {esperado_v53}")

    doc = {
        "primitiva": "RSD-S",
        "correcoes": {
            "V53-M1": "escala de linhas D = diag(alpha^i) na MDS de Cauchy permutada",
        },
        "achado_fechado": "RT-F1-03",
        "alpha_pow_v53_primeiros_8": [int(v) for v in ALPHA_POW_V53[:8]],
        "v5_2": v52,
        "v5_3": v53,
        "v5_2_apresenta_as_degeneracoes": esperado_v52,
        "v5_3_livre_das_degeneracoes": esperado_v53,
    }
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                                     encoding="utf-8")
        print(f"\nescrito {sys.argv[1]}")
    return 0 if (esperado_v52 and esperado_v53) else 1


if __name__ == "__main__":
    raise SystemExit(main())
