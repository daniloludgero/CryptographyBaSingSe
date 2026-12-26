#!/usr/bin/env python3
"""A propriedade MDS da camada linear: verificada, não suposta.

`implementacao/analise_wide_trail.py` parte de MDS_BRANCH_NUMBER = 33 como constante. Todo
o limite de wide-trail (132 S-boxes ativas em 8 rodadas, 2^-1848) pende desse 33. Este
roteiro verifica o 33 para a matriz que está no código, nas duas versões.

Caminho da verificação, do mais forte para o mais fraco:

1. **Estrutura de Cauchy, exaustiva.** Uma matriz de Cauchy `C[i][k] = 1/(x_i + y_k)` é MDS
   sempre que os `x_i` são distintos entre si, os `y_k` são distintos entre si, e nenhuma
   soma `x_i + y_k` é zero. São 32 + 32 + 1024 condições, todas conferidas uma a uma. Como
   todo menor de uma matriz de Cauchy tem fórmula fechada — um quociente de produtos dessas
   diferenças e somas — nenhum menor pode se anular. Isso cobre TODOS os menores de todas as
   ordens, o que nenhuma amostragem faria.
2. **Decomposição da v5.3.** `M = D · C · σ`, com `D = diag(α^i)` de diagonal sem zeros e σ
   uma permutação de colunas. Conferida nas 1024 entradas. Escalar linhas por constantes não
   nulas multiplica cada menor pelo produto dessas constantes, e permutar colunas só troca o
   sinal — em característica 2, nem isso. Logo MDS(M) ⟺ MDS(C), e o item 1 fecha.
3. **Força bruta de conferência.** Determinantes de submatrizes em GF(2^16): todos os menores
   de ordem 1 e 2, e amostras de ordem 3 a 32. Serve para pegar erro de transcrição entre a
   matemática e o código, não para provar o que o item 1 já prova.

Uso:  python3 ferramentas/verificacao_correcoes_v53/mds_exaustivo.py [saida.json]
"""
from __future__ import annotations

import importlib.util
import itertools
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parents[1]
sys.path.insert(0, str(RAIZ / "implementacao"))

W = 32
POLI = 0x1100B


def carregar_motor(versao: str):
    antigo = sys.argv
    sys.argv = ["bateria", "--versao", versao]
    try:
        spec = importlib.util.spec_from_file_location(
            f"motor_{versao}", AQUI / "bateria_qualidade.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.argv = antigo
    return mod


class Corpo:
    """GF(2^16) por tabelas de log, lido do próprio motor."""

    def __init__(self, B):
        self.EXP, self.LOG = B.EXP, B.LOG

    def mul(self, a: int, b: int) -> int:
        return 0 if (a == 0 or b == 0) else int(self.EXP[self.LOG[a] + self.LOG[b]])

    def inv(self, a: int) -> int:
        if a == 0:
            raise ZeroDivisionError
        return int(self.EXP[65535 - self.LOG[a]])

    def det(self, A: list[list[int]]) -> int:
        """Determinante por eliminação de Gauss em GF(2^16)."""
        A = [linha[:] for linha in A]
        n = len(A)
        d = 1
        for c in range(n):
            p = next((r for r in range(c, n) if A[r][c]), None)
            if p is None:
                return 0
            if p != c:
                A[c], A[p] = A[p], A[c]   # característica 2: trocar linhas não muda o sinal
            d = self.mul(d, A[c][c])
            ic = self.inv(A[c][c])
            for r in range(c + 1, n):
                if A[r][c]:
                    f = self.mul(A[r][c], ic)
                    A[r] = [A[r][k] ^ self.mul(f, A[c][k]) for k in range(n)]
        return d


def condicoes_de_cauchy(F: Corpo) -> dict[str, Any]:
    """As três condições que tornam C uma matriz de Cauchy, conferidas uma a uma.

    No código, C[i][k] = (32 ⊕ i ⊕ k)^-1, isto é, 1/(x_i + y_k) com x_i = i e y_k = 32 ⊕ k.
    Em característica 2 a soma é o XOR.
    """
    x = list(range(W))
    y = [32 ^ k for k in range(W)]
    somas_nulas = [(i, k) for i in range(W) for k in range(W) if (x[i] ^ y[k]) == 0]
    return {"x_i_distintos": len(set(x)) == W,
            "y_k_distintos": len(set(y)) == W,
            "x_i": f"0..{W - 1}", "y_k": f"32..{32 + W - 1}",
            "somas_x_i_mais_y_k_nulas_de_1024": len(somas_nulas),
            "condicoes_conferidas": W + W + W * W,
            "conclusao": "C é matriz de Cauchy legítima, logo MDS: todo menor de qualquer "
                         "ordem tem fórmula fechada não nula"}


def decomposicao(B, F: Corpo) -> dict[str, Any]:
    """M = D · C · σ nas 1024 entradas, com D de diagonal sem zeros."""
    M = [[int(v) for v in linha] for linha in B.M_CAUCHY_32]
    C = [[F.inv(32 ^ i ^ k) for k in range(W)] for i in range(W)]
    alpha = 2
    D = [1] * W
    for i in range(1, W):
        D[i] = F.mul(D[i - 1], alpha)
    # a permutação de colunas sigma já está nas DUAS versões; a V53-M1 acrescenta só a escala D
    casa_v52 = all(M[i][j] == C[i][(5 * j + 1) % W] for i in range(W) for j in range(W))
    casa_v53 = all(M[i][j] == F.mul(D[i], C[i][(5 * j + 1) % W])
                   for i in range(W) for j in range(W))
    return {"M_igual_a_C_vezes_sigma_(forma_da_v5.2)": casa_v52,
            "M_igual_a_D_vezes_C_vezes_sigma_(forma_da_v5.3)": casa_v53,
            "alpha": alpha, "sigma": "p(j) = (5j+1) mod 32",
            "sigma_esta_nas_duas_versoes": True,
            "a_V53_M1_acrescenta": "apenas a escala de linhas D = diag(alpha^i)",
            "zeros_na_diagonal_de_D": sum(1 for v in D if v == 0),
            "entradas_conferidas": W * W,
            "consequencia": "escalar linhas por constantes não nulas multiplica cada menor "
                            "pelo produto delas; permutar colunas não o anula. MDS(M) <=> MDS(C)"}


def menores(B, F: Corpo, amostras: int = 120, semente: int = 7) -> dict[str, Any]:
    """Determinantes de submatrizes: ordens 1 e 2 por inteiro, 3 a 32 por amostragem."""
    M = [[int(v) for v in linha] for linha in B.M_CAUCHY_32]
    rng = np.random.default_rng(semente)
    saida: dict[str, Any] = {}
    nulos_totais = 0

    saida["ordem_1"] = {"menores": W * W, "nulos": sum(1 for l in M for v in l if v == 0),
                        "exaustivo": True}
    nulos_totais += saida["ordem_1"]["nulos"]

    n2 = 0
    nulos2 = 0
    for ls in itertools.combinations(range(W), 2):
        for cs in itertools.combinations(range(W), 2):
            n2 += 1
            if F.det([[M[i][j] for j in cs] for i in ls]) == 0:
                nulos2 += 1
    saida["ordem_2"] = {"menores": n2, "nulos": nulos2, "exaustivo": True}
    nulos_totais += nulos2

    for k in list(range(3, 9)) + [16, 24, 31, 32]:
        nulos = 0
        n = 1 if k == W else amostras
        for _ in range(n):
            ls = sorted(rng.choice(W, size=k, replace=False)) if k < W else list(range(W))
            cs = sorted(rng.choice(W, size=k, replace=False)) if k < W else list(range(W))
            if F.det([[M[i][j] for j in cs] for i in ls]) == 0:
                nulos += 1
        saida[f"ordem_{k}"] = {"menores": n, "nulos": nulos, "exaustivo": k == W}
        nulos_totais += nulos

    saida["menores_nulos_no_total"] = nulos_totais
    saida["numero_de_ramificacao"] = W + 1 if nulos_totais == 0 else "< 33"
    return saida


def limite_wide_trail() -> dict[str, Any]:
    """Recalcula o limite a partir do 33 agora verificado, e diz o que ele não cobre."""
    import analise_wide_trail as awt
    linhas = []
    for r in (4, 6, 8, 10):
        ativas = awt.min_active_sboxes(r)
        exato, padrao = awt.min_active_sboxes_dp(r)
        linhas.append({"rodadas": r, "ativas_formula_fechada": ativas,
                       "ativas_programacao_dinamica": exato,
                       "formula_confere_com_a_dp": ativas == exato,
                       "padrao_de_pesos": list(padrao),
                       "limite_diferencial": f"2^-{14 * exato}",
                       "limite_diferencial_do_modulo": f"2^{awt.bound_for_rounds(r).differential_log2_probability_upper}",
                       "limite_linear_do_modulo": f"2^{awt.bound_for_rounds(r).linear_log2_correlation_upper}",
                       "limite_linear": f"2^-{7 * exato}"})
    return {"branch_number_usado": W + 1, "ddt_max": 4, "walsh_max": 512,
            "por_rodadas": linhas,
            "nao_cobre": [
                "soma de trilhas: o limite é de característica ÚNICA, não do diferencial inteiro",
                "subchaves independentes, que a agenda real (256 bits em 4608) não garante",
                "realizabilidade: 132 é um limite INFERIOR de S-boxes ativas, e não há "
                "garantia de que exista trilha que o atinja — o limite é conservador",
                "ataques que não sejam diferencial ou linear de característica única",
            ]}


def main() -> int:
    saida = Path(sys.argv[1]) if len(sys.argv) > 1 else RAIZ / "resultados" / "v5_3" / "mds_exaustivo.json"
    doc: dict[str, Any] = {}
    motores = {}
    for v, rot in (("v52", "v5.2 (main)"), ("v53", "v5.3")):
        B = carregar_motor(v)
        ok, total = B.conferir_motor()
        if ok != total:
            print("motor divergente; nada foi medido", file=sys.stderr)
            return 1
        motores[rot] = B
        doc.setdefault("motor_conferido", {})[rot] = f"{ok}/{total}"

    F = Corpo(motores["v5.3"])
    doc["1_condicoes_de_cauchy"] = condicoes_de_cauchy(F)
    print(f"1. Cauchy: {json.dumps(doc['1_condicoes_de_cauchy'], ensure_ascii=False)}", flush=True)

    doc["2_decomposicao"] = {}
    for rot, B in motores.items():
        doc["2_decomposicao"][rot] = decomposicao(B, Corpo(B))
        print(f"2. {rot:14} {json.dumps(doc['2_decomposicao'][rot], ensure_ascii=False)}", flush=True)

    doc["3_menores"] = {}
    for rot, B in motores.items():
        doc["3_menores"][rot] = menores(B, Corpo(B))
        print(f"3. {rot:14} {json.dumps(doc['3_menores'][rot], ensure_ascii=False)}", flush=True)

    doc["4_limite_wide_trail"] = limite_wide_trail()
    print(f"4. {json.dumps(doc['4_limite_wide_trail'], ensure_ascii=False)}", flush=True)

    saida.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nescrito {saida}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
