#!/usr/bin/env python3
"""Tabela de ataques pareada: v5.2 (ramo `main`) contra v5.3, mesmos ataques e mesmas sementes.

Cada família roda contra as duas versões com as mesmas chaves, os mesmos pares, as mesmas
máscaras e os mesmos Λ-conjuntos, de modo que a comparação é pareada e a diferença, quando
existe, é da versão e não da amostra. O motor vetorizado é conferido bit a bit contra a
referência oficial de cada versão antes de qualquer ataque; sem o acerto, nada é medido.

As famílias são ataques (recuperam chave, distinguem de aleatório ou exibem uma propriedade
de probabilidade 1), não métricas de qualidade. Para cada uma, a saída diz qual versão se
sai melhor na ótica do DEFENSOR: "empate" quando o ataque funciona igual nas duas.

Uso:  python3 ferramentas/verificacao_correcoes_v53/ataques_pareados.py [saida.json]
Requisitos: numpy e git. Leva cerca de 12 minutos.
"""
from __future__ import annotations

import importlib.util
import json
import secrets
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parents[1]
sys.path.insert(0, str(RAIZ / "implementacao"))

W = 32
P16 = 1 << 16


# ---------------------------------------------------------------- motores
def carregar_motor(versao: str):
    """Carrega bateria_qualidade.py preso a uma versão (v52 lê do ramo `main`)."""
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


def mul_fab(B):
    """Multiplicação em GF(2^16) a partir das tabelas do motor."""
    EXP, LOG = B.EXP, B.LOG

    def mul(a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        return int(EXP[LOG[a] + LOG[b]])

    def inv(a: int) -> int:
        if a == 0:
            raise ZeroDivisionError
        return int(EXP[65535 - LOG[a]])

    return mul, inv


def inversa_gf(B, M) -> list[list[int]]:
    """Inversa de uma matriz 32x32 sobre GF(2^16) por eliminação de Gauss-Jordan."""
    mul, inv = mul_fab(B)
    n = len(M)
    A = [[int(M[i][j]) for j in range(n)] + [1 if i == j else 0 for j in range(n)]
         for i in range(n)]
    for c in range(n):
        p = next(r for r in range(c, n) if A[r][c])
        A[c], A[p] = A[p], A[c]
        ic = inv(A[c][c])
        A[c] = [mul(ic, v) for v in A[c]]
        for r in range(n):
            if r != c and A[r][c]:
                f = A[r][c]
                A[r] = [A[r][k] ^ mul(f, A[c][k]) for k in range(2 * n)]
    return [row[n:] for row in A]


def mat_gf(B, M, X: np.ndarray) -> np.ndarray:
    """Produto matriz x lote de vetores sobre GF(2^16). X: (N, 32) -> (N, 32)."""
    EXP, LOG = B.EXP, B.LOG
    Mn = np.array(M, dtype=np.int64)
    LOGM = LOG[Mn]
    nz = X != 0
    ls = np.where(nz, LOG[X], 0)
    out = np.zeros_like(X)
    for j in range(W):
        out ^= np.where(nz[:, j][:, None], EXP[ls[:, j][:, None] + LOGM[None, :, j]], 0)
    return out


# ---------------------------------------------------------------- Walsh-Hadamard
def wht(a: np.ndarray) -> np.ndarray:
    """Transformada de Walsh-Hadamard sobre o último eixo (potência de 2), em int64."""
    a = np.ascontiguousarray(a, dtype=np.int64).copy()
    forma = a.shape
    n = forma[-1]
    h = 1
    while h < n:
        b = a.reshape(-1, n // (2 * h), 2 * h)
        x = b[:, :, :h].copy()
        y = b[:, :, h:].copy()
        b[:, :, :h] = x + y
        b[:, :, h:] = x - y
        a = b.reshape(forma)
        h *= 2
    return a


# ---------------------------------------------------------------- A1, A3: distinguidores
def a1_integral(B) -> dict[str, Any]:
    r = B.integral_square(4)
    alcance = max((int(k[:-1]) for k, v in r.items()
                   if k.endswith("R") and v["propriedade_integral_vale"]), default=0)
    return {"alcance_rodadas": alcance,
            "palavras_com_soma_nao_nula": {k: v["palavras_com_soma_nao_nula_de_32"]
                                           for k, v in r.items() if k.endswith("R")}}


def a3_diferencial_linear(B) -> dict[str, Any]:
    r = B.diferencial_linear(1 << 18, 4)
    return {"alcance_rodadas": r["alcance"],
            "limiar_4_sigma": r["limiar_4_sigma"],
            "maior_vies": {k: v["maior_vies"] for k, v in r.items() if k.endswith("R")}}


# ---------------------------------------------------------------- A2: Square em 3R
def a2_square_3r(B) -> dict[str, Any]:
    """Recupera a subchave equivalente da 3ª rodada: k*[j] = (M^-1 rk_3)[j] XOR rc_3.

    Filtro: para cada palavra j e cada palpite g, a soma XOR de S^-1(z_j XOR g) sobre o
    Λ-conjunto tem de ser zero (a propriedade integral vale em 2R). A busca pelos 65.536
    palpites é feita por convolução XOR via Walsh-Hadamard, bit a bit, em vez de força bruta.
    """
    t0 = time.time()
    s = bytes(range(32))
    rk, rcw = B.agenda(s, 11, 3)
    Minv = inversa_gf(B, B.M_CAUCHY_32)
    SINV = np.zeros(P16, dtype=np.int64)
    SINV[B.SBOX] = np.arange(P16, dtype=np.int64)
    # transformada dos 16 bits de S^-1, reaproveitada em todas as palavras
    Sb = np.array([(SINV >> b) & 1 for b in range(16)], dtype=np.int64)
    Sh = wht(Sb)

    verdade = np.array([int(v) for v in mat_gf(B, Minv, rk[3][None, :])[0]], dtype=np.int64)
    verdade ^= rcw[2]

    base = np.array(B.fragment_full_v5(123456789, 987654321), dtype=np.int64)
    sobreviventes = [set(range(P16)) for _ in range(W)]
    t_consulta = 0.0
    for conj in range(2):
        lote = np.tile(base, (P16, 1))
        lote[:, 0] = np.arange(P16, dtype=np.int64)
        lote[:, 1] ^= conj * 0x5A5A  # segundo Λ-conjunto, outra constante nas palavras fixas
        tq = time.time()
        saida = B.rodar(lote, rk, rcw, 3)
        t_consulta += time.time() - tq
        z = mat_gf(B, Minv, saida)
        for j in range(W):
            a = np.bincount(z[:, j], minlength=P16).astype(np.int64) & 1
            A = wht(a[None, :])
            inv_t = wht(A * Sh) // P16
            ok = np.flatnonzero(~((inv_t & 1).any(axis=0)))
            sobreviventes[j] &= set(int(v) for v in ok)

    exatas = sum(1 for j in range(W)
                 if sobreviventes[j] == {int(verdade[j])})
    contem = sum(1 for j in range(W) if int(verdade[j]) in sobreviventes[j])
    return {
        "textos_claros_escolhidos": 2 * P16,
        "palavras_com_candidato_unico_e_correto_de_32": exatas,
        "palavras_cujo_conjunto_contem_a_verdadeira_de_32": contem,
        "bits_recuperados": 16 * exatas,
        "candidatos_por_palavra_min_max": [min(len(c) for c in sobreviventes),
                                           max(len(c) for c in sobreviventes)],
        "tempo_consultas_s": round(t_consulta, 1),
        "tempo_total_s": round(time.time() - t0, 1),
    }


# ---------------------------------------------------------------- A4: diferencial truncado
def a4_truncado(B, n: int = 4096) -> dict[str, Any]:
    """Uma palavra ativa na entrada: quantas palavras de saída ficam sem diferença?

    Com número de ramificação 33, o esperado é zero palavras inativas em 1R. Mede também
    as colisões por palavra contra o esperado ao acaso (32*n/65536) e o z correspondente.
    """
    rng = np.random.default_rng(20261226)
    s = bytes(range(32))
    saida: dict[str, Any] = {}
    for rodadas in (1, 2, 3):
        rk, rcw = B.agenda(s, 7, rodadas)
        delta = np.zeros(W, dtype=np.int64)
        delta[0] = 0x1234
        a = rng.integers(0, P16, size=(n, W), dtype=np.int64)
        d = B.rodar(a, rk, rcw, rodadas) ^ B.rodar(a ^ delta[None, :], rk, rcw, rodadas)
        ativas = (d != 0).sum(axis=1)
        col = int((d == 0).sum())
        esp = 32 * n / P16
        z = (col - esp) / np.sqrt(esp)
        saida[f"{rodadas}R"] = {
            "palavras_ativas_min": int(ativas.min()),
            "colisoes_por_palavra": col,
            "esperado": round(esp, 2),
            "z": round(float(z), 3),
            "detectado": bool(abs(z) > 4.0),
        }
    saida["pares"] = n
    return saida


# ---------------------------------------------------------------- A5: algébrico 1R
def a5_algebrico_1r(B, n: int = 8) -> dict[str, Any]:
    """Com rk[0] conhecido, recupera rk[1] inteira com UMA consulta de 1 rodada."""
    ok = 0
    for i in range(n):
        s = secrets.token_bytes(32)
        rk, rcw = B.agenda(s, i, 1)
        p = np.array([(i * 7919 + j * 17) % P16 for j in range(W)], dtype=np.int64)
        c = B.rodar(p[None, :], rk, rcw, 1)[0]
        sub = (B.SBOX[p ^ rk[0]] ^ rcw[0])[None, :]
        rec = c ^ mat_gf(B, B.M_CAUCHY_32, sub)[0]
        ok += int(np.array_equal(rec, rk[1]))
    return {"rk1_recuperada_com_1_consulta": f"{ok}/{n}", "consultas": 1, "rodadas": 1}


# ---------------------------------------------------------------- A6-A8: simetrias
def automorfismos(M) -> list[list[int]]:
    """Permutações de palavras s com M[s(i)][s(j)] = M[i][j] (busca exata, 32 candidatas)."""
    Ml = [[int(v) for v in row] for row in M]
    achadas = []
    for a in range(W):
        pos = {Ml[a][j]: j for j in range(W)}
        if len(pos) != W or any(Ml[0][j] not in pos for j in range(W)):
            continue
        sigma = [pos[Ml[0][j]] for j in range(W)]
        if sigma[0] != a or len(set(sigma)) != W:
            continue
        if all(Ml[sigma[i]][sigma[j]] == Ml[i][j] for i in range(W) for j in range(W)):
            achadas.append(sigma)
    return [s for s in achadas if s != list(range(W))]


def permutar(x: np.ndarray, sigma: list[int]) -> np.ndarray:
    y = np.zeros_like(x)
    for i in range(W):
        y[sigma[i]] = x[i]
    return y


def consts(valores: list[int]) -> list[np.ndarray]:
    """Constantes escalares no formato de 32 palavras que o motor espera."""
    return [np.full(W, v, dtype=np.int64) for v in valores]


def nucleo8(B, x: np.ndarray, rks, rcs) -> np.ndarray:
    """8 rodadas com subchaves e constantes dadas, pelo motor vetorizado."""
    return B.rodar(x[None, :], rks, rcs, 8)[0]


def em_fix(sigma: list[int] | None) -> np.ndarray:
    """Vetor aleatório no subespaço fixo de sigma (ou na diagonal, se sigma for None)."""
    if sigma is None:
        return np.full(W, secrets.randbelow(P16), dtype=np.int64)
    x = np.array([secrets.randbelow(P16) for _ in range(W)], dtype=np.int64)
    visto = [False] * W
    for i in range(W):
        if not visto[i]:
            orb, j = [], i
            while not visto[j]:
                visto[j] = True
                orb.append(j)
                j = sigma[j]
            for k in orb:
                x[k] = x[orb[0]]
    return x


def dentro(x: np.ndarray, sigma: list[int] | None) -> bool:
    if sigma is None:
        return len(set(int(v) for v in x)) == 1
    return np.array_equal(x, permutar(x, sigma))


def a6_a8_simetrias(B, n: int = 40) -> dict[str, Any]:
    """Subespaços invariantes com chaves fracas e auto-similaridade com chaves relacionadas."""
    sigmas = automorfismos(B.M_CAUCHY_32)
    res: dict[str, Any] = {"permutacoes_de_palavras_que_comutam_com_a_MDS": len(sigmas)}

    diag = 0
    for _ in range(n):
        rks = [em_fix(None) for _ in range(9)]
        rcs = consts([secrets.randbelow(P16) for _ in range(8)])
        diag += int(dentro(nucleo8(B, em_fix(None), rks, rcs), None))
    res["diagonal_16_bits_invariante_8R_com_subchaves_fracas"] = f"{diag}/{n}"
    res["probabilidade_de_subchave_HMAC_na_diagonal"] = "2^-496 por subchave"

    if sigmas:
        sigma = sigmas[0]
        t = sigma[0]
        res["sigma"] = f"i -> i xor {t}" if all(sigma[i] == i ^ t for i in range(W)) else sigma
        auto = fix = 0
        for _ in range(n):
            x = np.array([secrets.randbelow(P16) for _ in range(W)], dtype=np.int64)
            rks = [np.array([secrets.randbelow(P16) for _ in range(W)], dtype=np.int64)
                   for _ in range(9)]
            rcs = consts([secrets.randbelow(P16) for _ in range(8)])
            a = nucleo8(B, permutar(x, sigma), [permutar(k, sigma) for k in rks], rcs)
            auto += int(np.array_equal(a, permutar(nucleo8(B, x, rks, rcs), sigma)))
            fr = [em_fix(sigma) for _ in range(9)]
            fix += int(dentro(nucleo8(B, em_fix(sigma), fr, rcs), sigma))
        res["autossimilaridade_8R_com_subchaves_relacionadas"] = f"{auto}/{n}"
        res["Fix_sigma_256_bits_invariante_8R_com_subchaves_fracas"] = f"{fix}/{n}"
        res["probabilidade_de_subchave_HMAC_em_Fix_sigma"] = "2^-256 por subchave"
    else:
        res["autossimilaridade_8R_com_subchaves_relacionadas"] = "não se aplica (não há sigma)"
        res["Fix_sigma_256_bits_invariante_8R_com_subchaves_fracas"] = "não se aplica"
    return res


# ---------------------------------------------------------------- A9: deslizamento
def a9_slide(B, n: int = 200) -> dict[str, Any]:
    """Deslizamento exige duas rodadas com a MESMA subchave e a MESMA constante."""
    iguais_rk = iguais_rc = 0
    total = 0
    for i in range(n):
        s = secrets.token_bytes(32)
        rk, rcw = B.agenda(s, i, 8)
        for r in range(1, 9):
            for r2 in range(r + 1, 9):
                total += 1
                iguais_rk += int(np.array_equal(rk[r], rk[r2]))
                iguais_rc += int(int(rcw[r - 1][0]) == int(rcw[r2 - 1][0]))
    return {"pares_de_rodadas_testados": total,
            "pares_com_subchave_igual": iguais_rk,
            "pares_com_constante_igual": iguais_rc,
            "deslizamento_possivel": bool(iguais_rk and iguais_rc)}


# ---------------------------------------------------------------- A10: rotacional
def a10_rotacional(B, n: int = 64) -> dict[str, Any]:
    """A rodada comuta com rotação de 1 bit por palavra, se chave e constante giram junto?"""
    def rot(v: np.ndarray) -> np.ndarray:
        return ((v << 1) | (v >> 15)) & 0xFFFF

    ok = 0
    for i in range(n):
        s = secrets.token_bytes(32)
        rk, rcw = B.agenda(s, i, 1)
        x = np.array([secrets.randbelow(P16) for _ in range(W)], dtype=np.int64)
        a = B.rodar(rot(x)[None, :], [rot(rk[0]), rot(rk[1])], [rot(rcw[0])], 1)[0]
        ok += int(np.array_equal(a, rot(B.rodar(x[None, :], rk, rcw, 1)[0])))
    return {"rodada_comuta_com_rotacao": f"{ok}/{n}"}


# ---------------------------------------------------------------- A11-A12: camada linear
def a11_a12_linear(B) -> dict[str, Any]:
    """Potência escalar de M e autovetor trivial: iterar a camada linear leva a algo?"""
    M = [[int(v) for v in row] for row in B.M_CAUCHY_32]
    # Linha r de P guarda M^k . e_r, ou seja, a coluna r de M^k.
    P = np.eye(W, dtype=np.int64)
    k_escalar = None
    for k in range(1, 257):
        P = mat_gf(B, M, P)
        diag = np.diag(P)
        if not (P ^ np.diag(diag)).any() and len(set(int(v) for v in diag)) == 1:
            k_escalar = k
            break
    somas = [int(np.bitwise_xor.reduce(np.array(M[i], dtype=np.int64))) for i in range(W)]
    return {
        "menor_k_com_M^k_escalar_ate_256": k_escalar,
        "somas_de_linha_distintas_de_32": len(set(somas)),
        "uns_e_autovetor": len(set(somas)) == 1,
    }


# ---------------------------------------------------------------- execução
FAMILIAS = [
    ("A1. Distinguidor integral/Square (Λ-conjunto 2^16)", a1_integral),
    ("A2. Square: recuperação da subchave de 3 rodadas", a2_square_3r),
    ("A3. Distinguidor diferencial-linear (2^18 pares)", a3_diferencial_linear),
    ("A4. Diferencial truncado (1 palavra ativa)", a4_truncado),
    ("A5. Algébrico: rk[1] em 1 rodada com 1 consulta", a5_algebrico_1r),
    ("A6-A8. Subespaços invariantes e chave relacionada", a6_a8_simetrias),
    ("A9. Deslizamento (slide)", a9_slide),
    ("A10. Rotacional", a10_rotacional),
    ("A11-A12. Estrutura da camada linear", a11_a12_linear),
]


def main() -> int:
    saida = Path(sys.argv[1]) if len(sys.argv) > 1 else RAIZ / "resultados" / "v5_3" / "ataques_pareados.json"
    doc: dict[str, Any] = {"primitiva": "RSD-S", "familias": {}}
    motores = {}
    for v, rot in (("v52", "v5.2 (main)"), ("v53", "v5.3")):
        B = carregar_motor(v)
        ok, total = B.conferir_motor()
        print(f"{rot}: motor vetorizado == referência oficial: {ok}/{total}", flush=True)
        if ok != total:
            print("motor divergente; nada foi medido", file=sys.stderr)
            return 1
        motores[rot] = B
        doc.setdefault("motor_conferido", {})[rot] = f"{ok}/{total}"

    for nome, fn in FAMILIAS:
        print(f"\n== {nome}", flush=True)
        doc["familias"][nome] = {}
        for rot, B in motores.items():
            t0 = time.time()
            r = fn(B)
            r["segundos"] = round(time.time() - t0, 1)
            doc["familias"][nome][rot] = r
            print(f"   {rot:14} {json.dumps(r, ensure_ascii=False)}", flush=True)

    saida.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nescrito {saida}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
