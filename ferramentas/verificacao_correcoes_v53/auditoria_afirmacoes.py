#!/usr/bin/env python3
"""Auditoria das afirmações estruturais da documentação da v5.3.

Recalcula do zero, para a v5.2 e para a v5.3, cada afirmação feita em
`docs/evidencia/CORRECOES_V5_3.md` e `COBERTURA_DE_CRIPTOANALISE.md` sobre a camada
linear, a constante de rodada, a S-box e a passagem GF(2^16) -> Z_65537. Nada é
copiado da documentação: cada número sai de um cálculo feito aqui.

A v5.2 é carregada do ramo `main` (`git show main:implementacao/rsd_s_v5_hardened.py`),
não reconstruída por fórmula, para que a comparação seja contra o código publicado.

Uso:  python3 ferramentas/verificacao_correcoes_v53/auditoria_afirmacoes.py [saida.json]
Requisitos: numpy, git. Leva cerca de 2 minutos.
"""
from __future__ import annotations

import importlib.util
import json
import math
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ / "implementacao"))

import rsd_s_v5_hardened as V53  # noqa: E402
from mds_real import GF16_POLY  # noqa: E402

W = 32
P = 65537

# ---------------------------------------------------------------- GF(2^16)
EXP = [0] * (2 * 65535)
LOG = [-1] * 65536
_x = 1
for _i in range(65535):
    EXP[_i] = _x
    LOG[_x] = _i
    _x <<= 1
    if _x & 0x10000:
        _x ^= GF16_POLY
for _i in range(65535, 2 * 65535):
    EXP[_i] = EXP[_i - 65535]
EXP_NP = np.array(EXP + EXP[:2], dtype=np.int64)
LOG_NP = np.array(LOG, dtype=np.int64)


def mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def inv(a: int) -> int:
    return EXP[(65535 - LOG[a]) % 65535]


def mpow(a: int, e: int) -> int:
    return 0 if a == 0 else EXP[(LOG[a] * e) % 65535]


def matmul(A: np.ndarray, B: np.ndarray) -> np.ndarray:
    la, lb = LOG_NP[A], LOG_NP[B]
    s = la[:, :, None] + lb[None, :, :]
    prod = np.where((la[:, :, None] < 0) | (lb[None, :, :] < 0), 0, EXP_NP[np.maximum(s, 0)])
    return np.bitwise_xor.reduce(prod, axis=1)


def det(A: list[list[int]]) -> int:
    A = [row[:] for row in A]
    n, d = len(A), 1
    for c in range(n):
        p = next((r for r in range(c, n) if A[r][c]), None)
        if p is None:
            return 0
        A[c], A[p] = A[p], A[c]
        d = mul(d, A[c][c])
        ic = inv(A[c][c])
        for r in range(c + 1, n):
            if A[r][c]:
                f = mul(A[r][c], ic)
                A[r] = [A[r][k] ^ mul(f, A[c][k]) for k in range(n)]
    return d


def rank(A: list[list[int]]) -> int:
    A = [row[:] for row in A]
    n, m, r = len(A), len(A[0]), 0
    for c in range(m):
        p = next((i for i in range(r, n) if A[i][c]), None)
        if p is None:
            continue
        A[r], A[p] = A[p], A[r]
        ic = inv(A[r][c])
        for i in range(n):
            if i != r and A[i][c]:
                f = mul(A[i][c], ic)
                A[i] = [A[i][k] ^ mul(f, A[r][k]) for k in range(m)]
        r += 1
    return r


def poly_mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] ^= mul(x, y)
    return out


def charpoly(M: np.ndarray) -> list[int]:
    """det(xI + M) por interpolação de Lagrange em 33 pontos. Coeficientes do grau 0 ao 32."""
    pts = list(range(1, W + 2))
    vals = []
    for t in pts:
        A = [[int(M[i][j]) ^ (t if i == j else 0) for j in range(W)] for i in range(W)]
        vals.append(det(A))
    coef = [0] * (W + 1)
    for i, xi in enumerate(pts):
        num, den = [1], 1
        for j, xj in enumerate(pts):
            if j != i:
                num = poly_mul(num, [xj, 1])
                den = mul(den, xi ^ xj)
        f = mul(vals[i], inv(den))
        for k, c in enumerate(num):
            coef[k] ^= mul(f, c)
    return coef


def raizes(coef: list[int]) -> list[int]:
    """Todas as raízes em GF(2^16), por Horner vetorizado sobre os 65 536 elementos."""
    xs = np.arange(65536, dtype=np.int64)
    lx = LOG_NP[xs]
    acc = np.zeros(65536, dtype=np.int64)
    for c in reversed(coef):
        la = LOG_NP[acc]
        prod = np.where((la < 0) | (lx < 0), 0, EXP_NP[np.maximum(la + lx, 0)])
        acc = prod ^ c
    return [int(v) for v in np.nonzero(acc == 0)[0]]


def estrutura_matriz(M: np.ndarray) -> dict:
    somas = [0] * W
    for i in range(W):
        for j in range(W):
            somas[i] ^= int(M[i][j])
    um_autovetor = len(set(somas)) == 1
    cp = charpoly(M)
    rs = raizes(cp)
    autoval = []
    for lam in rs:
        A = [[int(M[i][j]) ^ (lam if i == j else 0) for j in range(W)] for i in range(W)]
        autoval.append({"valor": hex(lam), "dim_autoespaco": W - rank(A)})
    nil = None
    if len(rs) == 1:
        lam = rs[0]
        N = np.array([[int(M[i][j]) ^ (lam if i == j else 0) for j in range(W)] for i in range(W)], dtype=np.int64)
        Pk = N.copy()
        for k in range(1, W + 2):
            if not Pk.any():
                nil = k
                break
            Pk = matmul(Pk, N)
    esc = []
    Pk = M.copy()
    for k in range(1, 257):
        diag = Pk[0, 0]
        if diag and np.all(Pk == diag * np.eye(W, dtype=np.int64)):
            esc.append(k)
        Pk = matmul(Pk, M)
    return {
        "somas_de_linha_distintas": len(set(somas)),
        "soma_de_linha_unica": hex(somas[0]) if um_autovetor else None,
        "um_e_autovetor": um_autovetor,
        "polinomio_caracteristico_coef_nao_nulos_de_33": sum(1 for c in cp if c),
        "polinomio_caracteristico_termos": {str(k): hex(c) for k, c in enumerate(cp) if c} if sum(1 for c in cp if c) <= 4 else "denso",
        "autovalores_em_GF(2^16)": autoval,
        "indice_de_nilpotencia_de_M_mais_lambda_I": nil,
        "potencias_escalares_k_ate_256": esc,
    }


def inversa(M: list[list[int]]) -> list[list[int]]:
    n = len(M)
    A = [[M[i][j] for j in range(n)] + [int(i == j) for j in range(n)] for i in range(n)]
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


def estrutura_extra(Mnp: np.ndarray) -> dict:
    M = [[int(v) for v in row] for row in Mnp]
    Mi = inversa(M)
    razao_t = [[mul(Mi[i][j], inv(M[j][i])) for j in range(W)] for i in range(W)]
    return {
        "entradas_assimetricas_fora_da_diagonal_de_992": sum(
            1 for i in range(W) for j in range(W) if i != j and M[i][j] != M[j][i]),
        "translacoes_diadicas_que_comutam_de_31": sum(
            1 for t in range(1, W) if all(M[i ^ t][j ^ t] == M[i][j] for i in range(W) for j in range(W))),
        "razoes_distintas_Minv_sobre_M": len({mul(Mi[i][j], inv(M[i][j])) for i in range(W) for j in range(W)}),
        "razoes_distintas_Minv_sobre_M_transposta": len({v for row in razao_t for v in row}),
        "inversa_e_transposta_com_escala_diagonal_de_colunas": all(
            len({razao_t[i][j] for i in range(W)}) == 1 for j in range(W)),
        "determinante": hex(det(M)),
    }


# ---------------------------------------------------------------- módulos
def carregar_v52():
    src = subprocess.run(["git", "-C", str(RAIZ), "show", "main:implementacao/rsd_s_v5_hardened.py"],
                         check=True, capture_output=True, text=True).stdout
    d = Path(tempfile.mkdtemp())
    (d / "rsd_v52_main.py").write_text(src, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("rsd_v52_main", d / "rsd_v52_main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def vetor_constante(mod, rc: int) -> list[int]:
    """A constante é a mesma nas 32 palavras, na v5.2 e na v5.3."""
    return [rc] * W


def absorcao(mod, nome: str) -> dict:
    """Troca a rodada por: S-box sem constante, MDS, subchave + M·c. Roda o núcleo real inteiro."""
    original = mod._single_round_v5
    M = np.array(mod.M_CAUCHY_32, dtype=np.int64)

    def rodada_absorvida(state_in, rc, rk_words):
        c = np.array(vetor_constante(mod, rc), dtype=np.int64)
        delta = matmul(M, c.reshape(W, 1)).reshape(W)
        sub = np.array([mod.sbox_v5_eval(int(state_in[i])) for i in range(W)], dtype=np.uint16)
        return np.bitwise_xor(mod._mds_mult_v5_ref(sub), np.bitwise_xor(rk_words, delta.astype(np.uint16)))

    casos = {}
    deltas_uniformes = 0
    total_deltas = 0
    for rounds, n in ((8, 20), (1, 8), (2, 8), (4, 8)):
        iguais = 0
        for _ in range(n):
            x = secrets.randbelow((1 << 255) - 19)
            y = secrets.randbelow((1 << 255) - 19)
            s = secrets.token_bytes(32)
            ns = secrets.randbelow(1 << 64)
            mod._single_round_v5 = original
            a = mod.diffuse_rsd_s_v5_pre_sha(x, y, s, ns, rounds=rounds)
            mod._single_round_v5 = rodada_absorvida
            b = mod.diffuse_rsd_s_v5_pre_sha(x, y, s, ns, rounds=rounds)
            mod._single_round_v5 = original
            iguais += int(np.array_equal(a, b))
            for r in range(1, rounds + 1):
                c = np.array(vetor_constante(mod, mod.round_constant_v5(s, ns, r, rounds)), dtype=np.int64)
                delta = matmul(M, c.reshape(W, 1)).reshape(W)
                deltas_uniformes += int(len(set(delta.tolist())) == 1)
                total_deltas += 1
        casos[f"{rounds}R"] = f"{iguais}/{n}"
    return {
        "versao": nome,
        "nucleo_real_com_constante_absorvida_na_subchave_saida_identica": casos,
        "deslocamento_equivalente_da_subchave_uniforme": f"{deltas_uniformes}/{total_deltas}",
    }


def variantes(M52: np.ndarray, M53: np.ndarray, est52: dict, est53: dict) -> list[dict]:
    """Matriz x constante: o subespaço V = {(v,...,v)} sobrevive à rodada sem chave?"""
    alpha = [mpow(2, i) for i in range(W)]
    formas = {
        "uniforme rc": lambda rc: [rc] * W,
        "rc xor i": lambda rc: [rc ^ i for i in range(W)],
        "alpha^i rc xor i": lambda rc: [mul(alpha[i], rc) ^ i for i in range(W)],
    }
    sbox = V53.sbox_v5_eval
    out = []
    for nome_m, M, est in (("v5.2", M52, est52), ("v5.3", M53, est53)):
        for nome_c, f in formas.items():
            preserva = True
            uniforme = True
            for _ in range(64):
                rc = secrets.randbelow(65536)
                v = secrets.randbelow(65536)
                c = np.array(f(rc), dtype=np.int64)
                u = np.array([sbox(v) ^ int(c[i]) for i in range(W)], dtype=np.int64)
                y = matmul(M, u.reshape(W, 1)).reshape(W)
                preserva &= len(set(y.tolist())) == 1
                d = matmul(M, c.reshape(W, 1)).reshape(W)
                uniforme &= len(set(d.tolist())) == 1
            out.append({
                "matriz": nome_m,
                "constante": nome_c,
                "V_preservado_pela_rodada_sem_chave": preserva,
                "contribuicao_da_constante_e_deslocamento_uniforme_da_subchave": uniforme,
                "autovalores_distintos_em_GF(2^16)": len(est["autovalores_em_GF(2^16)"]),
                "potencias_escalares_k_ate_256": est["potencias_escalares_k_ate_256"],
            })
    return out


# ---------------------------------------------------------------- S-box
def subcorpos_e_rotacao() -> dict:
    tabela = [V53.sbox_v5_eval(u) for u in range(65536)]
    sbox = tabela.__getitem__
    res = {}
    for k in (2, 4, 8):
        passo = 65535 // ((1 << k) - 1)
        sub = {0} | {EXP[j * passo] for j in range((1 << k) - 1)}
        res[f"GF(2^{k})"] = {
            "elementos": len(sub),
            "inversao_preserva": all((inv(x) if x else 0) in sub for x in sub),
            "sbox_leva_para_dentro": sum(1 for x in sub if sbox(x) in sub),
        }
    rot = lambda v: ((v << 1) | (v >> 15)) & 0xFFFF  # noqa: E731
    afim_lin = lambda v: V53.affine16(v)  # noqa: E731
    afim_comuta = all(afim_lin(rot(x)) == rot(afim_lin(x)) for x in range(65536))
    sbox_comuta = sum(1 for x in range(65536) if sbox(rot(x)) == rot(sbox(x)))
    inv_comuta = sum(1 for x in range(65536) if (inv(rot(x)) if rot(x) else 0) == rot(inv(x) if x else 0))
    res["afim16_comuta_com_rotacao_de_1_bit"] = afim_comuta
    res["sbox_comuta_com_rotacao_x_de_65536"] = sbox_comuta
    res["inversao_comuta_com_rotacao_x_de_65536"] = inv_comuta
    return res


# ---------------------------------------------------------------- cast
def cast() -> dict:
    c = np.arange(1, P, dtype=np.float64)
    melhor = np.ones_like(c)
    for i in range(16):
        t = (np.arange(1, P, dtype=np.int64) * (1 << i)) % P
        th = np.pi * t / P
        melhor *= np.maximum(np.abs(np.cos(th)), np.abs(np.sin(th)))
    k_max = int(np.argmax(melhor))
    # máscara que atinge o máximo para esse caractere
    cm = k_max + 1
    mask = 0
    for i in range(16):
        th = math.pi * ((cm << i) % P) / P
        if abs(math.sin(th)) > abs(math.cos(th)):
            mask |= 1 << i
    # conferência contra a DFT direta
    xs = np.arange(65536, dtype=np.int64)
    pop = np.array([bin(v).count("1") & 1 for v in range(65536)], dtype=np.int64)
    erros = []
    rng = np.random.default_rng(2026)
    for _ in range(6):
        cc = int(rng.integers(1, P))
        a = int(rng.integers(0, 65536))
        sinal = 1 - 2 * pop[xs & a]
        direta = abs(np.sum(sinal * np.exp(2j * np.pi * cc * xs / P))) / 65536
        prod = 1.0
        for i in range(16):
            th = math.pi * ((cc << i) % P) / P
            prod *= abs(math.sin(th)) if (a >> i) & 1 else abs(math.cos(th))
        erros.append(abs(direta - prod))
    return {
        "maximo_sobre_caracteres_e_mascaras": round(float(melhor.max()), 6),
        "dois_sobre_pi": round(2 / math.pi, 6),
        "caractere_do_maximo": cm,
        "mascara_do_maximo": hex(mask),
        "minimo_do_melhor_por_caractere": round(float(melhor.min()), 6),
        "log2_do_minimo": round(math.log2(float(melhor.min())), 3),
        "mediana": round(float(np.median(melhor)), 4),
        "erro_maximo_formula_vs_dft_direta": float(max(erros)),
        "homomorfismos": {
            "(F2^16,+) -> (Z_p,+)": "trivial: ordens 2 e 65537 primas entre si",
            "(GF*,x) -> (Z_p*,x)": f"trivial: mdc(65535, 65536) = {math.gcd(65535, 65536)}",
            "(GF*,x) -> (Z_p,+)": f"trivial: mdc(65535, 65537) = {math.gcd(65535, 65537)}",
            "(F2^16,+) -> (Z_p*,x)": "NAO trivial: x -> (-1)^(a.x), pois -1 tem ordem 2 em Z_p*",
        },
    }


def modo_cru() -> dict:
    from bandlimited_dual_key import BandlimitedDualKeyEngine
    eng = BandlimitedDualKeyEngine()
    B = np.array(eng.B_matrix, dtype=np.int64) % P
    # inversa de B módulo p por Gauss-Jordan
    A = [list(map(int, B[i])) + [int(i == j) for j in range(W)] for i in range(W)]
    for c in range(W):
        p = next(r for r in range(c, W) if A[r][c] % P)
        A[c], A[p] = A[p], A[c]
        ic = pow(A[c][c], P - 2, P)
        A[c] = [(v * ic) % P for v in A[c]]
        for r in range(W):
            if r != c and A[r][c]:
                f = A[r][c]
                A[r] = [(A[r][k] - f * A[c][k]) % P for k in range(2 * W)]
    Binv = np.array([row[W:] for row in A], dtype=object)
    ok = 0
    n = 5
    for _ in range(n):
        x = secrets.randbelow((1 << 255) - 19)
        y = secrets.randbelow((1 << 255) - 19)
        s = secrets.token_bytes(32)
        ns = secrets.randbelow(1 << 64)
        r = eng.refactor_public_output(x, y, s, ns, mode="linear_bandlimited_raw")
        yv = np.array([int(v) for v in r["y_pub_vector"]], dtype=object)
        rec = [int(sum(Binv[i][j] * yv[j] for j in range(W)) % P) for i in range(W)]
        verdade = [int(v) for v in V53.diffuse_rsd_s_v5_pre_sha(x, y, s, ns)]
        ok += int(rec == verdade)
    return {"estado_pre_sha_inteiro_recuperado_por_B_inversa_no_modo_cru": f"{ok}/{n}"}


def chaves_fracas(n: int = 2000) -> dict:
    caidas = 0
    for _ in range(n):
        s = secrets.token_bytes(32)
        ns = secrets.randbelow(1 << 64)
        for k in V53.derive_keys_v5(s, ns, 8)[1:]:
            w = V53.expand_key_words_v5(k, W)
            caidas += int(len(set(int(v) for v in w)) == 1)
    return {"subchaves_de_rodada_em_V": f"{caidas}/{n * 8}", "probabilidade_por_subchave": "2^-496 (31 palavras iguais à primeira)"}


def main() -> None:
    saida = Path(sys.argv[1]) if len(sys.argv) > 1 else RAIZ / "resultados" / "v5_3" / "auditoria_afirmacoes.json"
    V52 = carregar_v52()
    M52 = np.array(V52.M_CAUCHY_32, dtype=np.int64)
    M53 = np.array(V53.M_CAUCHY_32, dtype=np.int64)
    print("estrutura da MDS ...", flush=True)
    e52, e53 = estrutura_matriz(M52), estrutura_matriz(M53)
    e52.update(estrutura_extra(M52))
    e53.update(estrutura_extra(M53))
    lam32 = mpow(0x1731, 32)
    r = {
        "matriz_v52": e52,
        "matriz_v53": e53,
        "0x1731^32": hex(lam32),
        "variantes": None,
        "absorcao_da_constante": None,
    }
    print("variantes ...", flush=True)
    r["variantes"] = variantes(M52, M53, e52, e53)
    print("absorção da constante no núcleo real ...", flush=True)
    r["absorcao_da_constante"] = [absorcao(V52, "v5.2 (main)"), absorcao(V53, "v5.3")]
    print("subcorpos e rotação ...", flush=True)
    r["sbox"] = subcorpos_e_rotacao()
    print("cast ...", flush=True)
    r["cast"] = cast()
    print("modo cru ...", flush=True)
    r["modo_cru"] = modo_cru()
    print("chaves fracas ...", flush=True)
    r["chaves_fracas"] = chaves_fracas()
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_text(json.dumps(r, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(r, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
