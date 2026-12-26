#!/usr/bin/env python3
"""Bateria ampla: propriedades exatas da S-box, famílias de ataque não cobertas antes,
cifra completa de 8 rodadas e agenda de chaves. Complementa `ataques_pareados.py`.

Onde a versão importa, roda pareado contra a v5.2 do ramo `main` com as mesmas sementes.
As famílias da S-box rodam uma vez só: a S-box é idêntica nas duas versões, e isso é
verificado em vez de suposto. O motor vetorizado é conferido bit a bit contra a referência
oficial de cada versão antes de qualquer medição.

Uso:  python3 ferramentas/verificacao_correcoes_v53/ataques_amplos.py [saida.json]
"""
from __future__ import annotations

import importlib.util
import json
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
BITS = W * 16  # 512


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


# ------------------------------------------------------------------ utilidades
def fwht(a: np.ndarray) -> np.ndarray:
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


def mobius(f: np.ndarray) -> np.ndarray:
    """Transformada de Möbius sobre 2^16: valores -> coeficientes da ANF."""
    f = f.copy()
    for i in range(16):
        passo = 1 << i
        idx = (np.arange(P16) & passo) != 0
        f[idx] ^= f[np.arange(P16)[idx] ^ passo]
    return f


def inversa_mds(B):
    EXP, LOG = B.EXP, B.LOG

    def mul(a, b):
        return 0 if (a == 0 or b == 0) else int(EXP[LOG[a] + LOG[b]])

    def inv(a):
        return int(EXP[65535 - LOG[a]])

    M = [[int(v) for v in r] for r in B.M_CAUCHY_32]
    A = [[M[i][j] for j in range(W)] + [1 if i == j else 0 for j in range(W)] for i in range(W)]
    for c in range(W):
        p = next(r for r in range(c, W) if A[r][c])
        A[c], A[p] = A[p], A[c]
        ic = inv(A[c][c])
        A[c] = [mul(ic, v) for v in A[c]]
        for r in range(W):
            if r != c and A[r][c]:
                f = A[r][c]
                A[r] = [A[r][k] ^ mul(f, A[c][k]) for k in range(2 * W)]
    return [l[W:] for l in A]


def mat_gf(B, M, X):
    EXP, LOG = B.EXP, B.LOG
    LOGM = LOG[np.array(M, dtype=np.int64)]
    nz = X != 0
    ls = np.where(nz, LOG[X], 0)
    out = np.zeros_like(X)
    for j in range(W):
        out ^= np.where(nz[:, j][:, None], EXP[ls[:, j][:, None] + LOGM[None, :, j]], 0)
    return out


def desfazer(B, Minv, SINV, est, rk, rcw, rodadas):
    """Inverso de `rodar`: desfaz `rodadas` rodadas."""
    cur = est
    for r in range(rodadas - 1, -1, -1):
        cur = SINV[mat_gf(B, Minv, cur ^ rk[r + 1][None, :]) ^ rcw[r][None, :]]
    return cur ^ rk[0][None, :]


# =================================================================== Bloco I: S-box
def b1_ddt(B, n_delta: int = 160) -> dict[str, Any]:
    """Uniformidade diferencial: maior entrada da tabela DDT, exata por diferença."""
    rng = np.random.default_rng(1)
    S = B.SBOX
    x = np.arange(P16, dtype=np.int64)
    pior, soma = 0, 0
    for d in rng.choice(np.arange(1, P16), size=n_delta, replace=False):
        c = np.bincount(S[x ^ int(d)] ^ S[x], minlength=P16)
        pior = max(pior, int(c.max()))
        soma += int(c.max())
    return {"diferencas_testadas": n_delta,
            "maior_entrada_da_DDT": pior,
            "media_da_maior_entrada_por_diferenca": round(soma / n_delta, 3),
            "esperado_para_inversao_em_GF(2^16)": 4,
            "probabilidade_diferencial_maxima": f"2^-{16 - int(np.log2(pior)):.0f}"}


def b2_walsh(B, n_beta: int = 48) -> dict[str, Any]:
    """Linearidade: maior |Walsh| sobre TODAS as máscaras de entrada, por FWHT exata."""
    rng = np.random.default_rng(2)
    S = B.SBOX
    pior = 0
    for b in rng.choice(np.arange(1, P16), size=n_beta, replace=False):
        f = (1 - 2 * (np.bitwise_count(S & int(b)) & 1).astype(np.int64)).astype(np.int64)
        pior = max(pior, int(np.abs(fwht(f[None, :])[0]).max()))
    return {"mascaras_de_saida_testadas": n_beta,
            "maior_|Walsh|": pior,
            "esperado_para_inversao_em_GF(2^16)": 1 << 9,
            "correlacao_linear_maxima": f"2^-{16 - int(np.log2(pior)):.0f}",
            "nao_linearidade": (1 << 15) - pior // 2}


def b3_grau_e_fixos(B) -> dict[str, Any]:
    """Grau algébrico por coordenada (Möbius) e pontos fixos."""
    S = B.SBOX
    graus = []
    for bit in range(16):
        anf = mobius(((S >> bit) & 1).astype(np.int64))
        graus.append(int(np.bitwise_count(np.flatnonzero(anf)).max()))
    x = np.arange(P16, dtype=np.int64)
    return {"grau_algebrico_min_max": [min(graus), max(graus)],
            "esperado_para_inversao_em_GF(2^16)": 15,
            "pontos_fixos_S(x)=x": int((S == x).sum()),
            "pontos_fixos_S(x)=x_xor_0xffff": int((S == (x ^ 0xFFFF)).sum()),
            "involucoes_S(S(x))=x": int((S[S] == x).sum())}


# ========================================================== Bloco II: rodadas reduzidas
def b4_soma_zero(B, dmax: int = 17) -> dict[str, Any]:
    """Soma zero de ordem superior, com DUAS colocações do cubo.

    A soma XOR sobre um cubo de dimensão d é nula se o grau algébrico nessas d variáveis
    for menor que d. Mede o crescimento do grau em bits, não em palavras.

    - concentrado: os d bits dentro de UMA palavra, que é o conjunto-Lambda clássico;
    - espalhado:   os d bits em palavras diferentes, um por palavra.

    A distinção importa. Com os bits concentrados numa palavra, a soma é nula por bijeção
    enquanto a palavra atravessa S-boxes separadas. Com os bits espalhados, cada S-box
    depende de menos de d variáveis do cubo, então a derivada de ordem d de cada parcela é
    nula em 1 rodada por construção: o teste só passa a dizer algo a partir de 2 rodadas.
    """
    base = np.array(B.fragment_full_v5(55555, 77777), dtype=np.int64)
    rng = np.random.default_rng(4)
    coloc = {
        # uma palavra tem 16 bits: além de d=16 o cubo transborda para a palavra seguinte
        "concentrado_em_uma_palavra": [(7 + t // 16, t % 16) for t in range(dmax)],
        "espalhado_um_bit_por_palavra": [(int(w), int(b)) for w, b in
                                         zip(rng.permutation(W)[:dmax],
                                             rng.integers(0, 16, size=dmax))],
    }
    saida: dict[str, Any] = {}
    for rotulo, pos in coloc.items():
        pos = pos[:dmax]
        saida[rotulo] = {}
        for rodadas in (1, 2, 3, 4):
            rk, rcw = B.agenda(bytes(range(32)), 3, rodadas)
            nulos = []
            for d in range(2, dmax + 1):
                n = 1 << d
                lote = np.tile(base, (n, 1))
                idx = np.arange(n, dtype=np.int64)
                for t in range(d):
                    w, b = pos[t]
                    lote[:, w] ^= ((idx >> t) & 1) << b
                if not np.bitwise_xor.reduce(B.rodar(lote, rk, rcw, rodadas), axis=0).any():
                    nulos.append(d)
            saida[rotulo][f"{rodadas}R"] = {
                "d_com_soma_zero": nulos if len(nulos) < 9 else f"{nulos[0]}..{nulos[-1]}",
                "soma_zero_sobrevive": bool(nulos)}
    saida["dimensao_maxima_testada"] = dmax
    return saida


def b5_ramificacao(B, n: int = 2048) -> dict[str, Any]:
    """Mínimo de palavras ativas: confere o número de ramificação na prática."""
    rng = np.random.default_rng(5)
    s = bytes(range(32))
    saida: dict[str, Any] = {}
    for rodadas in (1, 2, 3):
        rk, rcw = B.agenda(s, 9, rodadas)
        delta = np.zeros(W, dtype=np.int64)
        delta[int(rng.integers(0, W))] = int(rng.integers(1, P16))
        a = rng.integers(0, P16, size=(n, W), dtype=np.int64)
        d = B.rodar(a, rk, rcw, rodadas) ^ B.rodar(a ^ delta[None, :], rk, rcw, rodadas)
        ativas = (d != 0).sum(axis=1)
        saida[f"{rodadas}R"] = {"palavras_ativas_min": int(ativas.min()),
                                "entrada_ativa_mais_saida_min": 1 + int(ativas.min())}
    saida["numero_de_ramificacao_declarado"] = 33
    saida["palavras_nulas_esperadas_ao_acaso"] = round(n * W / P16, 2)
    saida["nota"] = ("o número de ramificação vale para UMA camada MDS, isto é, 1R. Em 2R e 3R "
                     "uma palavra nula aparece por coincidência: são esperadas "
                     f"{round(n * W / P16, 2)} em {n} amostras, então um mínimo de 31 é ruído, "
                     "não propriedade")
    return saida


def b6_boomerang(B, n: int = 4096) -> dict[str, Any]:
    """Bumerangue/yoyo: P3 xor P4 volta a valer alpha depois do desvio beta na saída?"""
    rng = np.random.default_rng(6)
    s = bytes(range(32))
    Minv = inversa_mds(B)
    SINV = np.zeros(P16, dtype=np.int64)
    SINV[B.SBOX] = np.arange(P16, dtype=np.int64)
    saida: dict[str, Any] = {}
    for rodadas in (2, 3, 4):
        rk, rcw = B.agenda(s, 13, rodadas)
        alpha = np.zeros(W, dtype=np.int64)
        alpha[0] = 0x1234
        beta = np.zeros(W, dtype=np.int64)
        beta[5] = 0x9ABC
        P1 = rng.integers(0, P16, size=(n, W), dtype=np.int64)
        P2 = P1 ^ alpha[None, :]
        C1 = B.rodar(P1, rk, rcw, rodadas)
        C2 = B.rodar(P2, rk, rcw, rodadas)
        P3 = desfazer(B, Minv, SINV, C1 ^ beta[None, :], rk, rcw, rodadas)
        P4 = desfazer(B, Minv, SINV, C2 ^ beta[None, :], rk, rcw, rodadas)
        acertos = int(np.all((P3 ^ P4) == alpha[None, :], axis=1).sum())
        saida[f"{rodadas}R"] = {"quartetos": n, "retornos": acertos,
                                "esperado_ao_acaso": f"2^-{BITS}",
                                "detectado": bool(acertos > 0)}
    # sanidade: a inversa desfaz mesmo a cifra
    rk, rcw = B.agenda(s, 13, 4)
    t = rng.integers(0, P16, size=(64, W), dtype=np.int64)
    saida["inversa_confere"] = bool(np.array_equal(
        desfazer(B, Minv, SINV, B.rodar(t, rk, rcw, 4), rk, rcw, 4), t))
    return saida


# ================================================== Bloco III: 8 rodadas, agenda real
def b7_sac_entrada(B, n: int = 48) -> dict[str, Any]:
    """Critério de avalanche estrito: matriz 512x512 de P(bit de saída vira)."""
    rng = np.random.default_rng(7)
    s = bytes(range(32))
    rk, rcw = B.agenda(s, 21, 8)
    base = rng.integers(0, P16, size=(n, W), dtype=np.int64)
    ref = B.rodar(base, rk, rcw, 8)
    acc = np.zeros((BITS, BITS), dtype=np.int64)
    for p in range(BITS):
        alt = base.copy()
        alt[:, p // 16] ^= 1 << (p % 16)
        d = B.rodar(alt, rk, rcw, 8) ^ ref
        bits = ((d[:, :, None] >> np.arange(16)[None, None, :]) & 1).reshape(n, BITS)
        acc[p] = bits.sum(axis=0)
    prob = acc / n
    desvio = np.abs(prob - 0.5)
    sigma = 0.5 / np.sqrt(n)
    # cauda binomial EXATA, não a aproximação normal: n é pequeno e discreto
    from math import comb
    lim = 4 * sigma * n
    cauda = sum(comb(n, k) for k in range(n + 1) if abs(k - n / 2) > lim) / 2.0 ** n
    acima = int((desvio > 4 * sigma).sum())
    return {"amostras_por_bit": n, "pares_avaliados": BITS * n * 2,
            "P_media": round(float(prob.mean()), 5),
            "maior_desvio_de_0,5": round(float(desvio.max()), 4),
            "maior_desvio_em_sigmas": round(float(desvio.max() / sigma), 2),
            "celulas_acima_de_4_sigma_de_262144": acima,
            "esperado_ao_acaso_pela_binomial_exata": round(BITS * BITS * cauda, 1),
            "razao_observado_sobre_esperado": round(acima / max(BITS * BITS * cauda, 1e-9), 2)}


def b8_sac_chave(B, n: int = 24) -> dict[str, Any]:
    """Avalanche sobre a semente da chave, com a agenda HMAC real."""
    rng = np.random.default_rng(8)
    x = rng.integers(0, P16, size=(1, W), dtype=np.int64)
    pesos = []
    for _ in range(n):
        semente = bytearray(rng.integers(0, 256, size=32, dtype=np.uint8).tobytes())
        rk, rcw = B.agenda(bytes(semente), 2, 8)
        ref = B.rodar(x, rk, rcw, 8)[0]
        for _ in range(8):
            b = int(rng.integers(0, 256))
            alt = bytearray(semente)
            alt[b // 8] ^= 1 << (b % 8)
            rk2, rcw2 = B.agenda(bytes(alt), 2, 8)
            d = B.rodar(x, rk2, rcw2, 8)[0] ^ ref
            pesos.append(int(np.bitwise_count(d).sum()))
    p = np.array(pesos, dtype=np.float64)
    return {"sementes": n, "bits_virados_por_semente": 8, "amostras": len(pesos),
            "peso_de_hamming_medio_de_512": round(float(p.mean()), 2),
            "desvio_padrao": round(float(p.std(ddof=1)), 2),
            "esperado": "256,00 +- 11,31",
            "z_da_media": round(float((p.mean() - 256) / (11.3137 / np.sqrt(len(p)))), 2)}


def b9_rotacional_8r(B, n: int = 64) -> dict[str, Any]:
    """Rotacional-XOR na cifra completa: gira entrada, subchaves e constantes."""
    def rot(v):
        return ((v << 1) | (v >> 15)) & 0xFFFF

    rng = np.random.default_rng(9)
    ok = 0
    for i in range(n):
        s = rng.integers(0, 256, size=32, dtype=np.uint8).tobytes()
        rk, rcw = B.agenda(s, i, 8)
        x = rng.integers(0, P16, size=W, dtype=np.int64)
        a = B.rodar(rot(x)[None, :], [rot(k) for k in rk], [rot(c) for c in rcw], 8)[0]
        ok += int(np.array_equal(a, rot(B.rodar(x[None, :], rk, rcw, 8)[0])))
    return {"pares_rotacionais_que_casam": f"{ok}/{n}", "rodadas": 8}


def b10_pontos_fixos(B, n: int = 4096) -> dict[str, Any]:
    """Pontos fixos e de ordem 2 da cifra completa (amostrados)."""
    rng = np.random.default_rng(10)
    s = bytes(range(32))
    rk, rcw = B.agenda(s, 31, 8)
    x = rng.integers(0, P16, size=(n, W), dtype=np.int64)
    y = B.rodar(x, rk, rcw, 8)
    z = B.rodar(y, rk, rcw, 8)
    iguais_palavra = int((x == y).sum())
    return {"amostras": n,
            "pontos_fixos_E(x)=x": int(np.all(x == y, axis=1).sum()),
            "ciclos_de_ordem_2_E(E(x))=x": int(np.all(x == z, axis=1).sum()),
            "coincidencias_palavra_a_palavra_de_131072": iguais_palavra,
            "esperado_ao_acaso": round(n * W / P16, 2)}


# ====================================================== Bloco IV: agenda de chaves
def b11_agenda(B, n: int = 512) -> dict[str, Any]:
    """Colisões, viés de bits e independência entre rodadas na agenda HMAC."""
    rng = np.random.default_rng(11)
    vistos: dict[bytes, int] = {}
    bits = np.zeros(16, dtype=np.int64)
    total = 0
    amostras: list[np.ndarray] = []
    for i in range(n):
        s = rng.integers(0, 256, size=32, dtype=np.uint8).tobytes()
        rk, _ = B.agenda(s, i, 8)
        chave = b"".join(int(v).to_bytes(2, "big") for k in rk for v in k)
        vistos[chave] = vistos.get(chave, 0) + 1
        arr = np.array(rk, dtype=np.int64)
        amostras.append(arr)
        for b in range(16):
            bits[b] += int(((arr >> b) & 1).sum())
        total += arr.size
    # correlação entre bits de rodadas diferentes
    pilha = np.stack(amostras)                       # n x 9 x 32
    piores = []
    for r1 in range(9):
        for r2 in range(r1 + 1, 9):
            d = np.bitwise_count(pilha[:, r1, :] ^ pilha[:, r2, :]).sum(axis=1)
            piores.append(abs(float(d.mean()) - 256.0))
    sigma = 11.3137 / np.sqrt(n)
    vies = float(np.abs(bits / total - 0.5).max())
    return {"sementes": n, "colisoes_de_agenda_completa": sum(v - 1 for v in vistos.values()),
            "viés_maximo_de_bit": round(vies, 5),
            "viés_maximo_em_sigmas": round(vies / (0.5 / np.sqrt(total)), 2),
            "bits_contados": total,
            "maior_desvio_de_256_na_distancia_entre_rodadas": round(max(piores), 3),
            "maior_desvio_em_sigmas": round(max(piores) / sigma, 2),
            "pares_de_rodadas": len(piores)}


def b12_barreira_4r(B, n: int = 256) -> dict[str, Any]:
    """Por que o ataque Square não se estende a 4 rodadas, e qual é o espaço de chaves real.

    Para desfazer UMA palavra da última rodada é preciso uma linha inteira de M^-1. Se M^-1
    não tem nenhuma entrada nula, essa linha toca as 32 palavras do texto cifrado, e portanto
    as 32 palavras da subchave: não há o palpite palavra a palavra que estende o Square no AES.
    """
    rng = np.random.default_rng(12)
    M = np.array(B.M_CAUCHY_32, dtype=np.int64)
    Mi = np.array(inversa_mds(B), dtype=np.int64)
    X = rng.integers(0, P16, size=(64, W), dtype=np.int64)
    ida = mat_gf(B, [[int(v) for v in l] for l in M], X)
    volta = mat_gf(B, [[int(v) for v in l] for l in Mi], ida)
    vistos = set()
    for i in range(n):
        rk, _ = B.agenda(rng.integers(0, 256, size=32, dtype=np.uint8).tobytes(), i, 8)
        vistos.add(b"".join(int(v).to_bytes(2, "big") for k in rk for v in k))
    return {"entradas_nulas_em_M": int((M == 0).sum()),
            "entradas_nulas_em_M_inversa": int((Mi == 0).sum()),
            "M_inversa_confere": bool(np.array_equal(volta, X)),
            "palavras_da_subchave_necessarias_para_desfazer_1_palavra": W,
            "custo_da_extensao_para_4R": "2^512 (a subchave inteira), não 2^16 por palavra",
            "sbox_e_bijecao": bool(len(np.unique(B.SBOX)) == P16),
            "tuplas_de_subchave_distintas": f"{len(vistos)}/{n}",
            "bits_de_semente": 256, "bits_de_subchave_expandidos": 9 * BITS,
            "nota": "o limite de wide-trail supõe subchaves independentes; a agenda real "
                    "expande 256 bits em 4608, então essa suposição é modelo, não fato"}


SO_SBOX = [
    ("B1. S-box: uniformidade diferencial (DDT exata por diferença)", b1_ddt),
    ("B2. S-box: linearidade (espectro de Walsh exato por máscara)", b2_walsh),
    ("B3. S-box: grau algébrico, pontos fixos e involuções", b3_grau_e_fixos),
    ("B11. Agenda de chaves: colisões, viés e independência", b11_agenda),
]
PAREADAS = [
    ("B4. Soma zero de ordem superior (cubo de bits espalhados)", b4_soma_zero),
    ("B5. Número de ramificação na prática (palavras ativas)", b5_ramificacao),
    ("B6. Bumerangue / yoyo em 2, 3 e 4 rodadas", b6_boomerang),
    ("B7. Avalanche estrito (SAC) 512x512, 8 rodadas", b7_sac_entrada),
    ("B8. Avalanche sobre a semente da chave, agenda real", b8_sac_chave),
    ("B9. Rotacional-XOR na cifra completa", b9_rotacional_8r),
    ("B10. Pontos fixos e ciclos de ordem 2, 8 rodadas", b10_pontos_fixos),
    ("B12. Barreira de extensão a 4R e espaço de chaves real", b12_barreira_4r),
]


def main() -> int:
    saida = Path(sys.argv[1]) if len(sys.argv) > 1 else RAIZ / "resultados" / "v5_3" / "ataques_amplos.json"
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

    a, b = motores["v5.2 (main)"], motores["v5.3"]
    mesma = bool(np.array_equal(a.SBOX, b.SBOX))
    doc["sbox_identica_nas_duas_versoes"] = mesma
    print(f"\nS-box idêntica nas duas versões (65.536 valores): {mesma}", flush=True)
    rg = np.random.default_rng(99)
    ag = sum(1 for i in range(32)
             for sem in [rg.integers(0, 256, size=32, dtype=np.uint8).tobytes()]
             if np.array_equal(np.array(a.agenda(sem, i, 8)[0]), np.array(b.agenda(sem, i, 8)[0]))
             and np.array_equal(np.array(a.agenda(sem, i, 8)[1]), np.array(b.agenda(sem, i, 8)[1])))
    doc["agenda_identica_nas_duas_versoes"] = f"{ag}/32"
    doc["matriz_mds_identica"] = bool(np.array_equal(np.array(a.M_CAUCHY_32), np.array(b.M_CAUCHY_32)))
    print(f"Agenda de chaves idêntica: {ag}/32 | matriz MDS idêntica: "
          f"{doc['matriz_mds_identica']}  (só a matriz muda entre as versões)", flush=True)

    for nome, fn in SO_SBOX:
        print(f"\n== {nome}", flush=True)
        t0 = time.time()
        r = fn(b)
        r["segundos"] = round(time.time() - t0, 1)
        doc["familias"][nome] = {"as duas versões": r}
        print(f"   {json.dumps(r, ensure_ascii=False)}", flush=True)

    for nome, fn in PAREADAS:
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
