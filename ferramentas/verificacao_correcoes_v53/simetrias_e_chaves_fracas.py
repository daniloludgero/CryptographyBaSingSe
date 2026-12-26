#!/usr/bin/env python3
"""Simetrias de permutação de palavras e classes de chaves fracas: v5.2 contra v5.3.

Mede diretamente, no núcleo de referência de cada versão e com 8 rodadas, se a estrutura
que a v5.3 removeu dava a um adversário alguma propriedade de probabilidade 1.

1. Busca EXATA de todas as permutações de palavras σ com M[σ(i)][σ(j)] = M[i][j]. Como as
   entradas de cada linha de uma matriz de Cauchy são distintas, σ(0) determina σ inteira:
   bastam 32 candidatas.
2. Para cada σ encontrada: a rodada sem chave comuta com σ? (S-box age palavra a palavra e
   comuta com qualquer permutação; a constante comuta se for invariante por σ.)
3. Auto-similaridade com subchaves relacionadas, no núcleo inteiro de 8 rodadas, com
   subchaves de rodada independentes: E_{σK}(σx) = σ E_K(x)?
4. Subespaços invariantes com chaves fracas: a diagonal V = {(v, ..., v)} (16 bits) e o
   subespaço fixo de σ, Fix(σ) = {x : x = σx}. Subchaves sorteadas DENTRO do subespaço,
   entradas dentro dele: a saída de 8 rodadas continua dentro?
5. Com a agenda real (HMAC): probabilidade de uma chave cair nessas classes.

A v5.2 é carregada do ramo `main`. Uso:
    python3 ferramentas/verificacao_correcoes_v53/simetrias_e_chaves_fracas.py [saida.json]
"""
from __future__ import annotations

import importlib.util
import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ / "implementacao"))

import rsd_s_v5_hardened as V53  # noqa: E402

W = 32
N_TESTES = 40


def carregar_v52():
    src = subprocess.run(["git", "-C", str(RAIZ), "show", "main:implementacao/rsd_s_v5_hardened.py"],
                         check=True, capture_output=True, text=True).stdout
    d = Path(tempfile.mkdtemp())
    (d / "rsd_v52_main.py").write_text(src, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("rsd_v52_main", d / "rsd_v52_main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def constante_por_palavra(mod, rc: int) -> list[int]:
    """Constante candidata alpha^i * rc XOR i na palavra i. NÃO é usada pela v5.3 (foi
    medida e retirada, ver CORRECOES_V5_3.md); existe só para a variante de ablação abaixo."""
    out, a = [], 1
    for i in range(W):
        out.append(int(mod.gf_mult(rc, a)) ^ i)
        a = int(mod.gf_mult(a, 2))
    return out


def automorfismos(M: list[list[int]]) -> list[list[int]]:
    """Todas as σ com M[σ(i)][σ(j)] = M[i][j] (busca exata)."""
    achadas = []
    for a in range(W):
        pos = {M[a][j]: j for j in range(W)}
        if len(pos) != W:
            raise RuntimeError("linha com entradas repetidas: a busca exata não se aplica")
        if any(M[0][j] not in pos for j in range(W)):
            continue
        sigma = [pos[M[0][j]] for j in range(W)]
        if sigma[0] != a or len(set(sigma)) != W:
            continue
        if all(M[sigma[i]][sigma[j]] == M[i][j] for i in range(W) for j in range(W)):
            achadas.append(sigma)
    return achadas


def permutar(x: np.ndarray, sigma: list[int]) -> np.ndarray:
    """(σx)[σ(i)] = x[i]."""
    y = np.zeros_like(x)
    for i in range(W):
        y[sigma[i]] = x[i]
    return y


def nucleo(mod, x: np.ndarray, rks: list[np.ndarray], rcs: list[int]) -> np.ndarray:
    """Núcleo de referência com subchaves e constantes dadas (mesmo laço de diffuse_rsd_s_v5_pre_sha)."""
    st = np.bitwise_xor(x.astype(np.uint16), rks[0].astype(np.uint16))
    for r in range(1, len(rks)):
        st = mod._single_round_v5(st, rcs[r - 1], rks[r].astype(np.uint16))
    return st


def conferir_nucleo(mod) -> str:
    """O laço acima reproduz o núcleo oficial com a agenda real?"""
    ok = 0
    for _ in range(5):
        x, y = secrets.randbelow((1 << 255) - 19), secrets.randbelow((1 << 255) - 19)
        s, ns = secrets.token_bytes(32), secrets.randbelow(1 << 64)
        keys = mod.derive_keys_v5(s, ns, 8)
        rks = [np.array(mod.expand_key_words_v5(k, W), dtype=np.uint16) for k in keys]
        rcs = [mod.round_constant_v5(s, ns, r, 8) for r in range(1, 9)]
        a = nucleo(mod, mod.fragment_full_v5(x, y), rks, rcs)
        b = mod.diffuse_rsd_s_v5_pre_sha(x, y, s, ns)
        ok += int(np.array_equal(a, b))
    return f"{ok}/5"


def aleatorio() -> np.ndarray:
    return np.array([secrets.randbelow(1 << 16) for _ in range(W)], dtype=np.uint16)


def no_subespaco(sub: str, sigma: list[int] | None) -> np.ndarray:
    if sub == "diagonal":
        return np.full(W, secrets.randbelow(1 << 16), dtype=np.uint16)
    x = aleatorio()
    # projeta em Fix(σ): mesma palavra em cada órbita de σ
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


def dentro(x: np.ndarray, sub: str, sigma: list[int] | None) -> bool:
    if sub == "diagonal":
        return len(set(int(v) for v in x)) == 1
    return np.array_equal(x, permutar(x, sigma))


def orbitas(sigma: list[int]) -> int:
    visto, n = [False] * W, 0
    for i in range(W):
        if not visto[i]:
            n += 1
            j = i
            while not visto[j]:
                visto[j] = True
                j = sigma[j]
    return n


def analisar(mod, nome: str) -> dict:
    M = [[int(v) for v in row] for row in mod.M_CAUCHY_32]
    auts = [s for s in automorfismos(M) if s != list(range(W))]
    res: dict = {"versao": nome, "nucleo_reproduzido": conferir_nucleo(mod),
                 "automorfismos_nao_triviais_da_MDS": len(auts), "simetrias": []}
    for sigma in auts:
        t = sigma[0]
        diadica = all(sigma[i] == i ^ t for i in range(W))
        # rodada sem chave comuta com σ?
        comuta = 0
        for _ in range(N_TESTES):
            x, rc = aleatorio(), secrets.randbelow(1 << 16)
            zero = np.zeros(W, dtype=np.uint16)
            a = mod._single_round_v5(permutar(x, sigma), rc, zero)
            b = permutar(mod._single_round_v5(x, rc, zero), sigma)
            comuta += int(np.array_equal(a, b))
        # auto-similaridade no núcleo inteiro com subchaves relacionadas
        auto = 0
        for _ in range(N_TESTES):
            x = aleatorio()
            rks = [aleatorio() for _ in range(9)]
            rcs = [secrets.randbelow(1 << 16) for _ in range(8)]
            a = nucleo(mod, permutar(x, sigma), [permutar(k, sigma) for k in rks], rcs)
            b = permutar(nucleo(mod, x, rks, rcs), sigma)
            auto += int(np.array_equal(a, b))
        # Fix(σ) invariante com subchaves fracas
        fix = 0
        for _ in range(N_TESTES):
            rks = [no_subespaco("fix", sigma) for _ in range(9)]
            rcs = [secrets.randbelow(1 << 16) for _ in range(8)]
            fix += int(dentro(nucleo(mod, no_subespaco("fix", sigma), rks, rcs), "fix", sigma))
        n_orb = orbitas(sigma)
        res["simetrias"].append({
            "sigma": f"i -> i xor {t}" if diadica else sigma,
            "orbitas": n_orb,
            "dimensao_de_Fix_sigma_em_bits": 16 * n_orb,
            "rodada_sem_chave_comuta": f"{comuta}/{N_TESTES}",
            "autossimilaridade_8R_com_subchaves_relacionadas": f"{auto}/{N_TESTES}",
            "Fix_sigma_invariante_8R_com_subchaves_fracas": f"{fix}/{N_TESTES}",
            "probabilidade_de_subchave_HMAC_em_Fix_sigma": f"2^-{16 * (W - n_orb)} por subchave; 2^-{16 * (W - n_orb) * 9} para as 9",
        })
    # diagonal com subchaves fracas
    diag = 0
    for _ in range(N_TESTES):
        rks = [no_subespaco("diagonal", None) for _ in range(9)]
        rcs = [secrets.randbelow(1 << 16) for _ in range(8)]
        diag += int(dentro(nucleo(mod, no_subespaco("diagonal", None), rks, rcs), "diagonal", None))
    res["diagonal_invariante_8R_com_subchaves_fracas"] = f"{diag}/{N_TESTES}"
    res["probabilidade_de_subchave_HMAC_na_diagonal"] = "2^-496 por subchave; 2^-4464 para as 9"
    return res


def variante_so_constante(V52) -> dict:
    """Matriz da v5.2 com uma constante por palavra, alpha^i * rc XOR i (só a candidata M2).

    Como M·c pode ser somado à subchave, a simetria σ deveria sobreviver com a relação
    de subchaves ajustada k'_r = σ(M·c_r ⊕ k_r) ⊕ M·c_r, e a classe de chaves fracas
    passaria a ser k_r ∈ Fix(σ) ⊕ M·c_r. Mede as duas coisas no núcleo de 8 rodadas.
    """
    M = np.array(V52.M_CAUCHY_32, dtype=np.int64)
    Ml = [[int(v) for v in row] for row in M]
    sigma = [s for s in automorfismos(Ml) if s != list(range(W))][0]

    def mds(v):
        return np.array(V52._mds_mult_v5_ref(np.array(v, dtype=np.uint16)), dtype=np.uint16)

    def rodada(y, rc, k):
        c = np.array(constante_por_palavra(V53, rc), dtype=np.uint16)
        sub = np.array([V52.sbox_v5_eval(int(y[i])) ^ int(c[i]) for i in range(W)], dtype=np.uint16)
        return np.bitwise_xor(mds(sub), k)

    def nuc(x, rks, rcs):
        st = np.bitwise_xor(x, rks[0])
        for r in range(1, 9):
            st = rodada(st, rcs[r - 1], rks[r])
        return st

    def Mc(rc):
        return mds(np.array(constante_por_palavra(V53, rc), dtype=np.uint16))

    auto = fix = diag = 0
    for _ in range(N_TESTES):
        x = aleatorio()
        rks = [aleatorio() for _ in range(9)]
        rcs = [secrets.randbelow(1 << 16) for _ in range(8)]
        rel = [permutar(rks[0], sigma)] + [
            np.bitwise_xor(permutar(np.bitwise_xor(Mc(rcs[r - 1]), rks[r]), sigma), Mc(rcs[r - 1]))
            for r in range(1, 9)]
        auto += int(np.array_equal(nuc(permutar(x, sigma), rel, rcs), permutar(nuc(x, rks, rcs), sigma)))
        fracas = [no_subespaco("fix", sigma)] + [
            np.bitwise_xor(no_subespaco("fix", sigma), Mc(rcs[r - 1])) for r in range(1, 9)]
        fix += int(dentro(nuc(no_subespaco("fix", sigma), fracas, rcs), "fix", sigma))
        fracas_d = [no_subespaco("diagonal", None)] + [
            np.bitwise_xor(no_subespaco("diagonal", None), Mc(rcs[r - 1])) for r in range(1, 9)]
        diag += int(dentro(nuc(no_subespaco("diagonal", None), fracas_d, rcs), "diagonal", None))
    return {
        "variante": "matriz da v5.2 + constante por palavra alpha^i * rc XOR i (candidata M2, retirada)",
        "autossimilaridade_8R_com_relacao_de_subchaves_ajustada": f"{auto}/{N_TESTES}",
        "Fix_sigma_invariante_8R_com_classe_de_chaves_fracas_deslocada": f"{fix}/{N_TESTES}",
        "diagonal_invariante_8R_com_classe_de_chaves_fracas_deslocada": f"{diag}/{N_TESTES}",
    }


def main() -> None:
    saida = Path(sys.argv[1]) if len(sys.argv) > 1 else RAIZ / "resultados" / "v5_3" / "simetrias_e_chaves_fracas.json"
    V52 = carregar_v52()
    out = [analisar(V52, "v5.2 (main)"), analisar(V53, "v5.3"), variante_so_constante(V52)]
    saida.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
