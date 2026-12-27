#!/usr/bin/env python3
"""
Escada de grau algebrico da RSD-S e o alcance de distinguidor que ela da.

Usa dois limites e toma o menor:
  (a) produto:  deg(G o F) <= deg(G) * deg(F)
  (b) Boura-Canteaut-De Canniere (FSE 2011, Teorema 2), para F = concatenacao
      de S-boxes balanceadas de n0 bits:
          deg(G o F) <= n - (n - deg(G)) / gamma,
          gamma = max_{1<=i<=n0-1} (n0 - i) / (n0 - delta_i)
      com delta_i = grau maximo do produto de i coordenadas da S-box.

gamma = 15 foi medido exaustivamente em delta_sbox.c: delta_i = 15 para todo
i de 1 a 15, na S-box e na sua inversa. O maximo (n0-i)/(n0-delta_i) e
atingido em i = 1 e vale (16-1)/(16-15) = 15.

A camada linear e a soma de subchave sao bijecoes afins e nao alteram o grau,
entao a escada depende so da camada de S-boxes.
"""
import json
from fractions import Fraction

N = 512          # bits do estado
N0 = 16          # bits por S-box
DEG_SBOX = 15    # grau da S-box, medido
GAMMA = Fraction(15)
RODADAS = 10


def escada(nome):
    """Limite superior do grau apos r rodadas, r = 1..RODADAS."""
    graus, detalhe = [], []
    d = DEG_SBOX
    graus.append(d)
    detalhe.append({"rodada": 1, "produto": DEG_SBOX, "bcd": None, "limite": d})
    for r in range(2, RODADAS + 1):
        produto = d * DEG_SBOX
        bcd = int(N - Fraction(N - d, 1) / GAMMA)       # piso
        novo = min(produto, bcd, N - 1)                 # permutacao: grau <= n-1
        detalhe.append({"rodada": r, "produto": produto, "bcd": bcd, "limite": novo})
        graus.append(novo)
        d = novo
    return graus, detalhe


graus, detalhe = escada("direto")

# A inversa tem a mesma escada: a S-box inversa tambem tem grau 15 e gamma 15.
graus_inv = list(graus)


def menor_cubo(deg):
    """Menor dimensao de cubo que garante soma zero: d > deg."""
    return deg + 1


# --- modelo de chave secreta: cubo no texto claro, soma zero na saida ---
chave_secreta = []
for r, g in enumerate(graus, start=1):
    d = menor_cubo(g)
    chave_secreta.append({
        "rodadas": r,
        "limite_de_grau": g,
        "dimensao_de_cubo_necessaria": d,
        "dados": f"2^{d}",
        "nao_trivial": d <= N - 1,   # d = 512 e o espaco inteiro: soma zero para qualquer permutacao
    })
max_cp = max((e["rodadas"] for e in chave_secreta if e["nao_trivial"]), default=0)

# --- modelo de chave conhecida: particao de soma zero de dentro para fora ---
# Escolhe-se um estado intermediario apos r1 rodadas, cubo de dimensao d,
# propaga-se r2 para a frente e r1 para tras. Precisa d > deg(F^r2) e
# d > deg((F^-1)^r1), com d <= N-1 para nao ser trivial.
melhor = {"total": 0}
for r1 in range(1, RODADAS + 1):
    for r2 in range(1, RODADAS + 1):
        d = max(menor_cubo(graus_inv[r1 - 1]), menor_cubo(graus[r2 - 1]))
        if d <= N - 1 and r1 + r2 > melhor["total"]:
            melhor = {"total": r1 + r2, "para_tras": r1, "para_frente": r2,
                      "dimensao": d, "dados_por_conjunto": f"2^{d}"}

saida = {
    "parametros": {
        "bits_do_estado": N,
        "bits_por_sbox": N0,
        "grau_da_sbox": DEG_SBOX,
        "gamma_medido": 15,
        "gamma_vem_de": "delta_sbox.c, exaustivo sobre os 65535 subconjuntos; delta_i = 15 para i de 1 a 15, na S-box e na inversa",
        "limite_de_grau_de_permutacao": N - 1,
    },
    "escada_de_grau": detalhe,
    "chave_secreta_cubo_no_texto_claro": chave_secreta,
    "maximo_de_rodadas_com_distinguidor_de_chave_secreta": max_cp,
    "chave_conhecida_particao_de_soma_zero": melhor,
    "rodadas_da_cifra": 8,
}
print(json.dumps(saida, indent=1, ensure_ascii=False))
