#!/usr/bin/env python3
"""Bateria de qualidade da v5.3: diferencial-linear, integral/Square e avalanche.

Mede, sobre o código do repositório, se a correção V53-M1 melhorou ou
degradou as três famílias. O motor vetorizado deste arquivo é conferido bit a bit
contra `rsd_s_v5_hardened.diffuse_rsd_s_v5_pre_sha` antes de qualquer medição; sem o
acerto, nada é medido.

Com `--versao v52`, mede a v5.2 publicada: o código é carregado do ramo `main`
(`git show main:implementacao/rsd_s_v5_hardened.py`), e o motor vetorizado passa a usar a
matriz dele, conferido contra a referência do próprio `main`.
As sementes são as mesmas nas duas versões, então os pares, as diferenças e as máscaras
também são: a comparação é pareada.

Uso:  python3 ferramentas/verificacao_correcoes_v53/bateria_qualidade.py [--versao v52|v53] [arquivo_json_de_saida]
Requisitos: numpy e git. Leva cerca de 4 minutos por versão.
"""
from __future__ import annotations

import importlib.util
import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import numpy as np

RAIZ = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RAIZ / "implementacao"))

from mds_real import GF16_POLY  # noqa: E402


def _carregar_versao(argv: list[str]):
    """Devolve (módulo de referência, rótulo) conforme `--versao`."""
    versao = "v53"
    if "--versao" in argv:
        i = argv.index("--versao")
        versao = argv[i + 1]
        del argv[i:i + 2]
    if versao == "v53":
        import rsd_s_v5_hardened as mod
        return mod, "RSD-S v5.3"
    if versao == "v52":
        src = subprocess.run(["git", "-C", str(RAIZ), "show", "main:implementacao/rsd_s_v5_hardened.py"],
                             check=True, capture_output=True, text=True).stdout
        d = Path(tempfile.mkdtemp())
        (d / "rsd_v52_main.py").write_text(src, encoding="utf-8")
        spec = importlib.util.spec_from_file_location("rsd_v52_main", d / "rsd_v52_main.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod, "RSD-S v5.2 (ramo main)"
    raise SystemExit(f"versão desconhecida: {versao} (use v52 ou v53)")


REF, ROTULO = _carregar_versao(sys.argv)
M_CAUCHY_32 = REF.M_CAUCHY_32
W = REF.W
derive_keys_v5 = REF.derive_keys_v5
diffuse_rsd_s_v5_pre_sha = REF.diffuse_rsd_s_v5_pre_sha
expand_key_words_v5 = REF.expand_key_words_v5
fragment_full_v5 = REF.fragment_full_v5
round_constant_v5 = REF.round_constant_v5
sbox_v5_eval = REF.sbox_v5_eval


def round_const_words_v5(rc: int):
    """Constante da rodada nas 32 palavras: a mesma em todas, na v5.2 e na v5.3."""
    return [rc] * W

MASK16 = 0xFFFF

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

SBOX = np.array([sbox_v5_eval(u) for u in range(1 << 16)], dtype=np.int64)
M = np.array(M_CAUCHY_32, dtype=np.int64)
LOGM = LOG[M]


def agenda(s: bytes, n_sess: int, rodadas: int):
    keys = derive_keys_v5(s, n_sess, rounds=rodadas)
    rk = [np.array(expand_key_words_v5(k, W), dtype=np.int64) for k in keys]
    rcw = [
        np.array(round_const_words_v5(round_constant_v5(s, n_sess, r, rodadas)), dtype=np.int64)
        for r in range(1, rodadas + 1)
    ]
    return rk, rcw


def rodar(est: np.ndarray, rk, rcw, rodadas: int) -> np.ndarray:
    """Aplica `rodadas` rodadas a um lote de estados (N, 32)."""
    cur = est ^ rk[0][None, :]
    for r in range(rodadas):
        sub = SBOX[cur] ^ rcw[r][None, :]
        acc = np.zeros_like(cur)
        nz = sub != 0
        ls = np.where(nz, LOG[sub], 0)
        for j in range(W):
            acc ^= np.where(nz[:, j][:, None], EXP[ls[:, j][:, None] + LOGM[None, :, j]], 0)
        cur = acc ^ rk[r + 1][None, :]
    return cur


def conferir_motor() -> int:
    """Paridade do motor vetorizado contra a referência oficial."""
    ok = 0
    total = 0
    for rodadas in (1, 2, 3, 4, 8):
        for _ in range(6):
            s = secrets.token_bytes(32)
            n = secrets.randbelow(1 << 64)
            x = secrets.randbelow(1 << 250)
            y = secrets.randbelow(1 << 250)
            rk, rcw = agenda(s, n, rodadas)
            mine = rodar(np.array(fragment_full_v5(x, y), dtype=np.int64)[None, :], rk, rcw, rodadas)[0]
            ref = diffuse_rsd_s_v5_pre_sha(x, y, s, n, rounds=rodadas).astype(np.int64)
            total += 1
            ok += int(np.array_equal(mine, ref))
    return ok, total


def diferencial_linear(n_pares: int, rodadas_max: int) -> dict[str, Any]:
    rng = np.random.default_rng(20261226)
    s = bytes(range(32))
    saida: dict[str, Any] = {}
    # Para a paridade de um bit em n pares, o desvio padrão da média é 0,5/sqrt(n),
    # então o limiar de 4 sigma é 2/sqrt(n).
    limiar = 2.0 / np.sqrt(n_pares)
    for rodadas in range(1, rodadas_max + 1):
        rk, rcw = agenda(s, 7, rodadas)
        pior = 0.0
        for _ in range(3):
            delta = np.zeros(W, dtype=np.int64)
            delta[int(rng.integers(0, W))] = int(rng.integers(1, 1 << 16))
            a = rng.integers(0, 1 << 16, size=(n_pares, W), dtype=np.int64)
            b = a ^ delta[None, :]
            d = rodar(a, rk, rcw, rodadas) ^ rodar(b, rk, rcw, rodadas)
            for _ in range(4):
                mask = np.zeros(W, dtype=np.int64)
                mask[int(rng.integers(0, W))] = int(rng.integers(1, 1 << 16))
                bits = np.bitwise_count(d & mask[None, :]).sum(axis=1) & 1
                vies = abs(float(bits.mean()) - 0.5)
                pior = max(pior, vies)
        saida[f"{rodadas}R"] = {
            "maior_vies": round(pior, 6),
            "acima_do_limiar": bool(pior > limiar),
        }
    saida["pares_por_rodada"] = n_pares
    saida["limiar_4_sigma"] = round(float(limiar), 6)
    saida["alcance"] = max(
        (int(k[:-1]) for k, v in saida.items() if k.endswith("R") and v["acima_do_limiar"]),
        default=0,
    )
    return saida


def integral_square(rodadas_max: int) -> dict[str, Any]:
    s = bytes(range(32))
    base = np.array(fragment_full_v5(123456789, 987654321), dtype=np.int64)
    lote = np.tile(base, (1 << 16, 1))
    lote[:, 0] = np.arange(1 << 16, dtype=np.int64)
    saida: dict[str, Any] = {}
    for rodadas in range(1, rodadas_max + 1):
        rk, rcw = agenda(s, 11, rodadas)
        soma = np.bitwise_xor.reduce(rodar(lote, rk, rcw, rodadas), axis=0)
        saida[f"{rodadas}R"] = {
            "palavras_com_soma_nao_nula_de_32": int((soma != 0).sum()),
            "propriedade_integral_vale": bool(not soma.any()),
        }
    return saida


def avalanche(n_amostras: int) -> dict[str, Any]:
    rng = np.random.default_rng(31415)
    s = bytes(range(32))
    rk, rcw = agenda(s, 3, 8)
    a = rng.integers(0, 1 << 16, size=(n_amostras, W), dtype=np.int64)
    bit = rng.integers(0, 512, size=n_amostras)
    b = a.copy()
    b[np.arange(n_amostras), bit // 16] ^= (1 << (bit % 16)).astype(np.int64)
    d = rodar(a, rk, rcw, 8) ^ rodar(b, rk, rcw, 8)
    pop = np.bitwise_count(d).sum(axis=1)
    return {
        "amostras": int(n_amostras),
        "media": round(float(pop.mean()), 2),
        "desvio": round(float(pop.std()), 2),
        "minimo": int(pop.min()),
        "maximo": int(pop.max()),
        "ideal_media": 256.0,
        "ideal_desvio": round(float(np.sqrt(512) / 2), 2),
    }


def main() -> int:
    ok, total = conferir_motor()
    print(f"{ROTULO}: motor vetorizado == referência oficial: {ok}/{total}")
    if ok != total:
        print("FALHA de paridade do motor; nada foi medido.", file=sys.stderr)
        return 1

    dl = diferencial_linear(n_pares=262144, rodadas_max=4)
    print("\ndiferencial-linear:")
    for r in range(1, 5):
        e = dl[f"{r}R"]
        print(f"   {r}R  maior viés {e['maior_vies']:.6f}  acima do limiar "
              f"{dl['limiar_4_sigma']:.6f}: {e['acima_do_limiar']}")
    print(f"   alcance: {dl['alcance']}R")

    ig = integral_square(rodadas_max=3)
    print("\nintegral/Square (2^16 entradas variando a palavra 0):")
    for r in range(1, 4):
        e = ig[f"{r}R"]
        print(f"   {r}R  palavras com soma não nula: {e['palavras_com_soma_nao_nula_de_32']}/32")

    av = avalanche(n_amostras=4096)
    print(f"\navalanche em 8 rodadas: média {av['media']} (ideal {av['ideal_media']}), "
          f"desvio {av['desvio']} (ideal {av['ideal_desvio']}), "
          f"faixa {av['minimo']}..{av['maximo']}")

    doc = {
        "primitiva": ROTULO,
        "paridade_do_motor_de_medicao": f"{ok}/{total}",
        "diferencial_linear": dl,
        "integral_square": ig,
        "avalanche_8r": av,
    }
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                                     encoding="utf-8")
        print(f"\nescrito {sys.argv[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
