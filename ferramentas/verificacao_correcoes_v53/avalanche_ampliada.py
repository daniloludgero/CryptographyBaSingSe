#!/usr/bin/env python3
"""Avalanche ampliada: 65 536 amostras por semente, 4 sementes, 8 rodadas.

A bateria de qualidade mede avalanche com 4 096 amostras, onde o erro-padrão do desvio é
cerca de 0,125. Este roteiro repete a medida com amostra 16 vezes maior (erro-padrão 0,031)
e quatro chaves, para separar flutuação de amostra de efeito real. Usa o motor da bateria,
conferido contra a referência da versão escolhida antes de medir.

Uso:  python3 ferramentas/verificacao_correcoes_v53/avalanche_ampliada.py v52|v53
"""
import importlib.util, sys, json
import numpy as np
versao = sys.argv[1]
sys.argv = ["bateria", "--versao", versao]
spec = importlib.util.spec_from_file_location("bat", __import__("pathlib").Path(__file__).with_name("bateria_qualidade.py"))
B = importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
ok, total = B.conferir_motor()
assert ok == total, "motor divergente"
res = []
N = 65536
for semente in (1, 2, 3, 4):
    rng = np.random.default_rng(1000 + semente)
    s = bytes(rng.integers(0, 256, 32, dtype=np.uint8))
    rk, rcw = B.agenda(s, semente, 8)
    pops = []
    for _ in range(N // 8192):
        a = rng.integers(0, 1 << 16, size=(8192, 32), dtype=np.int64)
        bit = rng.integers(0, 512, size=8192)
        b = a.copy(); b[np.arange(8192), bit // 16] ^= (1 << (bit % 16)).astype(np.int64)
        d = B.rodar(a, rk, rcw, 8) ^ B.rodar(b, rk, rcw, 8)
        pops.append(np.bitwise_count(d).sum(axis=1))
    p = np.concatenate(pops)
    res.append({"semente": semente, "media": round(float(p.mean()), 3), "desvio": round(float(p.std()), 3)})
dp_ideal = float(np.sqrt(512) / 2)
se_media = dp_ideal / np.sqrt(N); se_dp = dp_ideal / np.sqrt(2 * N)
print(json.dumps({"versao": B.ROTULO, "motor": f"{ok}/{total}", "amostras_por_semente": N,
                  "erro_padrao_media": round(float(se_media), 3), "erro_padrao_desvio": round(float(se_dp), 3),
                  "ideal": [256.0, round(dp_ideal, 3)], "resultados": res,
                  "desvio_em_erros_padrao": [round((r["desvio"] - dp_ideal) / se_dp, 2) for r in res],
                  "media_em_erros_padrao": [round((r["media"] - 256.0) / se_media, 2) for r in res]}, ensure_ascii=False))
